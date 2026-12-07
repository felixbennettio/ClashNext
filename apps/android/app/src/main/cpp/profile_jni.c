#include <jni.h>
#include <pthread.h>
#include <string.h>
#include "cn_profile.h"

#define METHOD(name) Java_zone_routeforge_clashnext_android_NativeProfile_##name

typedef struct { jbyteArray array; uint8_t *ptr; jsize len; } Bytes;
static Bytes borrow(JNIEnv *env, jbyteArray array, jsize max) {
    Bytes b = {.array = array};
    if (array && (b.len = (*env)->GetArrayLength(env, array)) > 0 && b.len <= max)
        b.ptr = (uint8_t *)(*env)->GetByteArrayElements(env, array, NULL);
    return b;
}
static void release(JNIEnv *env, Bytes b) {
    if (b.ptr) (*env)->ReleaseByteArrayElements(env, b.array, (jbyte *)b.ptr, JNI_ABORT);
}
static jbyteArray result(JNIEnv *env, char *json) {
    if (!json) return NULL;
    size_t n = strlen(json);
    jbyteArray out = n <= INT32_MAX ? (*env)->NewByteArray(env, (jsize)n) : NULL;
    if (out) (*env)->SetByteArrayRegion(env, out, 0, (jsize)n, (const jbyte *)json);
    cn_json_free(json);
    return out;
}
JNIEXPORT jbyteArray JNICALL METHOD(inspect)(JNIEnv *env, jobject self, jint fmt, jbyteArray p) {
    Bytes b = borrow(env, p, CN_MAX_PROFILE_BYTES);
    char *json = b.ptr ? cn_profile_inspect_json(fmt, b.ptr, b.len, NULL, 0) : NULL;
    release(env, b);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(diff)(JNIEnv *env, jobject self, jint old_fmt, jbyteArray old,
                                         jint new_fmt, jbyteArray next) {
    Bytes a = borrow(env, old, CN_MAX_PROFILE_BYTES);
    Bytes b = a.ptr ? borrow(env, next, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    char *json = b.ptr ? cn_profile_diff_json(old_fmt, a.ptr, a.len, new_fmt, b.ptr, b.len) : NULL;
    release(env, a); release(env, b);
    return result(env, json);
}
JNIEXPORT jbyteArray JNICALL METHOD(estimate)(JNIEnv *env, jobject self, jint fmt, jbyteArray p,
                                              jbyteArray target, jint port, jboolean udp) {
    Bytes b = borrow(env, p, CN_MAX_PROFILE_BYTES);
    Bytes t = b.ptr ? borrow(env, target, 255) : (Bytes){0};
    char *json = t.ptr && port >= 0 && port <= UINT16_MAX ?
        cn_profile_trace_json(fmt, b.ptr, b.len, t.ptr, t.len, port, udp) : NULL;
    release(env, t); release(env, b);
    return result(env, json);
}

// Rust can finish asynchronous shutdown after close returns. A callback captures a
// generation number, never a pointer to freed memory or a thread-local JNIEnv.
static JavaVM *vm;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t generation;
static jobject service;
static jmethodID protect_fd;
static CNTunHandle current;
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *java_vm, void *reserved) {
    vm = java_vm;
    return JNI_VERSION_1_6;
}
static bool protect_socket(void *token, int32_t fd) {
    JNIEnv *env = NULL;
    jint state = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    bool attach = state == JNI_EDETACHED;
    if (attach && (*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return false;
    if (!attach && state != JNI_OK) return false;
    pthread_mutex_lock(&lock);
    jobject owner = service && generation == (uintptr_t)token ? (*env)->NewLocalRef(env, service) : NULL;
    jmethodID method = protect_fd;
    pthread_mutex_unlock(&lock);
    bool ok = owner && (*env)->CallBooleanMethod(env, owner, method, (jint)fd);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ok = false; }
    if (owner) (*env)->DeleteLocalRef(env, owner);
    if (attach) (*vm)->DetachCurrentThread(vm);
    return ok;
}
JNIEXPORT jlong JNICALL METHOD(open)(JNIEnv *env, jobject self, jobject vpn, jbyteArray profile, jint mtu) {
    Bytes p = borrow(env, profile, CN_MAX_PROFILE_BYTES);
    if (!p.ptr) return 0;
    jclass cls = (*env)->GetObjectClass(env, vpn);
    jmethodID method = cls ? (*env)->GetMethodID(env, cls, "protect", "(I)Z") : NULL;
    uintptr_t token = 0;
    pthread_mutex_lock(&lock);
    if (method && !service && generation < UINTPTR_MAX && (service = (*env)->NewGlobalRef(env, vpn))) {
        protect_fd = method;
        token = ++generation;
    }
    pthread_mutex_unlock(&lock);
    CNTunHandle h = token ? cn_tun_open_with_protect(p.ptr, p.len, NULL, 0, mtu, 1, protect_socket, (void *)token) : 0;
    release(env, p);
    if (token) {
        pthread_mutex_lock(&lock);
        current = h;
        if (!h) { (*env)->DeleteGlobalRef(env, service); service = NULL; }
        pthread_mutex_unlock(&lock);
    }
    return (jlong)h;
}
JNIEXPORT void JNICALL METHOD(close)(JNIEnv *env, jobject self, jlong handle) {
    CNTunHandle h = (CNTunHandle)handle;
    pthread_mutex_lock(&lock);
    if (h && current == h) {
        (*env)->DeleteGlobalRef(env, service);
        service = NULL;
        current = 0;
    }
    pthread_mutex_unlock(&lock);
    cn_tun_close(&h);
}
JNIEXPORT jint JNICALL METHOD(send)(JNIEnv *env, jobject self, jlong h, jbyteArray buf, jint len) {
    uint8_t frame[9000];
    if (!buf || len < 1 || len > sizeof(frame) || len > (*env)->GetArrayLength(env, buf)) return -1;
    (*env)->GetByteArrayRegion(env, buf, 0, len, (jbyte *)frame);
    return cn_tun_send_packet(h, frame, len);
}
JNIEXPORT jint JNICALL METHOD(receive)(JNIEnv *env, jobject self, jlong h, jbyteArray buf) {
    uint8_t frame[9000]; size_t len = 0;
    jsize cap = buf ? (*env)->GetArrayLength(env, buf) : 0;
    if (cap < 1280 || cap > sizeof(frame)) return -1;
    int status = cn_tun_recv_packet(h, frame, cap, &len);
    if (status) return status == 1 ? 0 : status;
    if (len > cap || len == 0) return -1;
    (*env)->SetByteArrayRegion(env, buf, 0, (jsize)len, (jbyte *)frame);
    return (jint)len;
}
JNIEXPORT jbyteArray JNICALL METHOD(snapshot)(JNIEnv *env, jobject self, jlong h) {
    return result(env, cn_tun_snapshot_json(h));
}
JNIEXPORT jbyteArray JNICALL METHOD(observed)(JNIEnv *env, jobject self, jlong h, jlong id) {
    return id > 0 ? result(env, cn_tun_trace_json(h, NULL, 0, 0, id)) : NULL;
}
JNIEXPORT jint JNICALL METHOD(mode)(JNIEnv *env, jobject self, jlong h, jint mode) {
    return cn_tun_set_mode(h, mode);
}
JNIEXPORT jint JNICALL METHOD(select)(JNIEnv *env, jobject self, jlong h, jbyteArray group, jbyteArray member) {
    Bytes g = borrow(env, group, CN_MAX_PROFILE_BYTES);
    Bytes m = g.ptr ? borrow(env, member, CN_MAX_PROFILE_BYTES) : (Bytes){0};
    int status = m.ptr ? cn_tun_select_group(h, g.ptr, g.len, m.ptr, m.len) : -1;
    release(env, g); release(env, m);
    return status;
}
JNIEXPORT void JNICALL METHOD(trim)(JNIEnv *env, jobject self, jlong h) { cn_tun_memory_warning(h); }
