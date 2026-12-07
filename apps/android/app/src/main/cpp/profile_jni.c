#include <jni.h>
#include <string.h>

#include "cn_profile.h"

JNIEXPORT jbyteArray JNICALL
Java_zone_routeforge_clashnext_android_NativeProfile_inspect(
    JNIEnv *env, jobject instance, jbyteArray profile, jint length
) {
    (void)instance;
    if (profile == NULL || length < 0 || (uint32_t)length > CN_MAX_PROFILE_BYTES ||
        length > (*env)->GetArrayLength(env, profile)) {
        return NULL;
    }
    jbyte *bytes = (*env)->GetByteArrayElements(env, profile, NULL);
    if (bytes == NULL) return NULL;
    char *json = cn_profile_inspect_json(CN_FORMAT_CLASH, (const uint8_t *)bytes,
                                         (size_t)length, NULL, 0);
    (*env)->ReleaseByteArrayElements(env, profile, bytes, JNI_ABORT);
    if (json == NULL) return NULL;
    size_t size = strlen(json);
    jbyteArray result = size <= INT32_MAX ? (*env)->NewByteArray(env, (jsize)size) : NULL;
    if (result != NULL) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)size, (const jbyte *)json);
    }
    cn_json_free(json);
    return result;
}
