#include <jni.h>

#include "cn_profile.h"

JNIEXPORT jint JNICALL
Java_zone_routeforge_clashnext_android_NativeProfile_summarize(
    JNIEnv *env, jobject instance, jbyteArray profile, jint length, jlongArray counts
) {
    (void)instance;
    if (profile == NULL || counts == NULL || length <= 0 ||
        length > (*env)->GetArrayLength(env, profile) ||
        (*env)->GetArrayLength(env, counts) != 3) {
        return -1;
    }

    jbyte *bytes = (*env)->GetByteArrayElements(env, profile, NULL);
    if (bytes == NULL) {
        return -1;
    }

    uint32_t nodes = 0;
    uint32_t groups = 0;
    uint32_t rules = 0;
    uint32_t status = cn_profile_summary(
        (const uint8_t *)bytes, (size_t)length, &nodes, &groups, &rules
    );
    (*env)->ReleaseByteArrayElements(env, profile, bytes, JNI_ABORT);

    if (status == 0) {
        const jlong summary[] = {nodes, groups, rules};
        (*env)->SetLongArrayRegion(env, counts, 0, 3, summary);
    }
    return (jint)status;
}
