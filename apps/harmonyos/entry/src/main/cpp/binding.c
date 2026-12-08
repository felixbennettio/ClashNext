#include <napi/native_api.h>
#include "cn_profile.h"
#include "pump.h"
#include <stdlib.h>

static napi_value error(napi_env env, const char *message) {
    napi_throw_error(env, NULL, message);
    return NULL;
}

static bool profile_arg(napi_env env, napi_value arg, void **data, size_t *length) {
    return napi_get_arraybuffer_info(env, arg, data, length) == napi_ok &&
           *data && *length && *length <= CN_MAX_PROFILE_BYTES;
}

static napi_value owned_json(napi_env env, char *json) {
    if (!json) return error(env, "Native result unavailable");
    napi_value value;
    napi_status status = napi_create_string_utf8(env, json, NAPI_AUTO_LENGTH, &value);
    cn_json_free(json);
    return status == napi_ok ? value : error(env, "Unable to return native result");
}

static napi_value inspect(napi_env env, napi_callback_info info) {
    napi_value args[1];
    size_t count = 1, length;
    void *bytes;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 1 ||
        !profile_arg(env, args[0], &bytes, &length)) return error(env, "Invalid Clash profile");
    return owned_json(env, cn_profile_inspect_json(CN_FORMAT_CLASH, bytes, length, NULL, 0));
}

static napi_value trace(napi_env env, napi_callback_info info) {
    napi_value args[2];
    size_t count = 2, length, host_length;
    void *bytes;
    char host[256];
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        !profile_arg(env, args[0], &bytes, &length) ||
        napi_get_value_string_utf8(env, args[1], NULL, 0, &host_length) != napi_ok ||
        !host_length || host_length >= sizeof(host) ||
        napi_get_value_string_utf8(env, args[1], host, sizeof(host), &host_length) != napi_ok)
        return error(env, "Enter a destination of 1–255 UTF-8 bytes");
    return owned_json(env, cn_profile_trace_json(CN_FORMAT_CLASH, bytes, length,
                                                  (const uint8_t *)host, host_length, 0, 0));
}

static napi_value start(napi_env env, napi_callback_info info) {
    napi_value args[2], result;
    size_t count = 2, length;
    int32_t fd;
    void *bytes;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
        napi_get_value_int32(env, args[0], &fd) != napi_ok || fd < 0 ||
        !profile_arg(env, args[1], &bytes, &length) || !pump_start(fd, bytes, length))
        return error(env, "Unable to start TUN runtime");
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value snapshot(napi_env env, napi_callback_info info) {
    return owned_json(env, pump_snapshot());
}

static char *name_arg(napi_env env, napi_value value, size_t *length) {
    if (napi_get_value_string_utf8(env, value, NULL, 0, length) != napi_ok ||
        !*length || *length > CN_MAX_PROFILE_BYTES) return NULL;
    char *text = malloc(*length + 1);
    if (text && napi_get_value_string_utf8(env, value, text, *length + 1, length) != napi_ok) {
        free(text);
        return NULL;
    }
    return text;
}

static napi_value select_group(napi_env env, napi_callback_info info) {
    napi_value args[2], result;
    size_t count = 2, glen, mlen;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2)
        return error(env, "Expected group and member");
    char *group = name_arg(env, args[0], &glen);
    char *member = name_arg(env, args[1], &mlen);
    bool ok = group && member && pump_select(group, glen, member, mlen);
    free(group);
    free(member);
    return napi_get_boolean(env, ok, &result) == napi_ok ? result : NULL;
}

static napi_value trace_connection(napi_env env, napi_callback_info info) {
    napi_value arg;
    size_t count = 1;
    double id;
    if (napi_get_cb_info(env, info, &count, &arg, NULL, NULL) != napi_ok || count != 1 ||
        napi_get_value_double(env, arg, &id) != napi_ok || !(id >= 1 && id <= 9007199254740991.0) ||
        (double)(uint64_t)id != id) return error(env, "Invalid connection ID");
    return owned_json(env, pump_trace((uint64_t)id));
}

static napi_value stop(napi_env env, napi_callback_info info) {
    napi_value result;
    pump_stop();
    return napi_get_undefined(env, &result) == napi_ok ? result : NULL;
}

static napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor methods[] = {
        { .utf8name = "inspect", .method = inspect },
        { .utf8name = "trace", .method = trace },
        { .utf8name = "start", .method = start },
        { .utf8name = "snapshot", .method = snapshot },
        { .utf8name = "selectGroup", .method = select_group },
        { .utf8name = "traceConnection", .method = trace_connection },
        { .utf8name = "stop", .method = stop },
    };
    return napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods) == napi_ok
        ? exports : error(env, "Cannot register native methods");
}

static napi_module module = { .nm_version = 1, .nm_register_func = init, .nm_modname = "clashnext" };
__attribute__((constructor, visibility("default"))) void RegisterClashNext(void) {
    napi_module_register(&module);
}
