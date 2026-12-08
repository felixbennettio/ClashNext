#ifndef CN_PROFILE_H
#define CN_PROFILE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define CN_FORMAT_CLASH 0u
#define CN_FORMAT_SURGE 1u
#define CN_FORMAT_SINGBOX 2u

#define CN_MODE_RULE 0u
#define CN_MODE_GLOBAL 1u
#define CN_MODE_DIRECT 2u

#define CN_MAX_PROFILE_BYTES 8388608u

/* Returns owned, NUL-terminated UTF-8 JSON for an offline inspection. Pass NULL/0
 * for an omitted destination. A supplied destination must be 1–255 UTF-8 bytes.
 * A NULL profile with length zero means an empty profile. NULL with a nonzero
 * length is an ABI error and returns NULL. Oversize profiles yield input_too_large
 * without reading profile bytes. Release each returned pointer with cn_json_free. */
char *cn_profile_inspect_json(uint32_t format, const uint8_t *profile, size_t len,
                              const uint8_t *destination, size_t destination_len);

/* Returns owned, NUL-terminated Contract v2 offline route trace JSON (`RouteTraceV2`,
 * `origin = "offline_profile"`). `destination` must be non-null (1–255 UTF-8 bytes),
 * `port` may be 0 when unspecified, and `is_udp` must be 0 (TCP) or 1 (UDP).
 * Release each non-null pointer with cn_json_free. */
char *cn_profile_trace_json(uint32_t format, const uint8_t *profile, size_t len,
                            const uint8_t *destination, size_t destination_len,
                            uint16_t port, int32_t is_udp);

/* Returns owned, NUL-terminated Contract v2 static profile diff JSON (`ProfileDiffV2`,
 * `origin = "offline_profile"`) comparing two profiles and built-in sample targets.
 * Release each non-null pointer with cn_json_free. */
char *cn_profile_diff_json(uint32_t old_format, const uint8_t *old_ptr, size_t old_len,
                           uint32_t new_format, const uint8_t *new_ptr, size_t new_len);

/* Free an unmodified JSON result exactly once. NULL is accepted. */
void cn_json_free(char *json);

/* Compiles ordered profile rules into a deterministic SHA-256 `CNRB` v1 binary file. */
uint32_t cn_compile_cnrb_file(uint32_t format, const uint8_t *profile, size_t profile_len,
                              const uint8_t *out_path, size_t out_path_len, uint32_t *rule_count);

/* Returns an owned decision JSON object from a SHA-256-verified CNRB file, or
 * NULL on failure. Keep the file stable during the call. Path is nonempty UTF-8 up to
 * CN_MAX_PROFILE_BYTES, destination 1–255 UTF-8 bytes, port 0 if
 * unspecified, is_udp 0 (TCP) or 1 (UDP). Release with cn_json_free. */
char *cn_cnrb_query_json(const uint8_t *path, size_t path_len, const uint8_t *destination,
                         size_t destination_len, uint16_t dst_port, int32_t is_udp);

typedef struct CNRuntimeHandle CNRuntimeHandle;

typedef struct {
    uint64_t total_connections;
    uint64_t rejected_connections;
    uint64_t bytes_uploaded;
    uint64_t bytes_downloaded;
    uint32_t active_connections;
    uint32_t rule_count;
} CNRuntimeStats;

/* Opens a reloadable dataplane runtime (optionally backed by a memory-mapped `CNRB` file and/or loopback Mixed listener). */
CNRuntimeHandle *cn_runtime_open(
    uint32_t format,
    const uint8_t *profile,
    size_t profile_len,
    const uint8_t *cnrb_path,
    size_t cnrb_path_len,
    int enable_dns,
    uint16_t listen_port,
    uint16_t *bound_port
);

uint32_t cn_runtime_select_group(
    const CNRuntimeHandle *handle,
    const uint8_t *group,
    size_t group_len,
    const uint8_t *member,
    size_t member_len
);

uint32_t cn_runtime_reload(
    const CNRuntimeHandle *handle,
    uint32_t format,
    const uint8_t *profile,
    size_t profile_len,
    const uint8_t *cnrb_path,
    size_t cnrb_path_len
);

uint32_t cn_runtime_stats(const CNRuntimeHandle *handle, CNRuntimeStats *out);

uint32_t cn_runtime_get_mode(const CNRuntimeHandle *handle, uint32_t *out_mode);
uint32_t cn_runtime_set_mode(const CNRuntimeHandle *handle, uint32_t mode);

/* Shrinks dynamic caches (such as Fake-IP mappings) under OS memory pressure. */
uint32_t cn_runtime_memory_warning(const CNRuntimeHandle *handle, size_t *evicted_entries);

/* Returns owned NUL-terminated Contract v2 runtime snapshot JSON, or NULL on invalid handle.
 * Release with cn_json_free. */
char *cn_runtime_snapshot_json(const CNRuntimeHandle *handle);

/* Returns owned NUL-terminated Contract v2 live route trace JSON, or NULL on invalid input.
 * Pass port 0 when unspecified. Release with cn_json_free. */
char *cn_runtime_trace_json(
    const CNRuntimeHandle *handle,
    const uint8_t *target_ptr,
    size_t target_len,
    uint16_t port
);

/* Routes a raw IPv4+UDP L3 packet through the runtime and writes the checksummed L3 reply frame. */
uint32_t cn_runtime_exchange_ipv4_udp(
    const CNRuntimeHandle *handle,
    const uint8_t *frame,
    size_t frame_len,
    uint16_t mtu,
    uint32_t timeout_ms,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/* Stops any background listener, releases the runtime, and clears `*handle`. */
uint32_t cn_runtime_close(CNRuntimeHandle **handle);

typedef uint64_t CNTunHandle;

#if defined(__clang__)
typedef bool (* _Nullable CNSocketProtectFn)(void * _Nullable ctx, int32_t fd);
#else
typedef bool (*CNSocketProtectFn)(void *ctx, int32_t fd);
#endif

/* Opens a userspace L3 TUN runtime (`UserspaceTunEngine`). If DNS is enabled, configure one
 * nameserver and one direct-nameserver. The optional UTF-8 CNRB path is NULL/0 when unused.
 * MTU must be 1280–9000, sniff must be 0 or 1. When `protect_fn` is non-null on Unix targets,
 * every outbound socket fd is passed to `protect_fn(protect_ctx, fd)` before connect/bind.
 * Returns 0 on failure. */
CNTunHandle cn_tun_open_with_protect(const uint8_t *profile, size_t profile_len,
                                     const uint8_t *cnrb_path, size_t cnrb_path_len,
                                     uint16_t mtu, uint8_t sniff,
                                     CNSocketProtectFn protect_fn, void *protect_ctx);

CNTunHandle cn_tun_open(const uint8_t *profile, size_t profile_len,
                        const uint8_t *cnrb_path, size_t cnrb_path_len,
                        uint16_t mtu, uint8_t sniff);

/* Status: 0 success, 1 would block, -1 invalid input or handle, -2 stopped/error.
 * Packets are raw IPv4/IPv6. Send copies the packet into a bounded queue.
 * Receive requires at least MTU bytes and modifies output only on success. */
int32_t cn_tun_send_packet(CNTunHandle handle, const uint8_t *packet, size_t len);
int32_t cn_tun_recv_packet(CNTunHandle handle, uint8_t *out, size_t cap, size_t *out_len);
int32_t cn_tun_set_mode(CNTunHandle handle, uint32_t mode);
int32_t cn_tun_select_group(CNTunHandle handle, const uint8_t *group_ptr, size_t group_len,
                            const uint8_t *member_ptr, size_t member_len);
/* Returns owned NUL-terminated Contract v2 live route trace JSON for a TUN session,
 * tracing either `conn_id != 0` or `target_ptr` (`1..=255` bytes). Release with cn_json_free. */
char *cn_runtime_trace_query_json(const CNRuntimeHandle *handle, const uint8_t *target_ptr,
                                  size_t target_len, uint16_t port, uint8_t udp, uint64_t conn_id);
char *cn_tun_trace_query_json(CNTunHandle handle, const uint8_t *target_ptr, size_t target_len,
                              uint16_t port, uint8_t udp, uint64_t conn_id);
char *cn_tun_trace_json(CNTunHandle handle, const uint8_t *target_ptr, size_t target_len,
                        uint16_t port, uint64_t conn_id);
int32_t cn_tun_memory_warning(CNTunHandle handle);
/* Returns owned NUL-terminated Contract v2 snapshot JSON (`tun_active: true`) for a live TUN
 * handle, or NULL on invalid/closed handle. Release with cn_json_free. */
char *cn_tun_snapshot_json(CNTunHandle handle);
/* Removes the handle and clears the caller's slot. A zero slot is already closed. */
int32_t cn_tun_close(CNTunHandle *handle);

#ifdef __cplusplus
}
#endif
#endif
