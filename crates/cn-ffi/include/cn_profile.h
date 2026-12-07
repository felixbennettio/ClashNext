#ifndef CN_PROFILE_H
#define CN_PROFILE_H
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

/* Free an unmodified JSON result exactly once. NULL is accepted. */
void cn_json_free(char *json);

/* Compiles ordered profile rules into a deterministic SHA-256 `CNRB` v1 binary file. */
uint32_t cn_compile_cnrb_file(uint32_t format, const uint8_t *profile, size_t profile_len, const uint8_t *out_path, size_t out_path_len, uint32_t *rule_count);

/* Returns an owned decision JSON object from a SHA-256-verified CNRB file, or
 * NULL on failure. Keep the file stable during the call. Path is nonempty UTF-8 up to
 * CN_MAX_PROFILE_BYTES, destination 1–255 UTF-8 bytes, port 0 if
 * unspecified, is_udp 0 (TCP) or 1 (UDP). Release with cn_json_free. */
char *cn_cnrb_query_json(const uint8_t *path, size_t path_len, const uint8_t *destination,
                         size_t destination_len, uint16_t dst_port, int32_t is_udp);

/* IPv4 addresses are octets in wire order; port and MTU are host-order values. */
typedef struct {
    uint8_t endpoint[4], interface_addr[4], routed_host[4];
    uint16_t port, mtu;
} CNSplitRoute;

/* Selects one UTF-8 node name; route is unchanged on failure. No keys are returned. */
uint32_t cn_split_route(const uint8_t *bytes, size_t len, const uint8_t *name, size_t name_len, CNSplitRoute *route);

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
/* Opens a Clash YAML TUN runtime. If DNS is enabled, configure one nameserver
 * and one direct-nameserver. The optional UTF-8 CNRB path is NULL/0 when unused.
 * MTU must be 1280–9000, sniff must be 0 or 1. Returns 0 on failure. */
uint64_t cn_tun_open(const uint8_t *profile, size_t profile_len,
                     const uint8_t *cnrb_path, size_t cnrb_path_len,
                     uint16_t mtu, uint8_t sniff);

/* Status: 0 success, 1 would block, -1 invalid input or handle, -2 stopped/error.
 * Packets are raw IPv4/IPv6. Send copies the packet into a bounded queue.
 * Receive requires at least MTU bytes and modifies output only on success. */
int32_t cn_tun_send_packet(uint64_t handle, const uint8_t *packet, size_t len);
int32_t cn_tun_recv_packet(uint64_t handle, uint8_t *out, size_t cap, size_t *out_len);
int32_t cn_tun_memory_warning(uint64_t handle);
/* Returns owned NUL-terminated Contract v2 snapshot JSON (`tun_active: true`) for a live TUN
 * handle, or NULL on invalid/closed handle. Release with cn_json_free. */
char *cn_tun_snapshot_json(CNTunHandle handle);
/* Removes the handle and clears the caller's slot. A zero slot is already closed. */
int32_t cn_tun_close(uint64_t *handle);

#ifdef __APPLE__
typedef struct CNMeshSession CNMeshSession;
/* Serialize all calls on one queue. Open is local readiness, not a handshake. */
CNMeshSession *cn_session_open(const uint8_t *profile, size_t len, const uint8_t *name, size_t name_len);
/* Optional route output is written only when opening succeeds. */
CNMeshSession *cn_session_open_with_route(const uint8_t *profile, size_t len, const uint8_t *name, size_t name_len, CNSplitRoute *route);
/* 0: success, 1: invalid input, 2: stopped/error, 3: would block. */
uint32_t cn_session_send(CNMeshSession *session, const uint8_t *packet, size_t len);
/* Supply at least the configured MTU; no output is modified on failure. */
uint32_t cn_session_recv(CNMeshSession *session, uint8_t *packet, size_t capacity, size_t *len);
/* Consumes and clears the caller's sole owning handle. */
uint32_t cn_session_stop(CNMeshSession **session);
#endif

#ifdef __cplusplus
}
#endif
#endif
