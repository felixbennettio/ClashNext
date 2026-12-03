#ifndef CN_PROFILE_H
#define CN_PROFILE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Outputs exclude built-in nodes and remain unchanged on failure. */
uint32_t cn_profile_summary(const uint8_t *bytes, size_t len, uint32_t *nodes, uint32_t *groups, uint32_t *rules);
/* IPv4 addresses are octets in wire order; port and MTU are host-order values. */
typedef struct {
    uint8_t endpoint[4], interface_addr[4], routed_host[4];
    uint16_t port, mtu;
} CNSplitRoute;
/* Selects one UTF-8 node name; route is unchanged on failure. No keys are returned. */
uint32_t cn_split_route(const uint8_t *bytes, size_t len, const uint8_t *name, size_t name_len, CNSplitRoute *route);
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
