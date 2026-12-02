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
#ifdef __cplusplus
}
#endif
#endif
