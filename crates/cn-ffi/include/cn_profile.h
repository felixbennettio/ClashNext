#ifndef CN_PROFILE_H
#define CN_PROFILE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Outputs exclude built-in nodes and remain unchanged on failure. */
uint32_t cn_profile_summary(const uint8_t *bytes, size_t len, uint32_t *nodes, uint32_t *groups, uint32_t *rules);
#ifdef __cplusplus
}
#endif
#endif
