#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool pump_start(int fd, const uint8_t *profile, size_t length);
char *pump_snapshot(void);
bool pump_select(const char *group, size_t glen, const char *member, size_t mlen);
char *pump_trace(uint64_t id);
void pump_stop(void);
