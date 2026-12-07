#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool pump_start(int fd, const uint8_t *profile, size_t length);
char *pump_snapshot(void);
void pump_stop(void);
