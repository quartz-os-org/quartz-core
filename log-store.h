#ifndef QUARTZ_LOG_STORE_H
#define QUARTZ_LOG_STORE_H

#include <stddef.h>

enum { QUARTZ_BOOT_LOG_LIMIT = 1024 * 1024 };

int quartz_log_open(const char *directory, const char *boot_id);
int quartz_log_append(int fd, const char *record, size_t length);
int quartz_log_reader(const char *directory, int previous);
int quartz_log_read(const char *directory, int previous);

#endif
