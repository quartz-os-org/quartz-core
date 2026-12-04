#define _POSIX_C_SOURCE 200809L

#include "log-store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checked_fd(int fd, int directory)
{
    if (fd < 0)
        return -1;
    struct stat info;
    if (fstat(fd, &info) == 0 && info.st_uid == geteuid() &&
        !(info.st_mode & 0077) &&
        (directory ? S_ISDIR(info.st_mode) : S_ISREG(info.st_mode) && info.st_nlink == 1))
        return fd;
    close(fd);
    errno = EACCES;
    return -1;
}

static int open_record(int dir, const char *name, int flags)
{
    return checked_fd(openat(dir, name, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600), 0);
}

static int write_all(int fd, const char *data, size_t size)
{
    while (size) {
        ssize_t count = write(fd, data, size);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        data += count;
        size -= (size_t)count;
    }
    return 0;
}

int quartz_log_open(const char *directory, const char *boot_id)
{
    char header[64];
    int length = snprintf(header, sizeof header, "boot %s\n", boot_id);
    if (length < 0 || length >= (int)sizeof header) {
        errno = EINVAL;
        return -1;
    }
    if (mkdir(directory, 0700) < 0 && errno != EEXIST)
        return -1;
    int dir = checked_fd(open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), 1);
    if (dir < 0)
        return -1;

    int fd = open_record(dir, "current", O_RDWR | O_APPEND);
    if (fd >= 0) {
        char existing[sizeof header];
        ssize_t count = pread(fd, existing, (size_t)length, 0);
        if (count == length && memcmp(existing, header, (size_t)length) == 0)
            goto done;
        close(fd);
        fd = -1;
        if (count != length || memcmp(existing, "boot ", 5) != 0 || existing[length - 1] != '\n') {
            errno = EIO;
            goto done;
        }
        if (renameat(dir, "current", dir, "previous") < 0)
            goto done;
    } else if (errno != ENOENT) {
        goto done;
    }

    /* Only a boot ID change rotates the store. A core restart appends. */
    fd = open_record(dir, "current", O_RDWR | O_APPEND | O_CREAT | O_EXCL);
    if (fd >= 0 && write_all(fd, header, (size_t)length) < 0) {
        int error = errno;
        close(fd);
        (void)unlinkat(dir, "current", 0);
        errno = error;
        fd = -1;
    }

done:
    close(dir);
    return fd;
}

int quartz_log_append(int fd, const char *record, size_t length)
{
    struct stat info;
    if (fstat(fd, &info) < 0)
        return -1;
    if (info.st_size >= QUARTZ_BOOT_LOG_LIMIT ||
        length > (size_t)(QUARTZ_BOOT_LOG_LIMIT - info.st_size)) {
        errno = EFBIG;
        return -1;
    }
    return write_all(fd, record, length);
}

int quartz_log_reader(const char *directory, int previous)
{
    int dir = checked_fd(open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), 1);
    if (dir < 0)
        return -1;
    int fd = open_record(dir, previous ? "previous" : "current", O_RDONLY);
    close(dir);
    return fd;
}

int quartz_log_read(const char *directory, int previous)
{
    int fd = quartz_log_reader(directory, previous);
    if (fd < 0)
        return -1;
    char buffer[4096];
    ssize_t size;
    do {
        size = read(fd, buffer, sizeof buffer);
        if (size > 0 && write_all(STDOUT_FILENO, buffer, (size_t)size) < 0)
            size = -1;
    } while (size > 0 || (size < 0 && errno == EINTR));
    close(fd);
    return size == 0 ? 0 : -1;
}
