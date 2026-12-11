#define _GNU_SOURCE
#include "control.h"
#include "local.h"
#include "log-store.h"
#include "policy.h"
#include "quartz.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static quartz_result dispatch_scoped(int supervisor, unsigned char operation, const char *id,
                                     const unsigned char *uid, const unsigned char *session,
                                     unsigned char *reply)
{
    unsigned char request[GARNET_REQUEST_SIZE] = {GARNET_VERSION, operation};
    unsigned char response[GARNET_REPLY_SIZE];
    if (id)
        memcpy(request + GARNET_ID, id, strlen(id));
    if (uid)
        memcpy(request + GARNET_UID, uid, 4);
    if (session)
        memcpy(request + GARNET_SCOPE, session, 4);
    struct pollfd event = {supervisor, POLLIN, 0};
    if (send(supervisor, request, sizeof request, MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof request ||
        poll(&event, 1, 1000) != 1 ||
        recv(supervisor, response, sizeof response, MSG_TRUNC | MSG_DONTWAIT) != sizeof response ||
        response[0] != GARNET_VERSION || response[1] > GARNET_EVENT_GAP) {
        /* Restart the private channel if its request/reply state is unknown. */
        fputs("quartz-core: garnet channel lost\n", stderr);
        exit(1);
    }
    reply[2] = response[2];
    reply[3] = response[3];
    if (operation == GARNET_PROCESS_SCOPE && response[1] == GARNET_OK)
        memcpy(reply + QUARTZ_LOCAL_REPLY_SIZE, response + GARNET_REPLY_SCOPE, 4);
    switch (response[1]) {
    case GARNET_OK: return QUARTZ_OK;
    case GARNET_NOT_FOUND: return QUARTZ_NOT_FOUND;
    case GARNET_INVALID: return QUARTZ_INVALID;
    default: return QUARTZ_UNAVAILABLE;
    }
}

static quartz_result dispatch(int supervisor, unsigned char operation, const char *id,
                              unsigned char *reply)
{
    return dispatch_scoped(supervisor, operation, id, NULL, NULL, reply);
}

static quartz_result policy_request(const struct ucred *peer,
                                    const struct quartz_local_request *request)
{
    if (geteuid() != 0)
        return QUARTZ_UNAVAILABLE;
    if (request->operation == QUARTZ_LOCAL_POLICY_CHECK)
        return corundum_policy_check(peer->uid, peer->pid, request->id, false);
    if (request->operation == QUARTZ_LOCAL_POLICY_APPROVE) {
        char *end;
        errno = 0;
        long target = strtol(request->id, &end, 10);
        if (errno || end == request->id || *end != ':' || target <= 1 || target > INT_MAX)
            return QUARTZ_INVALID;
        return corundum_policy_approve(peer->uid, (pid_t)target, end + 1);
    }

    const char *hostname = request->id;
    size_t length = strlen(hostname);
    if (!length || hostname[0] == '-' || hostname[length - 1] == '-' ||
        strspn(hostname, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != length)
        return QUARTZ_INVALID;
    quartz_result decision = corundum_policy_check(peer->uid, peer->pid,
                                                    QUARTZ_LOCAL_POLICY_HOSTNAME, true);
    if (decision != QUARTZ_OK)
        return decision;
    return sethostname(hostname, length) == 0 ? QUARTZ_OK : QUARTZ_UNAVAILABLE;
}

static void send_log_reply(int client, unsigned char *reply, int fd)
{
    struct iovec vector = {reply, QUARTZ_LOCAL_REPLY_SIZE};
    union {
        struct cmsghdr alignment;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary = {0};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
                             .msg_control = ancillary.bytes,
                             .msg_controllen = sizeof ancillary.bytes};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &fd, sizeof fd);
    (void)sendmsg(client, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
}

enum { SESSION_LIMIT = 64 };

struct session_entry {
    uint32_t uid;
    uint32_t id;
};

struct session_registry {
    uint32_t last_id;
    struct session_entry entries[SESSION_LIMIT];
};

static uint32_t decode_u32(const unsigned char *wire)
{
    uint32_t value;
    memcpy(&value, wire, sizeof value);
    return ntohl(value);
}

static struct session_entry *find_session(struct session_registry *registry,
                                          uint32_t uid, uint32_t id)
{
    for (size_t i = 0; i < SESSION_LIMIT; ++i) {
        struct session_entry *entry = &registry->entries[i];
        if (entry->id == id && (!id || entry->uid == uid))
            return entry;
    }
    return NULL;
}

/* Keep registration across a core restart, but clear it on reboot with /run.
 * The locked backing file belongs to core and is never opened by garnet. */
static struct session_registry *open_session_registry(const char *socket_path)
{
    char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 16];
    snprintf(path, sizeof path, "%s.sessions", socket_path);
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return NULL;

    struct stat status;
    if (fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) || status.st_uid != 0 ||
        (status.st_mode & 0777) != 0600 || flock(fd, LOCK_EX | LOCK_NB) < 0 ||
        (status.st_size != sizeof(struct session_registry) &&
         (status.st_size != 0 || ftruncate(fd, sizeof(struct session_registry)) < 0))) {
        close(fd);
        return NULL;
    }

    void *state = mmap(NULL, sizeof(struct session_registry), PROT_READ | PROT_WRITE,
                       MAP_SHARED, fd, 0);
    if (state == MAP_FAILED) {
        close(fd);
        return NULL;
    }
    /* Keep the descriptor open to hold the single-writer lock. */
    return state;
}

static bool prepare_user_runtime(uint32_t uid)
{
    if (mkdir("/run/user", 0755) < 0 && errno != EEXIST)
        return false;
    int parent = open("/run/user", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0)
        return false;
    struct stat info;
    bool success = false;
    if (fstat(parent, &info) < 0 || info.st_uid != 0 || (info.st_mode & 0022))
        goto done;

    char name[16];
    snprintf(name, sizeof name, "%u", uid);
    bool created = mkdirat(parent, name, 0700) == 0;
    if (!created && errno != EEXIST)
        goto done;
    int runtime = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (runtime >= 0) {
        /* Do not repair an existing directory with the wrong owner or mode. */
        success = (!created || (fchmod(runtime, 0700) == 0 && fchown(runtime, uid, 0) == 0)) &&
                  fstat(runtime, &info) == 0 && info.st_uid == uid && (info.st_mode & 07777) == 0700;
        close(runtime);
    }
    if (created && !success)
        (void)unlinkat(parent, name, AT_REMOVEDIR);

done:
    close(parent);
    return success;
}

/* The graphical scope has drained before this runs. Use a directory
 * descriptor so paths under a user-controlled runtime cannot redirect us. */
static bool clear_wayland_endpoints(struct session_registry *registry, uint32_t uid)
{
    for (size_t i = 0; i < SESSION_LIMIT; ++i)
        if (registry->entries[i].id && registry->entries[i].uid == uid)
            return true;

    char path[32];
    snprintf(path, sizeof path, "/run/user/%u", uid);
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT;

    struct stat info;
    DIR *directory = fdopendir(fd);
    if (!directory) {
        close(fd);
        return false;
    }
    bool success = fstat(fd, &info) == 0 && info.st_uid == uid &&
                   (info.st_mode & 07777) == 0700;
    while (success) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (!entry) {
            success = errno == 0;
            break;
        }
        if (strncmp(entry->d_name, "wayland-", 8) != 0)
            continue;
        const char *number = entry->d_name + 8;
        size_t digits = strspn(number, "0123456789");
        if (!digits)
            continue;
        const char *suffix = number + digits;
        bool lock = strcmp(suffix, ".lock") == 0;
        if (*suffix && !lock)
            continue;
        if (fstatat(fd, entry->d_name, &info, AT_SYMLINK_NOFOLLOW) < 0) {
            success = errno == ENOENT;
            continue;
        }
        if (info.st_uid == uid && (lock ? S_ISREG(info.st_mode) : S_ISSOCK(info.st_mode)))
            success = unlinkat(fd, entry->d_name, 0) == 0 || errno == ENOENT;
    }
    closedir(directory);
    return success;
}

/* The single-seat profile restarts seatd for each new owner. Changing socket
 * permissions alone would leave any previously connected clients attached. */
static quartz_result prepare_graphical_seat(int supervisor, struct session_registry *registry,
                                            const unsigned char *wire_uid,
                                            const unsigned char *wire_scope,
                                            unsigned char *reply)
{
    const char *path = "/run/quartz/seat-owner";
    uint32_t uid = decode_u32(wire_uid), scope = decode_u32(wire_scope);
    unsigned former_uid, former_scope;
    FILE *owner = fopen(path, "re");

    if (owner) {
        bool valid = fscanf(owner, "%u %u", &former_uid, &former_scope) == 2;
        fclose(owner);
        if (!valid)
            return QUARTZ_UNAVAILABLE;
        if (former_uid == uid && former_scope == scope)
            return QUARTZ_OK;

        uint32_t prior_uid = htonl(former_uid), prior_scope = htonl(former_scope);
        if (dispatch_scoped(supervisor, GARNET_SCOPE_STATUS, NULL,
                            (const unsigned char *)&prior_uid,
                            (const unsigned char *)&prior_scope, reply) != QUARTZ_OK ||
            reply[2] != GARNET_STOPPED)
            return QUARTZ_UNAVAILABLE;

        if (dispatch(supervisor, GARNET_STOP, "seat-broker", reply) != QUARTZ_OK ||
            reply[2] != GARNET_STOPPED || !clear_wayland_endpoints(registry, former_uid))
            return QUARTZ_UNAVAILABLE;
    } else if (errno != ENOENT) {
        return QUARTZ_UNAVAILABLE;
    }

    char temporary[] = "/run/quartz/seat-owner.XXXXXX";
    int fd = mkostemp(temporary, O_CLOEXEC);
    if (fd < 0)
        return QUARTZ_UNAVAILABLE;
    bool written = dprintf(fd, "%u %u\n", uid, scope) > 0;
    bool closed = close(fd) == 0;
    if (written && closed && rename(temporary, path) == 0)
        return QUARTZ_OK;
    (void)unlink(temporary);
    return QUARTZ_UNAVAILABLE;
}

static void serve(int client, int supervisor, const char *directory,
                  struct session_registry *registry)
{
    unsigned char reply[QUARTZ_LOCAL_SESSION_REPLY_SIZE] = {QUARTZ_LOCAL_VERSION, QUARTZ_INVALID};
    size_t reply_size = QUARTZ_LOCAL_REPLY_SIZE;
    struct pollfd event = {client, POLLIN, 0};
    if (poll(&event, 1, 250) != 1)
        return;

    struct quartz_local_session_request message = {0};
    ssize_t size = recv(client, &message, sizeof message, MSG_TRUNC | MSG_DONTWAIT);
    struct quartz_local_request request = message.common;
    bool registering = request.operation == QUARTZ_LOCAL_REGISTER_SESSION;
    bool identifying = request.operation == QUARTZ_LOCAL_PROCESS_SESSION;
    bool draining = request.operation == QUARTZ_LOCAL_SESSION_DRAINED;
    bool scoped = registering || identifying || draining || request.operation == QUARTZ_LOCAL_START_SESSION_SERVICE ||
                  request.operation == QUARTZ_LOCAL_END_SESSION;
    if (size != (ssize_t)(scoped ? sizeof message : sizeof request) ||
        request.version != QUARTZ_LOCAL_VERSION ||
        !memchr(request.id, '\0', sizeof request.id))
        goto respond;

    struct ucred peer;
    socklen_t length = sizeof peer;
    reply[1] = QUARTZ_DENIED;
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) < 0 ||
        length != sizeof peer)
        goto respond;
    if (request.operation == QUARTZ_LOCAL_OPEN_LOG) {
        if (peer.uid != 0 || geteuid() != 0)
            goto respond;
        int previous = strcmp(request.id, "previous") == 0;
        if (!previous && strcmp(request.id, "current") != 0) {
            reply[1] = QUARTZ_INVALID;
            goto respond;
        }
        int fd = quartz_log_reader(directory, previous);
        if (fd < 0) {
            reply[1] = errno == ENOENT ? QUARTZ_NOT_FOUND : QUARTZ_UNAVAILABLE;
            goto respond;
        }
        reply[1] = QUARTZ_OK;
        send_log_reply(client, reply, fd);
        close(fd);
        return;
    }
    if (request.operation >= QUARTZ_LOCAL_POLICY_CHECK &&
        request.operation <= QUARTZ_LOCAL_SET_HOSTNAME) {
        reply[1] = policy_request(&peer, &request);
        goto respond;
    }
    if (scoped) {
        if (peer.uid != 0 || geteuid() != 0)
            goto respond;
        uint32_t uid = decode_u32(message.uid);
        uint32_t session = decode_u32(message.session);
        if (!uid || uid == UINT32_MAX || session == UINT32_MAX ||
            (registering != (session == 0))) {
            reply[1] = QUARTZ_INVALID;
            goto respond;
        }
        if (identifying) {
            reply[1] = dispatch_scoped(supervisor, GARNET_PROCESS_SCOPE, NULL,
                                       message.uid, message.session, reply);
            if (reply[1] == QUARTZ_OK) {
                uint32_t scope = decode_u32(reply + QUARTZ_LOCAL_REPLY_SIZE);
                if (scope && find_session(registry, uid, scope))
                    reply_size = sizeof reply;
                else
                    reply[1] = QUARTZ_NOT_FOUND;
            }
            goto respond;
        }
        struct session_entry *entry = find_session(registry, uid, session);
        if (draining) {
            if (entry || session > registry->last_id)
                reply[1] = QUARTZ_INVALID;
            else
                reply[1] = dispatch_scoped(supervisor, GARNET_SCOPE_STATUS, NULL,
                                           message.uid, message.session, reply);
            goto respond;
        }
        if (registering) {
            if (!entry || registry->last_id == UINT32_MAX - 1 || !prepare_user_runtime(uid)) {
                reply[1] = QUARTZ_UNAVAILABLE;
                goto respond;
            }
            uint32_t id = ++registry->last_id;
            entry->uid = uid;
            entry->id = id;
            uint32_t wire_id = htonl(id);
            memcpy(reply + QUARTZ_LOCAL_REPLY_SIZE, &wire_id, sizeof wire_id);
            reply[1] = QUARTZ_OK;
            reply_size = sizeof reply;
            goto respond;
        }
        if (!entry) {
            reply[1] = QUARTZ_NOT_FOUND;
            goto respond;
        }
        bool ending = request.operation == QUARTZ_LOCAL_END_SESSION;
        if (!ending && (!strcmp(request.id, "gnome-greeter-shell") ||
                        !strcmp(request.id, "gnome-desktop-shell"))) {
            reply[1] = prepare_graphical_seat(supervisor, registry, message.uid, message.session, reply);
            if (reply[1] != QUARTZ_OK)
                goto respond;
        }
        reply[1] = dispatch_scoped(supervisor, ending ? GARNET_STOP_SCOPE : GARNET_START,
                                   ending ? NULL : request.id, message.uid, message.session, reply);
        if (ending && reply[1] == QUARTZ_OK)
            entry->id = 0;
        goto respond;
    }

    /* Only the daemon's UID may operate the prototype supervisor service. */
    if (peer.uid != geteuid())
        goto respond;

    unsigned char operation;
    switch (request.operation) {
    case QUARTZ_LOCAL_START: operation = GARNET_START; break;
    case QUARTZ_LOCAL_STOP: operation = GARNET_STOP; break;
    case QUARTZ_LOCAL_STATUS: operation = GARNET_STATUS; break;
    case QUARTZ_LOCAL_SHUTDOWN: operation = GARNET_SHUTDOWN; break;
    default:
        reply[1] = QUARTZ_INVALID;
        goto respond;
    }
    reply[1] = (unsigned char)dispatch(supervisor, operation, request.id, reply);

respond:
    (void)send(client, reply, reply_size, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static int inherited_log_socket(void)
{
    const char *text = getenv("GARNET_LOG_FD");
    if (!text)
        return -1;
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (end == text || *end || errno || value < 3 || value > INT_MAX ||
        fcntl((int)value, F_SETFD, FD_CLOEXEC) < 0)
        return -1;
    return (int)value;
}

static void forward_log(int *channel, int *store)
{
    char line[512];
    ssize_t length = recv(*channel, line, sizeof line, MSG_DONTWAIT);
    if (length > 0) {
        (void)fwrite(line, 1, (size_t)length, stderr);
        if (*store >= 0 && quartz_log_append(*store, line, (size_t)length) < 0) {
            perror("quartz-core: stopped storing logs for this boot");
            close(*store);
            *store = -1;
        }
    } else if (length == 0 || (errno != EAGAIN && errno != EINTR)) {
        close(*channel);
        *channel = -1;
    }
}

static int start_log_store(const char *directory)
{
    char boot_id[40];
    FILE *file = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!file)
        return -1;
    bool valid = fgets(boot_id, sizeof boot_id, file) != NULL &&
                 strlen(boot_id) == 37 && boot_id[36] == '\n';
    fclose(file);
    if (!valid) {
        errno = EINVAL;
        return -1;
    }
    boot_id[36] = '\0';
    return quartz_log_open(directory, boot_id);
}

int main(int argc, char **argv)
{
    const char *directory = getenv("QUARTZ_LOG_DIRECTORY");
    if (!directory)
        directory = "/run/quartz/logs";
    if (argc > 1) {
        if (strcmp(argv[1], "--logs") || argc > 3 ||
            (argc == 3 && strcmp(argv[2], "--previous"))) {
            fputs("Usage: quartz-core [--logs [--previous]]\n", stderr);
            return 2;
        }
        if (quartz_log_read(directory, argc == 3) == 0)
            return 0;
        perror("quartz-core: read boot log");
        return 1;
    }
    const char *descriptor = getenv("GARNET_CONTROL_FD");
    char *end;
    errno = 0;
    long value = descriptor ? strtol(descriptor, &end, 10) : -1;
    if (!descriptor || end == descriptor || *end || errno || value < 3 || value > INT_MAX) {
        fputs("quartz-core: expected an inherited garnet descriptor\n", stderr);
        return 1;
    }
    int supervisor = (int)value;
    if (fcntl(supervisor, F_SETFD, FD_CLOEXEC) < 0) {
        perror("quartz-core: private socket");
        return 1;
    }

    unsigned char reply[QUARTZ_LOCAL_REPLY_SIZE] = {0};
    if (dispatch(supervisor, GARNET_HELLO, NULL, reply) != QUARTZ_OK)
        return 1;

    const char *path = getenv("QUARTZ_CONTROL_SOCKET");
    if (!path) {
        if (mkdir("/run/quartz", 0755) < 0 && errno != EEXIST) {
            perror("quartz-core: create /run/quartz");
            return 1;
        }
        path = QUARTZ_DEFAULT_SOCKET;
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (path[0] != '/' || strlen(path) >= sizeof address.sun_path)
        return 1;
    strcpy(address.sun_path, path);

    struct session_registry *registry = NULL;
    if (geteuid() == 0) {
        registry = open_session_registry(path);
        if (!registry) {
            fputs("quartz-core: cannot open session registry\n", stderr);
            return 1;
        }
    }

    /* The socket directory is owned by the daemon's UID. */
    struct stat entry;
    if (lstat(path, &entry) == 0) {
        if (!S_ISSOCK(entry.st_mode) || entry.st_uid != geteuid() || unlink(path) < 0) {
            fprintf(stderr, "quartz-core: refusing to replace %s\n", path);
            return 1;
        }
    } else if (errno != ENOENT) {
        perror("quartz-core: inspect socket pathname");
        return 1;
    }
    int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof address) < 0 ||
        chmod(path, 0666) < 0 || listen(listener, 16) < 0) {
        perror("quartz-core: listen");
        return 1;
    }

    int logs = inherited_log_socket();
    int store = logs >= 0 ? start_log_store(directory) : -1;
    if (logs >= 0 && store < 0)
        perror("quartz-core: open boot log");
    for (;;) {
        struct pollfd events[] = {{listener, POLLIN, 0}, {logs, POLLIN, 0}};
        if (poll(events, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            perror("quartz-core: poll");
            return 1;
        }
        if (events[1].revents)
            forward_log(&logs, &store);
        if (!events[0].revents)
            continue;
        int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR)
                continue;
            perror("quartz-core: accept");
            return 1;
        }
        serve(client, supervisor, directory, registry);
        close(client);
    }
}
