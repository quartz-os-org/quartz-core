#define _GNU_SOURCE
#include "control.h"
#include "local.h"
#include "policy.h"
#include "quartz.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static quartz_result dispatch(int supervisor, unsigned char operation, const char *id,
                              unsigned char *reply)
{
    unsigned char request[GARNET_REQUEST_SIZE] = {GARNET_VERSION, operation};
    unsigned char response[GARNET_REPLY_SIZE];
    if (id)
        memcpy(request + GARNET_ID, id, strlen(id));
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
    switch (response[1]) {
    case GARNET_OK: return QUARTZ_OK;
    case GARNET_NOT_FOUND: return QUARTZ_NOT_FOUND;
    case GARNET_INVALID: return QUARTZ_INVALID;
    default: return QUARTZ_UNAVAILABLE;
    }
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

static void serve(int client, int supervisor)
{
    unsigned char reply[QUARTZ_LOCAL_REPLY_SIZE] = {QUARTZ_LOCAL_VERSION, QUARTZ_INVALID, 0, 0};
    struct pollfd event = {client, POLLIN, 0};
    if (poll(&event, 1, 250) != 1)
        return;

    struct quartz_local_request request;
    ssize_t size = recv(client, &request, sizeof request, MSG_TRUNC | MSG_DONTWAIT);
    if (size != sizeof request || request.version != QUARTZ_LOCAL_VERSION ||
        !memchr(request.id, '\0', sizeof request.id))
        goto respond;

    struct ucred peer;
    socklen_t length = sizeof peer;
    reply[1] = QUARTZ_DENIED;
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) < 0 ||
        length != sizeof peer)
        goto respond;
    if (request.operation >= QUARTZ_LOCAL_POLICY_CHECK &&
        request.operation <= QUARTZ_LOCAL_SET_HOSTNAME) {
        reply[1] = policy_request(&peer, &request);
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
    (void)send(client, reply, sizeof reply, MSG_NOSIGNAL | MSG_DONTWAIT);
}

int main(void)
{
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

    for (;;) {
        int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR)
                continue;
            perror("quartz-core: accept");
            return 1;
        }
        serve(client, supervisor);
        close(client);
    }
}
