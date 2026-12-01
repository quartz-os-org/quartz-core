#define _GNU_SOURCE
#include "control.h"
#include "local.h"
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
    /* Milestone policy. Only the daemon's UID may operate the test service. */
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) < 0 ||
        peer.uid != geteuid())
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
