#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Writes the remote IP address of `fd` as text, without a final NUL. An IPv4 client of an IPv6
 * socket is written as IPv4. Returns the length, or -1. */
int64_t blodmta_peer(int32_t fd, uint8_t *out, size_t cap) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    char text[INET6_ADDRSTRLEN];
    memset(&addr, 0, sizeof addr);
    if (getpeername(fd, (struct sockaddr *)&addr, &len) != 0) return -1;
    const void *raw;
    int family = addr.ss_family;
    if (family == AF_INET) {
        raw = &((struct sockaddr_in *)&addr)->sin_addr;
    } else if (family == AF_INET6) {
        const struct in6_addr *six = &((struct sockaddr_in6 *)&addr)->sin6_addr;
        raw = six;
        if (IN6_IS_ADDR_V4MAPPED(six)) { family = AF_INET; raw = &six->s6_addr[12]; }
    } else return -1;
    if (!inet_ntop(family, raw, text, sizeof text)) return -1;
    size_t n = strlen(text);
    if (n > cap) return -1;
    memcpy(out, text, n);
    return (int64_t)n;
}

/* Starts a TCP connection to `target` from the address `source`. Addresses are 4 or 16 bytes and of
 * the same length. Returns the new socket, which is up or on its way, or a negative number: then
 * `why` holds that many bytes of explanation, less one. */
int64_t blodmta_dial(const uint8_t *source, size_t source_len, const uint8_t *target, size_t target_len,
                     int32_t port, uint8_t *why, size_t cap) {
    struct sockaddr_storage from, to;
    socklen_t len;
    int on = 1, saved;
    const char *step = "cannot make a socket";
    memset(&from, 0, sizeof from);
    memset(&to, 0, sizeof to);
    if (source_len != target_len) return -1;
    if (source_len == 4) {
        struct sockaddr_in *f = (struct sockaddr_in *)&from, *t = (struct sockaddr_in *)&to;
        f->sin_family = t->sin_family = AF_INET;
        memcpy(&f->sin_addr, source, 4);
        memcpy(&t->sin_addr, target, 4);
        t->sin_port = htons((uint16_t)port);
        len = sizeof *f;
    } else if (source_len == 16) {
        struct sockaddr_in6 *f = (struct sockaddr_in6 *)&from, *t = (struct sockaddr_in6 *)&to;
        f->sin6_family = t->sin6_family = AF_INET6;
        memcpy(&f->sin6_addr, source, 16);
        memcpy(&t->sin6_addr, target, 16);
        t->sin6_port = htons((uint16_t)port);
        len = sizeof *f;
    } else return -1;
    int fd = socket(from.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) goto failed;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    /* Picks the port when connecting. Otherwise each source could have only as many connections as
     * there are ports, and not that many for each destination. */
    (void)setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &on, sizeof on);
    /* Otherwise a target such as ::ffff:192.0.2.1 would be reached over IPv4. */
    if (from.ss_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on) != 0) goto failed;
    step = "cannot send from this source address";
    if (bind(fd, (struct sockaddr *)&from, len) != 0) goto failed;
    step = "cannot connect";
    if (connect(fd, (struct sockaddr *)&to, len) != 0 && errno != EINPROGRESS) goto failed;
    return fd;
failed:
    saved = errno;
    if (fd >= 0) close(fd);
    int n = snprintf((char *)why, cap, "%s: %s", step, strerror(saved));
    if (n < 0 || cap == 0) return -1;
    return -1 - (int64_t)((size_t)n < cap ? (size_t)n : cap - 1);
}

/* Starts a non-blocking Unix domain stream socket connection to `path` (must be an absolute
 * filesystem path without embedded NULs, shorter than sun_path). Returns the new socket fd, or a
 * negative number encoding the error message length in `why` as `-1 - len`. */
int64_t blodmta_dial_unix(const uint8_t *path, size_t path_len, uint8_t *why, size_t cap) {
    struct sockaddr_un to;
    const char *step = "invalid unix socket path";
    int saved = EINVAL;
    int fd = -1;
    memset(&to, 0, sizeof to);
    if (path_len == 0 || path_len >= sizeof(to.sun_path) || path[0] != '/' ||
        memchr(path, 0, path_len) != NULL) {
        goto failed;
    }
    to.sun_family = AF_UNIX;
    memcpy(to.sun_path, path, path_len);
    to.sun_path[path_len] = '\0';
    step = "cannot make a unix socket";
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { saved = errno; goto failed; }
    step = "cannot connect unix socket";
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path_len + 1);
    if (connect(fd, (struct sockaddr *)&to, len) != 0 && errno != EINPROGRESS) {
        saved = errno;
        goto failed;
    }
    return fd;
failed:
    if (fd >= 0) close(fd);
    int n = snprintf((char *)why, cap, "%s: %s", step, strerror(saved));
    if (n < 0 || cap == 0) return -1;
    return -1 - (int64_t)((size_t)n < cap ? (size_t)n : cap - 1);
}

/* Checks SO_ERROR on a non-blocking socket (including AF_UNIX where TCP options do not apply).
 * Returns 0 on success, or -1 - len with an error explanation written to `why`. */
int64_t blodmta_socket_error(int32_t fd, uint8_t *why, size_t cap) {
    int err = 0;
    socklen_t len = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) {
        err = errno;
    }
    if (err == 0) return 0;
    int n = snprintf((char *)why, cap, "cannot connect unix socket: %s", strerror(err));
    if (n < 0 || cap == 0) return -1;
    return -1 - (int64_t)((size_t)n < cap ? (size_t)n : cap - 1);
}
