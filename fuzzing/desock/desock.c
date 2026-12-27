/*
 * desock.c — Minimal desocketing library for AFL++ fuzzing of network daemons.
 *
 * When loaded via AFL_PRELOAD, intercepts AF_INET/AF_INET6 socket lifecycle
 * calls and redirects network I/O to stdin/stdout so AFL++ can feed fuzz data
 * to network daemons while non-network sockets (AF_UNIX, AF_NETLINK, AF_PACKET)
 * pass through unmodified via direct kernel syscalls.
 *
 * Compiled as a cross-architecture shared library (one per target arch) with
 * -nostdlib so it carries NO DT_NEEDED libc.so.6 or GLIBC_* version tags and
 * works identically on uClibc, musl, and glibc embedded firmware.
 * Unversioned dup(), read(), write(), _exit(), and syscall() resolve at runtime
 * from whichever libc the target firmware binary loads via QEMU_LD_PREFIX.
 *
 * Build:
 *   <cross-gcc> -nostdlib -fPIC -shared -Wl,--hash-style=sysv -o desock_<arch>.so desock.c
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

extern long syscall(long number, ...);

#define MAX_TRACKED_FDS 1024

/*
 * Per-FD tracking state:
 *   0 = real kernel FD (pass-through)
 *   1 = desocked AF_INET/AF_INET6 listening/unconnected socket (placeholder fd)
 *   2 = desocked accepted/connected client socket (dup of stdin for reading)
 */
static unsigned char g_fd_state[MAX_TRACKED_FDS];
static int g_accepted = 0;

static void desock_zero(void *dst, size_t n) {
    unsigned char *p = (unsigned char *)dst;
    while (n--) {
        *p++ = 0;
    }
}

static unsigned char get_fd_state(int fd) {
    if (fd >= 0 && fd < MAX_TRACKED_FDS) {
        return g_fd_state[fd];
    }
    return 0;
}

static void set_fd_state(int fd, unsigned char state) {
    if (fd >= 0 && fd < MAX_TRACKED_FDS) {
        g_fd_state[fd] = state;
    }
}

/* Populate a plausible AF_INET 127.0.0.1:12345 sockaddr bounded by *addrlen. */
static void fill_peer_addr(struct sockaddr *addr, socklen_t *addrlen) {
    if (!addr) {
        if (addrlen) {
            *addrlen = (socklen_t)sizeof(struct sockaddr_in);
        }
        return;
    }

    socklen_t cap = addrlen ? *addrlen : (socklen_t)sizeof(struct sockaddr_in);
    socklen_t want = (socklen_t)sizeof(struct sockaddr_in);
    socklen_t n = cap < want ? cap : want;
    desock_zero(addr, (size_t)n);

    if (n >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        unsigned char *ip = (unsigned char *)&sin->sin_addr;
        unsigned char *port = (unsigned char *)&sin->sin_port;
        sin->sin_family = AF_INET;
        /* 127.0.0.1 in network byte order (endian-independent) */
        ip[0] = 127;
        ip[1] = 0;
        ip[2] = 0;
        ip[3] = 1;
        /* Port 12345 (0x3039) in network byte order */
        port[0] = 0x30;
        port[1] = 0x39;
    } else if (n >= (socklen_t)sizeof(sa_family_t)) {
        addr->sa_family = AF_INET;
    }

    if (addrlen) {
        *addrlen = n;
    }
}

/* ---------- close lifecycle (clear stale tracking bit) ---------- */

int close(int fd) {
    set_fd_state(fd, 0);
    return (int)syscall(SYS_close, fd);
}

/* ---------- socket lifecycle ---------- */

int socket(int domain, int type, int protocol) {
    /* Pass through non-IP sockets (AF_UNIX, AF_NETLINK, AF_PACKET, etc.) */
    if (domain != AF_INET && domain != AF_INET6) {
        int real_fd = (int)syscall(SYS_socket, domain, type, protocol);
        set_fd_state(real_fd, 0);
        return real_fd;
    }

    /* Allocate a valid placeholder fd without sharing stdin's file offset */
    int fd = dup(1);
    if (fd < 0) {
        fd = dup(0);
    }
    if (fd >= 0) {
        set_fd_state(fd, 1);
    }
    return fd;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_bind, sockfd, addr, addrlen);
    }
    return 0;
}

int listen(int sockfd, int backlog) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_listen, sockfd, backlog);
    }
    return 0;
}

int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (!get_fd_state(sockfd)) {
#ifdef SYS_accept
        return (int)syscall(SYS_accept, sockfd, addr, addrlen);
#else
        return (int)syscall(SYS_accept4, sockfd, addr, addrlen, 0);
#endif
    }

    /* Only accept one connection per fuzz iteration.
     * _exit(0) terminates the child — returning -1 causes daemons to retry forever. */
    if (g_accepted) {
        _exit(0);
    }
    g_accepted = 1;

    fill_peer_addr(addr, addrlen);

    int cfd = dup(0);  /* AFL++ fuzz input comes from stdin */
    if (cfd >= 0) {
        set_fd_state(cfd, 2);
    }
    return cfd;
}

int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_accept4, sockfd, addr, addrlen, flags);
    }
    (void)flags;
    return accept(sockfd, addr, addrlen);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_connect, sockfd, addr, addrlen);
    }
    /* Treat connected IP sockets as client endpoints backed by stdin/stdout */
    set_fd_state(sockfd, 2);
    return 0;
}

/* ---------- I/O redirection ---------- */

ssize_t recv(int sockfd, void *buf, size_t len, int flags) {
    unsigned char st = get_fd_state(sockfd);
    if (!st) {
        return (ssize_t)syscall(SYS_recvfrom, sockfd, buf, len, flags, (void *)0, (void *)0);
    }
    /* Accepted client fd is dup(0); unconnected/UDP socket reads from stdin fd 0 */
    return read(st == 2 ? sockfd : 0, buf, len);
}

ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,
                 struct sockaddr *src_addr, socklen_t *addrlen) {
    unsigned char st = get_fd_state(sockfd);
    if (!st) {
        return (ssize_t)syscall(SYS_recvfrom, sockfd, buf, len, flags, src_addr, addrlen);
    }
    if (src_addr) {
        fill_peer_addr(src_addr, addrlen);
    }
    return read(st == 2 ? sockfd : 0, buf, len);
}

ssize_t send(int sockfd, const void *buf, size_t len, int flags) {
    if (!get_fd_state(sockfd)) {
        return (ssize_t)syscall(SYS_sendto, sockfd, buf, len, flags, (void *)0, 0);
    }
    /* Write responses to stdout (fd 1), NEVER to the read-only stdin dup! */
    ssize_t written = write(1, buf, len);
    return written >= 0 ? written : (ssize_t)len;
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    if (!get_fd_state(sockfd)) {
        return (ssize_t)syscall(SYS_sendto, sockfd, buf, len, flags, dest_addr, addrlen);
    }
    ssize_t written = write(1, buf, len);
    return written >= 0 ? written : (ssize_t)len;
}

/* ---------- socket options / info ---------- */

int setsockopt(int sockfd, int level, int optname,
               const void *optval, socklen_t optlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_setsockopt, sockfd, level, optname, optval, optlen);
    }
    return 0;
}

int getsockopt(int sockfd, int level, int optname,
               void *optval, socklen_t *optlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_getsockopt, sockfd, level, optname, optval, optlen);
    }
    if (optval && optlen && *optlen > 0) {
        desock_zero(optval, (size_t)*optlen);
    }
    return 0;
}

int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_getsockname, sockfd, addr, addrlen);
    }
    fill_peer_addr(addr, addrlen);
    return 0;
}

int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    if (!get_fd_state(sockfd)) {
        return (int)syscall(SYS_getpeername, sockfd, addr, addrlen);
    }
    fill_peer_addr(addr, addrlen);
    return 0;
}

/* ---------- I/O multiplexing (prevent blocking without corrupting bits) ---------- */

int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    (void)timeout;
    if (!fds || nfds == 0) {
        return 0;
    }

    int has_client = 0;
    nfds_t i;
    for (i = 0; i < nfds; i++) {
        if (get_fd_state(fds[i].fd) == 2) {
            has_client = 1;
            break;
        }
    }

    int ready = 0;
    for (i = 0; i < nfds; i++) {
        unsigned char st = get_fd_state(fds[i].fd);
        fds[i].revents = 0;
        if (fds[i].fd < 0) {
            continue;
        }
        /* Once a client connection is active, don't re-trigger the listening socket
         * while client I/O is still pending (prevents premature accept()->_exit(0)). */
        if (st == 1 && g_accepted && has_client) {
            continue;
        }
        if (st != 0 || fds[i].fd == 0) {
            fds[i].revents = fds[i].events;
            if (fds[i].revents) {
                ready++;
            }
        }
    }
    return ready;
}

int select(int nfds, fd_set *readfds, fd_set *writefds,
           fd_set *exceptfds, struct timeval *timeout) {
    (void)timeout;

    if (exceptfds) {
        desock_zero(exceptfds, sizeof(fd_set));
    }

    /* select(0, NULL, NULL, NULL, &tv) is a common sleep idiom -> return 0 */
    if (nfds <= 0) {
        return 0;
    }
    if (nfds > FD_SETSIZE) {
        nfds = FD_SETSIZE;
    }

    int has_client_read = 0;
    int fd;
    if (readfds) {
        for (fd = 0; fd < nfds; fd++) {
            if (FD_ISSET(fd, readfds) && get_fd_state(fd) == 2) {
                has_client_read = 1;
                break;
            }
        }
    }

    int count = 0;
    for (fd = 0; fd < nfds; fd++) {
        unsigned char st = get_fd_state(fd);
        if (readfds && FD_ISSET(fd, readfds)) {
            if (st == 1 && g_accepted && has_client_read) {
                FD_CLR(fd, readfds);
            } else {
                count++;
            }
        }
        if (writefds && FD_ISSET(fd, writefds)) {
            count++;
        }
    }
    return count;
}
