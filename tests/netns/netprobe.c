/*
 * netprobe — the minimal privileged helper the enforcement-conformance test
 * needs, and nothing more.
 *
 * The Rust harness compiles a policy, extracts the emitted nftables ruleset,
 * loads it into a throwaway network namespace and then has to answer one
 * question per probe: *did a real packet get through, or did the kernel drop
 * it?* That question cannot be answered from user space without two operations
 * Rust's standard library does not expose — bringing an interface up (an
 * ioctl) and observing a connect that the firewall may silently drop — so they
 * live here, in ~60 lines of C compiled on demand with the same `cc` the
 * kernel module already requires. The alternative, a `libc` dependency on the
 * test crate, would pull a crate into `cargo build --workspace` and break the
 * zero-dependency property the whole project rests on. A build-time-only C
 * helper does not.
 *
 * Two subcommands:
 *
 *   netprobe up            Bring `lo` up in the current namespace. A fresh
 *                          netns has `lo` present but DOWN, and nothing on
 *                          127.0.0.1 works until it is up. Done with a raw
 *                          SIOCSIFFLAGS ioctl so the helper needs no `ip`
 *                          binary (absent on minimal images; present in CI).
 *
 *   netprobe connect PORT  Bind+listen on 127.0.0.1:PORT, then connect to it
 *                          from this same process with a 2s deadline. Exit 0 if
 *                          the handshake completes (the ruleset ALLOWED the
 *                          flow), 1 if it times out or is refused (the ruleset
 *                          DROPPED it). No accept() is needed: the kernel
 *                          completes the handshake into the listen backlog, so
 *                          a successful connect is proof the packets crossed
 *                          both the output and input hooks.
 *
 *   netprobe serve tcp|udp ADDR PORT
 *                          Echo server: everything received is sent back. Runs
 *                          until killed (the lab's PID namespace does that).
 *
 *   netprobe talk tcp|udp SRC DST PORT [SPORT]
 *                          Exchange several messages with an echo server, from
 *                          a chosen source address. Exit 0 only if every reply
 *                          arrives. This is deliberately stronger than
 *                          `connect`: a ruleset that admits a connection's
 *                          first packet and drops the rest completes nothing
 *                          here, and that is a real way to lock an owner out.
 *
 * Addresses of `serve` and `talk` are IPv4 or IPv6.
 *
 * Exit codes are the whole interface; it prints nothing on success.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int bring_lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 2;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) != 0) return 3;
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) != 0) return 4;
    close(s);
    return 0;
}

/* Returns 0 if the loopback connect to PORT completes, 1 if it does not. */
static int probe_connect(int port) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) return 2;
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(ls, (struct sockaddr *)&addr, sizeof addr) != 0) return 3;
    if (listen(ls, 1) != 0) return 4;

    int cs = socket(AF_INET, SOCK_STREAM, 0);
    if (cs < 0) return 5;
    int flags = fcntl(cs, F_GETFL, 0);
    fcntl(cs, F_SETFL, flags | O_NONBLOCK);

    int rc = connect(cs, (struct sockaddr *)&addr, sizeof addr);
    if (rc == 0) return 0; /* immediate connect (unlikely, but allowed) */
    if (errno != EINPROGRESS) return 1;

    fd_set wf;
    FD_ZERO(&wf);
    FD_SET(cs, &wf);
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    rc = select(cs + 1, NULL, &wf, NULL, &tv);
    if (rc <= 0) return 1; /* timed out: the SYN was dropped */

    int soerr = 0;
    socklen_t len = sizeof soerr;
    if (getsockopt(cs, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0) return 1;
    return soerr == 0 ? 0 : 1;
}

/* An IPv4 or IPv6 address, whichever `ip` is. Returns its length, 0 if neither. */
static socklen_t fill(struct sockaddr_storage *a, const char *ip, int port) {
    struct sockaddr_in *v4 = (struct sockaddr_in *)a;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)a;
    memset(a, 0, sizeof *a);
    if (inet_pton(AF_INET, ip, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((unsigned short)port);
        return sizeof *v4;
    }
    if (inet_pton(AF_INET6, ip, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons((unsigned short)port);
        return sizeof *v6;
    }
    return 0;
}

static int serve(int tcp, const char *ip, int port) {
    struct sockaddr_storage a;
    char buf[65536];
    int one = 1;
    socklen_t size = fill(&a, ip, port);
    if (size == 0) return 64;
    int s = socket(a.ss_family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (s < 0) return 2;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, size) != 0) return 3;
    if (!tcp) {
        for (;;) {
            struct sockaddr_storage peer;
            socklen_t len = sizeof peer;
            ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&peer, &len);
            if (n > 0) (void)!sendto(s, buf, (size_t)n, 0, (struct sockaddr *)&peer, len);
        }
    }
    signal(SIGCHLD, SIG_IGN);
    if (listen(s, 128) != 0) return 4;
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        if (fork() == 0) {
            ssize_t n;
            while ((n = read(c, buf, sizeof buf)) > 0)
                if (write(c, buf, (size_t)n) != n) break;
            _exit(0);
        }
        close(c);
    }
}

/* Several request/reply rounds, each with a deadline. 0 = all answered. */
static int talk(int tcp, const char *src, const char *dst, int port, int sport) {
    struct sockaddr_storage a, b;
    char buf[1000];
    int one = 1;
    struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
    socklen_t size = fill(&a, src, sport);
    if (size == 0 || fill(&b, dst, port) != size) return 64;
    int s = socket(a.ss_family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (s < 0) return 2;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv); /* bounds connect too */
    if (bind(s, (struct sockaddr *)&a, size) != 0) return 3;
    if (connect(s, (struct sockaddr *)&b, size) != 0) return 1;
    memset(buf, 'x', sizeof buf);
    for (int round = 0; round < 4; round++) {
        if (send(s, buf, sizeof buf, MSG_NOSIGNAL) != (ssize_t)sizeof buf) return 1;
        size_t got = 0;
        while (got < sizeof buf) {
            ssize_t n = recv(s, buf, sizeof buf - got, 0);
            if (n <= 0) return 1;
            got += (size_t)n;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 5 && strcmp(argv[1], "serve") == 0) {
        return serve(strcmp(argv[2], "tcp") == 0, argv[3], atoi(argv[4]));
    }
    if (argc >= 6 && strcmp(argv[1], "talk") == 0) {
        return talk(strcmp(argv[2], "tcp") == 0, argv[3], argv[4], atoi(argv[5]),
                    argc >= 7 ? atoi(argv[6]) : 0);
    }
    if (argc >= 2 && strcmp(argv[1], "up") == 0) {
        return bring_lo_up();
    }
    if (argc >= 3 && strcmp(argv[1], "connect") == 0) {
        int port = atoi(argv[2]);
        if (port <= 0 || port > 65535) return 64;
        return probe_connect(port);
    }
    return 64; /* usage */
}
