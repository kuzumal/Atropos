/*
 * host_fetch — Minimal 0-RVC HTTP/1.0 file downloader tailored for LoomOS.
 *
 * Why a dedicated helper instead of plain `busybox wget`:
 *   LoomOS disables supervisor timer interrupts (`disable_timer_intr`), so
 *   smoltcp drops the first outgoing TCP SYN while resolving ARP for 172.16.0.1
 *   and never retransmits it, causing blocking `connect()` in `busybox wget` to
 *   hang indefinitely.
 *
 * Solution:
 *   1. Send dummy UDP packets to <host_ip>:<port> to trigger ARP resolution and
 *      populate smoltcp's neighbor cache via RX interrupts.
 *   2. Connect with O_NONBLOCK + non-blocking poll(0)/sched_yield() bounded
 *      timeout and automatic retry so a lost SYN never hangs.
 *   3. Issue HTTP/1.0 GET, strip headers, and stream payload cleanly to <dst>.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void arp_warmup(const struct sockaddr_in *addr) {
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) return;
    const char ping[4] = {'A', 'R', 'P', '!'};
    for (int i = 0; i < 3; i++) {
        (void)sendto(ufd, ping, sizeof(ping), 0, (const struct sockaddr *)addr, sizeof(*addr));
        for (int y = 0; y < 800; y++) sched_yield();
    }
    close(ufd);
}

static int connect_with_retry(const struct sockaddr_in *addr, int max_attempts) {
    for (int attempt = 1; attempt <= max_attempts; attempt++) {
        arp_warmup(addr);

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
        if (rc == 0) {
            if (flags >= 0) fcntl(fd, F_SETFL, flags);
            return fd;
        }
        if (errno == EINPROGRESS || errno == EAGAIN) {
            /* Non-blocking poll(0) + sched_yield loop (works even with timer IRQ disabled) */
            for (int iter = 0; iter < 6000; iter++) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT | POLLERR | POLLHUP;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, 0);
                if (pr > 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0 &&
                        (pfd.revents & POLLOUT)) {
                        if (flags >= 0) fcntl(fd, F_SETFL, flags);
                        return fd;
                    }
                    break;
                }
                sched_yield();
            }
        }
        close(fd);
    }
    return -1;
}

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                sched_yield();
                continue;
            }
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return (ssize_t)sent;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: host_fetch <host_ip> <port> <url_path> <dst_file>\n");
        return 1;
    }

    const char *host_ip = argv[1];
    int port = atoi(argv[2]);
    const char *url_path = argv[3];
    const char *dst_path = argv[4];

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host_ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "[host_fetch] invalid host IP: %s\n", host_ip);
        return 2;
    }

    int sfd = connect_with_retry(&addr, 5);
    if (sfd < 0) {
        fprintf(stderr, "[host_fetch] connect failed to %s:%d\n", host_ip, port);
        return 3;
    }

    char req[1024];
    int rlen = snprintf(req, sizeof(req),
                        "GET /%s HTTP/1.0\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
                        (url_path[0] == '/') ? url_path + 1 : url_path,
                        host_ip, port);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) || write_all(sfd, req, (size_t)rlen) < 0) {
        fprintf(stderr, "[host_fetch] failed to send HTTP request\n");
        close(sfd);
        return 4;
    }

    int ofd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (ofd < 0) {
        fprintf(stderr, "[host_fetch] failed to open %s (errno=%d)\n", dst_path, errno);
        close(sfd);
        return 5;
    }

    static unsigned char buf[16384];
    static unsigned char hdr[4096];
    size_t hdr_len = 0;
    int hdr_done = 0;
    uint64_t total_bytes = 0;

    for (;;) {
        ssize_t n = read(sfd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                sched_yield();
                continue;
            }
            fprintf(stderr, "[host_fetch] read error (errno=%d)\n", errno);
            close(ofd);
            close(sfd);
            return 6;
        }
        if (n == 0) break;

        if (!hdr_done) {
            size_t avail = sizeof(hdr) - 1 - hdr_len;
            size_t take = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(hdr + hdr_len, buf, take);
            hdr_len += take;
            hdr[hdr_len] = '\0';

            char *sep = strstr((char *)hdr, "\r\n\r\n");
            if (sep) {
                /* Verify HTTP 200 OK */
                if (strncmp((char *)hdr, "HTTP/", 5) != 0 || strstr((char *)hdr, " 200 ") == NULL ||
                    strstr((char *)hdr, " 200 ") > sep) {
                    *sep = '\0';
                    fprintf(stderr, "[host_fetch] HTTP error: %s\n", (char *)hdr);
                    close(ofd);
                    close(sfd);
                    unlink(dst_path);
                    return 7;
                }
                size_t body_off_in_hdr = (size_t)(sep + 4 - (char *)hdr);
                size_t hdr_body_len = hdr_len - body_off_in_hdr;
                if (hdr_body_len > 0) {
                    if (write_all(ofd, hdr + body_off_in_hdr, hdr_body_len) < 0) {
                        close(ofd); close(sfd); return 8;
                    }
                    total_bytes += hdr_body_len;
                }
                if ((size_t)n > take) {
                    size_t rem = (size_t)n - take;
                    if (write_all(ofd, buf + take, rem) < 0) {
                        close(ofd); close(sfd); return 8;
                    }
                    total_bytes += rem;
                }
                hdr_done = 1;
            } else if (hdr_len >= sizeof(hdr) - 1) {
                fprintf(stderr, "[host_fetch] HTTP header too large\n");
                close(ofd);
                close(sfd);
                unlink(dst_path);
                return 9;
            }
        } else {
            if (write_all(ofd, buf, (size_t)n) < 0) {
                fprintf(stderr, "[host_fetch] write error to %s\n", dst_path);
                close(ofd);
                close(sfd);
                return 8;
            }
            total_bytes += (uint64_t)n;
        }
    }

    close(ofd);
    close(sfd);
    if (!hdr_done) {
        fprintf(stderr, "[host_fetch] incomplete HTTP response\n");
        unlink(dst_path);
        return 10;
    }

    printf("[host_fetch] downloaded %llu bytes -> %s\n",
           (unsigned long long)total_bytes, dst_path);
    return 0;
}
