#define _GNU_SOURCE
#include <sys/socket.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

/*
 * Redirect connect() calls targeting 127.0.0.1:8883 to FAKE_PRINTER_PORT.
 * When FAKE_PRINTER_PORT is unset or equals 8883, the redirect is a no-op.
 *
 * TLS verification is deliberately untouched. The extractor's private
 * printer.cer trusts its synthetic loopback peer, not arbitrary HTTPS hosts.
 */

static int (*real_connect)(int, const struct sockaddr *, socklen_t);

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (!real_connect)
        real_connect = (int (*)(int, const struct sockaddr *, socklen_t))
                       dlsym(RTLD_NEXT, "connect");

    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if (ntohl(sin->sin_addr.s_addr) == 0x7f000001 &&
            ntohs(sin->sin_port) == 8883) {
            const char *redir = getenv("FAKE_PRINTER_PORT");
            if (redir && redir[0]) {
                struct sockaddr_in sa2;
                memcpy(&sa2, sin, sizeof(sa2));
                sa2.sin_port = htons((unsigned short)atoi(redir));
                return real_connect(fd, (const struct sockaddr *)&sa2, len);
            }
        }
    }
    return real_connect(fd, addr, len);
}
