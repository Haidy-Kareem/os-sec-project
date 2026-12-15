#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"

#define DEFAULT_PORT 9000
#define MAX_LINE     1024          /* a line over this closes the client */

/* Strict port parser: digits only, 1..65535. Anything else is fatal. */
static int parse_port(const char *s)
{
    if (s == NULL || *s == '\0')
        die_msg("-p: missing port number");
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            die_msg("-p: port must be a number between 1 and 65535");
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0')
        die_msg("-p: port must be a number between 1 and 65535");
    if (v < 1 || v > 65535)
        die_msg("-p: port must be a number between 1 and 65535");
    return (int)v;
}

/* Binds 127.0.0.1 only, on the requested port, before any confinement. */
static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0)
        die("setsockopt");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1)
        die_msg("inet_pton: 127.0.0.1");
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

/* Writes exactly len bytes, retrying on EINTR. Returns 0, or -1 on error. */
static int write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

/* ECHO-UPPER for one client. Returns on EOF, on a read error, or as soon as a
 * line exceeds MAX_LINE bytes, and the caller closes the descriptor. */
static void handle_client(int cfd)
{
    char line[MAX_LINE];
    size_t len = 0;
    char chunk[512];

    for (;;) {
        ssize_t n = read(cfd, chunk, sizeof chunk);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;                                  /* read error: drop the client */
        }
        if (n == 0) return;                          /* EOF */

        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n') {
                for (size_t k = 0; k < len; k++)
                    line[k] = (char)toupper((unsigned char)line[k]);
                if (write_all(cfd, line, len) < 0) return;
                if (write_all(cfd, "\n", 1) < 0) return;
                len = 0;
            } else {
                if (len >= MAX_LINE) return;         /* line over 1024 bytes */
                line[len++] = c;
            }
        }
    }
}

/* Sequential accept loop. No threads, no fork, stderr logging only. */
static void serve(int lfd)
{
    for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            die("accept4");
        }
        fprintf(stderr, "confined_d: client connected\n");
        handle_client(cfd);
        close(cfd);
        fprintf(stderr, "confined_d: client closed\n");
    }
}

int main(int argc, char **argv)
{
    int port = DEFAULT_PORT;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = parse_port(optarg); break;
        case OPT_PROBE: probe = optarg;            break;
        case OPT_NOSEC: o.no_seccomp = true;       break;
        case OPT_NOMAC: o.no_mac = true;           break;
        case OPT_NOPD:  o.no_privdrop = true;      break;
        default:        return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    fprintf(stderr, "confined_d: listening on 127.0.0.1:%d\n", port);
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}
