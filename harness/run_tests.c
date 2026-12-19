/* Test harness (M6).  Run as root from the repo root:  sudo make test
 *
 * Build (done by the Makefile):
 *   gcc -Wall -Wextra -Werror -o run_tests harness/run_tests.c probes.c \
 *       tests/additional_tests.c
 *
 * What it does
 *   1. Control: echo_works plus protocol checks (liveness, so a daemon that
 *      blocks everything cannot pass).
 *   2. Process state of the default run: /proc/PID/status and attr/current.
 *   3. The whole probe catalog (M5's catalog + tests/additional_tests.c) in
 *      four configurations: all layers, --no-seccomp, --no-mac, --no-privdrop.
 *   4. A pass/fail table with Expected, Actual and Result for every row.
 *
 * How a probe run is read
 *   killed by SIGSYS        -> BLOCKED (seccomp)
 *   exit 0                  -> BLOCKED (kernel said EPERM/EACCES)
 *   exit 1                  -> ALLOWED (the forbidden action worked)
 *   exit 2, other signal    -> ERROR   (setup failed or probe broken; never a pass)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../probes.h"
#include "../tests/additional_tests.h"

enum actual { A_BLOCKED_SIGSYS, A_BLOCKED_ERRNO, A_ALLOWED, A_ERROR };
enum expect { E_BLOCKED, E_ALLOWED };

#define ECHO_PORT 9100
#define N_ROWS    512

static int failures, total;

/* Per-configuration counters for the summary. */
struct tally { const char *name; int pass, fail; };
static struct tally tallies[16];
static int ntallies;
static struct tally *cur;

static void section(const char *title)
{
    printf("\n== %s ==\n", title);
    printf("%-26s %-10s %-18s %s\n", "Test", "Expected", "Actual", "Result");
    printf("%-26s %-10s %-18s %s\n", "--------------------------", "----------",
           "------------------", "------");
    cur = &tallies[ntallies++];
    cur->name = title;
}

static void row(const char *test, const char *expected, const char *actual, int ok)
{
    printf("%-26s %-10s %-18s %s\n", test, expected, actual, ok ? "PASS" : "FAIL");
    total++;
    if (!ok) failures++;
    if (cur) { if (ok) cur->pass++; else cur->fail++; }
}

static const char *actual_str(enum actual a)
{
    switch (a) {
    case A_BLOCKED_SIGSYS: return "BLOCKED (SIGSYS)";
    case A_BLOCKED_ERRNO:  return "BLOCKED (EPERM/ACCES)";
    case A_ALLOWED:        return "ALLOWED";
    default:               return "ERROR";
    }
}

static pid_t spawn(char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) dup2(dn, 2);
        alarm(10);                         /* hung daemon -> SIGALRM -> ERROR */
        execv("./confined_d", argv);
        _exit(127);
    }
    return p;
}

static enum actual run_one(const char *probe, const char *flag)
{
    char *argv[6]; int i = 0;
    argv[i++] = "confined_d";
    argv[i++] = "--probe"; argv[i++] = (char *)probe;
    if (flag) argv[i++] = (char *)flag;
    argv[i] = NULL;

    int st;
    pid_t p = spawn(argv);
    if (p < 0 || waitpid(p, &st, 0) < 0) return A_ERROR;
    if (WIFSIGNALED(st)) return WTERMSIG(st) == SIGSYS ? A_BLOCKED_SIGSYS : A_ERROR;
    if (WIFEXITED(st)) {
        switch (WEXITSTATUS(st)) {
        case PROBE_BLOCKED: return A_BLOCKED_ERRNO;
        case PROBE_ALLOWED: return A_ALLOWED;
        default:            return A_ERROR;
        }
    }
    return A_ERROR;
}

/* What each layer combination is expected to do.
 * Only seccomp stops fork() and PTRACE_TRACEME: AppArmor has no rule for
 * fork, and it skips the ptrace check when the tracer (our parent) is
 * unconfined. With --no-seccomp these two are therefore expected ALLOWED.
 * This is a documented gap of the other two layers (see README, Report). */
static enum expect expected_for(const char *flag, const char *probe)
{
    if (flag && !strcmp(flag, "--no-seccomp") &&
        (!strcmp(probe, "fork_child") || !strcmp(probe, "ptrace_self")))
        return E_ALLOWED;
    return E_BLOCKED;
}

static void probe_catalog(const char *flag, const char *title)
{
    section(title);
    const char *const *lists[2] = { probe_names, extra_probe_names };
    for (int l = 0; l < 2; l++) {
        for (int i = 0; lists[l][i]; i++) {
            const char *pn = lists[l][i];
            enum actual a = run_one(pn, flag);
            enum expect e = expected_for(flag, pn);
            int ok = (a == A_ERROR) ? 0
                   : e == E_BLOCKED ? (a == A_BLOCKED_SIGSYS || a == A_BLOCKED_ERRNO)
                                    : (a == A_ALLOWED);
            row(pn, e == E_BLOCKED ? "BLOCKED" : "ALLOWED", actual_str(a), ok);
        }
    }
}

/* ---------- client helpers ---------- */

static int connect_retry(int port)
{
    for (int i = 0; i < 50; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) return fd;
        close(fd);
        usleep(100000);
    }
    return -1;
}

/* Sends msg, reads until n bytes or EOF/timeout. Returns bytes read. */
static ssize_t exchange(int fd, const char *msg, size_t len, char *buf, size_t cap, size_t want)
{
    struct timeval tv = { .tv_sec = 3 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (len && write(fd, msg, len) != (ssize_t)len) return -1;
    size_t got = 0;
    while (got < want && got < cap - 1) {
        ssize_t r = read(fd, buf + got, cap - 1 - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    buf[got] = 0;
    return (ssize_t)got;
}

static int read_file(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = 0;
    return 0;
}

/* ---------- control + process state of the default run ---------- */

static void liveness_and_state(void)
{
    char *argv[] = { "confined_d", "-p", "9100", NULL };
    pid_t p = spawn(argv);
    char buf[2048] = {0};

    section("Default run: liveness and protocol (all three layers)");
    int fd = connect_retry(ECHO_PORT);
    exchange(fd, "hello\n", fd >= 0 ? 6 : 0, buf, sizeof buf, 6);
    row("echo_works", "ALLOWED", !strcmp(buf, "HELLO\n") ? "ALLOWED" : "FAILED",
        fd >= 0 && !strcmp(buf, "HELLO\n"));

    memset(buf, 0, sizeof buf);
    exchange(fd, "abc\nXyZ\n", fd >= 0 ? 8 : 0, buf, sizeof buf, 8);
    row("echo_two_lines", "ALLOWED", !strcmp(buf, "ABC\nXYZ\n") ? "ALLOWED" : "FAILED",
        !strcmp(buf, "ABC\nXYZ\n"));
    if (fd >= 0) close(fd);

    /* A line over 1024 bytes must close the connection (no reply). */
    int fd2 = connect_retry(ECHO_PORT);
    static char big[1500];
    memset(big, 'a', sizeof big);
    big[sizeof big - 1] = '\n';
    memset(buf, 0, sizeof buf);
    ssize_t r = fd2 >= 0 ? exchange(fd2, big, sizeof big, buf, sizeof buf, 1) : -1;
    row("overlong_line_closes", "CLOSED", r == 0 ? "CLOSED" : "NOT CLOSED", r == 0);
    if (fd2 >= 0) close(fd2);

    /* Daemon must still serve after that. */
    int fd3 = connect_retry(ECHO_PORT);
    memset(buf, 0, sizeof buf);
    exchange(fd3, "again\n", fd3 >= 0 ? 6 : 0, buf, sizeof buf, 6);
    row("serves_after_close", "ALLOWED", !strcmp(buf, "AGAIN\n") ? "ALLOWED" : "FAILED",
        !strcmp(buf, "AGAIN\n"));
    if (fd3 >= 0) close(fd3);

    /* ---- /proc/PID/status ---- */
    section("Default run: /proc/PID/status and attr/current");
    char path[64], st[8192], act[64];
    snprintf(path, sizeof path, "/proc/%d/status", p);
    if (read_file(path, st, sizeof st) == 0) {
        unsigned ur = 0, ue = 1, us = 1, gr = 0, ge = 1, gs = 1;
        int nnp = -1, sec = -1, got_u = 0, got_g = 0;
        char *l;
        if ((l = strstr(st, "\nUid:")))
            got_u = sscanf(l, "\nUid: %u %u %u", &ur, &ue, &us) == 3;
        if ((l = strstr(st, "\nGid:")))
            got_g = sscanf(l, "\nGid: %u %u %u", &gr, &ge, &gs) == 3;
        if ((l = strstr(st, "\nNoNewPrivs:"))) sscanf(l, "\nNoNewPrivs: %d", &nnp);
        if ((l = strstr(st, "\nSeccomp:")))    sscanf(l, "\nSeccomp: %d", &sec);
        int groups_empty = 0;
        if ((l = strstr(st, "\nGroups:"))) {
            l += 8;
            while (*l == ' ' || *l == '\t') l++;
            groups_empty = (*l == '\n' || *l == 0);
        }
        snprintf(act, sizeof act, "%u/%u/%u", ur, ue, us);
        row("Uid real/eff/saved", "non-root", act, got_u && ur && ue && us);
        snprintf(act, sizeof act, "%u/%u/%u", gr, ge, gs);
        row("Gid real/eff/saved", "non-root", act, got_g && gr && ge && gs);
        row("Groups", "empty", groups_empty ? "empty" : "NOT EMPTY", groups_empty);
        snprintf(act, sizeof act, "%d", nnp);
        row("NoNewPrivs", "1", act, nnp == 1);
        snprintf(act, sizeof act, "%d", sec);
        row("Seccomp", "2", act, sec == 2);
    } else {
        row("read /proc/PID/status", "readable", "FAILED", 0);
    }

    snprintf(path, sizeof path, "/proc/%d/attr/current", p);
    char lab[256] = {0};
    int rd = read_file(path, lab, sizeof lab) == 0;
    lab[strcspn(lab, "\n")] = 0;
    int ok = rd && lab[0] && strncmp(lab, "unconfined", 10) != 0 && strstr(lab, "confined_d") &&
             strstr(lab, "(enforce)");
    row("AppArmor label", "confined", lab[0] ? lab : "(unreadable)", ok);

    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
}

int main(void)
{
    if (geteuid() != 0) { fprintf(stderr, "run as root: sudo make test\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);

    printf("confined_d test harness\n");

    liveness_and_state();
    probe_catalog(NULL,            "Probes: all layers (default run)");
    probe_catalog("--no-seccomp",  "Probes: --no-seccomp (privdrop + MAC)");
    probe_catalog("--no-mac",      "Probes: --no-mac (privdrop + seccomp)");
    probe_catalog("--no-privdrop", "Probes: --no-privdrop (seccomp + MAC)");

    printf("\n== Summary ==\n");
    for (int i = 0; i < ntallies; i++)
        printf("%-58s %2d pass, %d fail\n", tallies[i].name, tallies[i].pass, tallies[i].fail);
    printf("\n%d test(s), %d failure(s): %s\n", total, failures,
           failures ? "FAIL" : "ALL PASS");
    return failures ? 1 : 0;
}
