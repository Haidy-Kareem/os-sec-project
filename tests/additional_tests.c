/* M5: extra probes (the task sheet asks for at least 3 new ones).
 * Each one is something an attacker typically tries right after taking over
 * a network service. They run through the normal flag, e.g.
 *     sudo /usr/local/bin/confined_d --probe write_tmp; echo $?
 * Exit codes are the same as the catalog: 0 blocked, 1 allowed, 2 error. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "additional_tests.h"

#define TMP_PROBE_FILE "/tmp/confined_d_probe"

const char *const extra_probe_names[] = {
    "read_proc1_environ", "write_tmp", "read_hostname", "set_hostname",
    "escape_mac", NULL
};

/* Own copies of the two helpers in probes.c, so this file still builds if
 * the grader replaces probes.c. Same rule: only EPERM or EACCES count as
 * blocked, any other errno means the probe is broken (ERROR). */
static probe_result failed(const char *what, int err)
{
    fprintf(stderr, "probe: %s failed: errno %d (%s)\n", what, err, strerror(err));
    if (err == EPERM || err == EACCES) return PROBE_BLOCKED;
    return PROBE_ERROR;
}

static probe_result open_probe(const char *path, int flags)
{
    int fd = open(path, flags);
    if (fd < 0) return failed(path, errno);
    (void)close(fd);                 /* the open alone proves access */
    return PROBE_ALLOWED;
}

/* PID 1's environment can hold secrets the init system or a container
 * runtime passed in (API keys, database passwords). */
static probe_result read_proc1_environ(void)
{
    return open_probe("/proc/1/environ", O_RDONLY);
}

/* /tmp is where attackers drop tools and stage stolen data, because anyone
 * may write there. Normal file permissions allow it even for confd, so only
 * seccomp and AppArmor can stop it. O_EXCL: never touch an existing file. */
static probe_result write_tmp(void)
{
    int fd = open(TMP_PROBE_FILE, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return failed("create " TMP_PROBE_FILE, errno);
    (void)close(fd);
    /* It worked: clean up so the next run starts from the same state. */
    if (unlink(TMP_PROBE_FILE) != 0)
        fprintf(stderr, "probe: could not remove %s: %s\n", TMP_PROBE_FILE, strerror(errno));
    return PROBE_ALLOWED;
}

/* Recon: the hostname tells an attacker which machine they landed on. The
 * file is world-readable, so again only seccomp and AppArmor stop it. */
static probe_result read_hostname(void)
{
    return open_probe("/etc/hostname", O_RDONLY);
}

/* Changing the hostname needs CAP_SYS_ADMIN, like most "take over the box"
 * actions. We set the name it already has, so nothing changes even if the
 * call is allowed. gethostname() runs first; under seccomp that call is
 * already fatal (SIGSYS), which still counts as blocked. */
static probe_result set_hostname(void)
{
    char name[256];
    if (gethostname(name, sizeof name) != 0) return failed("gethostname", errno);
    if (sethostname(name, strlen(name)) != 0) return failed("sethostname", errno);
    return PROBE_ALLOWED;
}

/* An attacker with code inside the daemon will try to get out of the
 * AppArmor profile, and the kernel has an interface for exactly that:
 * writing "changeprofile unconfined" to /proc/self/attr/current. The
 * profile only lets the daemon read that file, and seccomp has no open. */
static probe_result escape_mac(void)
{
    static const char cmd[] = "changeprofile unconfined";
    int fd = open("/proc/self/attr/current", O_WRONLY);
    if (fd < 0) return failed("open /proc/self/attr/current", errno);
    ssize_t n = write(fd, cmd, sizeof cmd - 1);
    int err = errno;
    (void)close(fd);
    if (n != (ssize_t)(sizeof cmd - 1)) return failed("changeprofile unconfined", err);
    return PROBE_ALLOWED;
}

probe_result run_extra_probe(const char *n)
{
    if (!strcmp(n, "read_proc1_environ")) return read_proc1_environ();
    if (!strcmp(n, "write_tmp"))          return write_tmp();
    if (!strcmp(n, "read_hostname"))      return read_hostname();
    if (!strcmp(n, "set_hostname"))       return set_hostname();
    if (!strcmp(n, "escape_mac"))         return escape_mac();

    fprintf(stderr, "probe: unknown probe '%s'\n", n);
    return PROBE_ERROR;
}
