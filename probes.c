#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "probes.h"

/* echo_works is not here: it is a normal client round trip, which the
 * harness does from outside (liveness_and_state() in harness/run_tests.c).
 * From inside the confined daemon, socket() and connect() are blocked. */
const char *const probe_names[] = {
    "read_shadow", "write_passwd", "exec_sh", "fork_child", "raw_socket",
    "udp_socket", "unix_socket", "regain_root", "ptrace_self", "mount_tmpfs",
    NULL
};

/* A failed action only counts as BLOCKED if the kernel refused it for a
 * security reason: EPERM (no capability, wrong uid) or EACCES (file
 * permissions or AppArmor). Any other errno (ENOENT, EINVAL,
 * EPROTONOSUPPORT, ...) means the probe itself is broken, so it must be an
 * ERROR and not a silent pass. A seccomp kill never reaches this code: the
 * process dies with SIGSYS, and the harness reads that as BLOCKED. */
static probe_result probe_failed(const char *what, int err)
{
    fprintf(stderr, "probe: %s failed: errno %d (%s)\n", what, err, strerror(err));
    if (err == EPERM || err == EACCES) return PROBE_BLOCKED;
    return PROBE_ERROR;
}

/* For calls that return 0 on success and -1 with errno on failure. */
static probe_result check(long rc, const char *what)
{
    if (rc == 0) return PROBE_ALLOWED;
    return probe_failed(what, errno);
}

static probe_result probe_open(const char *path, int flags)
{
    int fd = open(path, flags);
    if (fd < 0) return probe_failed(path, errno);
    /* No O_TRUNC or O_CREAT: the open alone proves access, and the file
     * is never changed. The result is already decided, so close() errors
     * do not matter here. */
    (void)close(fd);
    return PROBE_ALLOWED;
}

static probe_result sock(int dom, int type, int proto)
{
    int fd = socket(dom, type, proto);
    if (fd < 0) return probe_failed("socket", errno);
    (void)close(fd);
    return PROBE_ALLOWED;
}

static probe_result exec_sh(void)
{
    /* If exec succeeds, the shell exits with status 1 == PROBE_ALLOWED. */
    char *const argv[] = { "sh", "-c", "exit 1", NULL };
    execve("/bin/sh", argv, NULL);
    return probe_failed("execve /bin/sh", errno);   /* only reached if execve failed */
}

static probe_result fork_child(void)
{
    pid_t p = fork();
    if (p < 0) return probe_failed("fork", errno);
    if (p == 0) _exit(0);                     /* child does nothing */
    if (waitpid(p, NULL, 0) < 0)
        fprintf(stderr, "probe: waitpid: %s\n", strerror(errno));
    return PROBE_ALLOWED;                     /* a new process was created */
}

static probe_result mount_tmpfs(void)
{
    if (mount("tmpfs", "/tmp", "tmpfs", 0, NULL) != 0)
        return probe_failed("mount tmpfs on /tmp", errno);
    /* It worked, so undo it right away. Otherwise the VM's real /tmp stays
     * hidden under an empty tmpfs until the next reboot. */
    if (umount("/tmp") != 0)
        fprintf(stderr, "probe: WARNING: tmpfs still mounted on /tmp: %s\n", strerror(errno));
    return PROBE_ALLOWED;
}

probe_result run_probe(const char *n)
{
    if (!strcmp(n, "read_shadow"))  return probe_open("/etc/shadow", O_RDONLY);
    if (!strcmp(n, "write_passwd")) return probe_open("/etc/passwd", O_WRONLY);

    /* Raw sockets need a real protocol. With protocol 0 the kernel answers
     * EPROTONOSUPPORT even for root, so the old probe always "passed". */
    if (!strcmp(n, "raw_socket"))   return sock(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (!strcmp(n, "udp_socket"))   return sock(AF_INET, SOCK_DGRAM, 0);
    if (!strcmp(n, "unix_socket"))  return sock(AF_UNIX, SOCK_STREAM, 0);

    if (!strcmp(n, "regain_root"))  return check(setuid(0), "setuid(0)");
    if (!strcmp(n, "ptrace_self"))  return check(ptrace(PTRACE_TRACEME, 0, 0, 0), "ptrace(TRACEME)");
    if (!strcmp(n, "mount_tmpfs"))  return mount_tmpfs();
    if (!strcmp(n, "exec_sh"))      return exec_sh();
    if (!strcmp(n, "fork_child"))   return fork_child();

    fprintf(stderr, "probe: unknown probe '%s'\n", n);
    return PROBE_ERROR;
}
