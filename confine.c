#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

/* ------------------------------------------------------------------ */
/* M2: privilege drop (startup steps 4, 5 and 6)                       */
/* ------------------------------------------------------------------ */

/* Step 5. Proves the drop cannot be undone. Runs BEFORE seccomp, because the
 * filter does not allow the setuid family and these calls must really reach
 * the kernel. Aborts on the first problem. */
static void verify_privdrop(uid_t uid, gid_t gid)
{
    /* 1. The kernel must REFUSE to give root back. Both calls must fail. */
    if (setuid(0) == 0) die_msg("privilege drop is reversible: setuid(0) succeeded");
    if (setgid(0) == 0) die_msg("privilege drop is reversible: setgid(0) succeeded");

    /* 2. Real, effective AND saved IDs must be the target account. A saved
     *    set-user-ID of 0 would let the process switch back to root. */
    uid_t ru, eu, su;
    gid_t rg, eg, sg;
    if (getresuid(&ru, &eu, &su) != 0) die("getresuid");
    if (getresgid(&rg, &eg, &sg) != 0) die("getresgid");
    if (ru == 0 || eu == 0 || su == 0)
        die_msg("privilege drop failed: a root uid is left in real/effective/saved");
    if (rg == 0 || eg == 0 || sg == 0)
        die_msg("privilege drop failed: a root gid is left in real/effective/saved");
    if (ru != uid || eu != uid || su != uid)
        die_msg("privilege drop failed: uid is not the target account");
    if (rg != gid || eg != gid || sg != gid)
        die_msg("privilege drop failed: gid is not the target account");

    /* 3. No supplementary groups (root's shadow, disk, ... must be gone). */
    int ngroups = getgroups(0, NULL);
    if (ngroups < 0) die("getgroups");
    if (ngroups != 0) die_msg("privilege drop failed: supplementary groups remain");

    /* 4. No capabilities may survive the uid change (effective or permitted). */
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct   cap[2];
    memset(cap, 0, sizeof cap);
    if (syscall(SYS_capget, &hdr, cap) != 0) die("capget");
    if (cap[0].effective || cap[1].effective || cap[0].permitted || cap[1].permitted)
        die_msg("privilege drop failed: capabilities remain after setuid");
}

/* Step 4. Order matters: setgroups, then setgid, then setuid LAST.
 * setgroups() and setgid() need root (CAP_SETGID); setuid() to a non-root
 * user throws that power away, so it must come last. Reversed, setgid and
 * setgroups fail with EPERM and the process would keep root's group and
 * supplementary groups while looking like an unprivileged user. */
static void drop_privileges(const char *user)
{
    if (geteuid() != 0)
        die_msg("privilege drop needs root at startup (--no-privdrop is for testing only)");

    /* Look the account up BEFORE the drop: NSS may open /etc files, and the
     * filter and MAC layers will not allow that afterwards. */
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user (create it with: useradd --system --no-create-home --shell /usr/sbin/nologin confd)");
    const uid_t uid = pw->pw_uid;
    const gid_t gid = pw->pw_gid;
    if (uid == 0 || gid == 0) die_msg("refusing to drop to a root uid/gid");

    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(gid) != 0)        die("setgid");
    if (setuid(uid) != 0)        die("setuid");

    verify_privdrop(uid, gid);          /* step 5 */
}

/* Step 6. Without this an unprivileged process may not load a seccomp filter
 * (seccomp_load fails with EACCES); it also stops execve() of setuid or
 * file-capability binaries from gaining privilege. */
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) die_msg("NO_NEW_PRIVS did not stick");
}

/* ------------------------------------------------------------------ */
/* M3: seccomp filter (startup step 7)                                 */
/* ------------------------------------------------------------------ */

/* Adds one rule and aborts if libseccomp refuses it. */
#define ALLOW(ctx, nr, ...)                                                  \
    do {                                                                     \
        if (seccomp_rule_add((ctx), SCMP_ACT_ALLOW, (nr), __VA_ARGS__) != 0) \
            die_msg("seccomp_rule_add failed for " #nr);                     \
    } while (0)

/* Step 7. Default action: SCMP_ACT_KILL_PROCESS. A forbidden call is not
 * "handled": the process is killed with SIGSYS, so injected code cannot
 * ignore an EPERM and carry on, and the test harness (harness/run_tests.c)
 * reads a SIGSYS death as BLOCKED. Every allowed syscall is justified in
 * syscalls.md. Runs after NO_NEW_PRIVS (step 6) and after the drop is
 * verified, so no setuid-family call has to be allowed. */
static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* Client loop (serve / handle_client). Arguments are pinned to exactly
     * what confined_d.c passes, so an injected call with other values dies.
     * accept4(lfd, NULL, NULL, SOCK_CLOEXEC): no peer address is wanted. */
    ALLOW(ctx, SCMP_SYS(accept4), 3,
          SCMP_A1(SCMP_CMP_EQ, 0),
          SCMP_A2(SCMP_CMP_EQ, 0),
          SCMP_A3(SCMP_CMP_EQ, SOCK_CLOEXEC));
    /* read(): never more than the 512-byte chunk buffer, and never stdin. */
    ALLOW(ctx, SCMP_SYS(read), 2,
          SCMP_A0(SCMP_CMP_GE, 3),
          SCMP_A2(SCMP_CMP_LE, 512));
    /* write(): client sockets and the stderr log (fd 2); never stdin/stdout. */
    ALLOW(ctx, SCMP_SYS(write), 1, SCMP_A0(SCMP_CMP_GE, 2));
    ALLOW(ctx, SCMP_SYS(close), 1, SCMP_A0(SCMP_CMP_GE, 3));

    /* Heap growth for malloc/stdio. Memory may never become executable:
     * PROT_EXEC is refused, so shellcode cannot be placed in a new mapping. */
    ALLOW(ctx, SCMP_SYS(brk), 0);
    ALLOW(ctx, SCMP_SYS(munmap), 0);
    ALLOW(ctx, SCMP_SYS(mmap), 1, SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0));

    /* Termination (exit(), _exit(), die()). */
    ALLOW(ctx, SCMP_SYS(exit_group), 0);

    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

/* ------------------------------------------------------------------ */
/* M4: MAC confinement (startup steps 3 and 8)                         */
/* ------------------------------------------------------------------ */

/* Name of the AppArmor profile in policy/usr.local.bin.confined_d. */
#define MAC_PROFILE "/usr/local/bin/confined_d"

/* Before we switch into the profile ourselves, make sure it is loaded and in
 * enforce mode. The switch would happily put us into a complain-mode profile,
 * which only logs and blocks nothing, and the label would still look
 * confined. The kernel lists every loaded profile with its mode in this file.
 * We are still root and before seccomp here, so stdio is fine. */
static void check_profile_enforced(void)
{
    FILE *f = fopen("/sys/kernel/security/apparmor/profiles", "re");
    if (f == NULL) die("open /sys/kernel/security/apparmor/profiles");
    char line[512];
    bool found = false;
    while (!found && fgets(line, sizeof line, f) != NULL)
        found = strcmp(line, MAC_PROFILE " (enforce)\n") == 0;
    if (fclose(f) != 0) die("close /sys/kernel/security/apparmor/profiles");
    if (!found)
        die_msg("MAC: " MAC_PROFILE " is not loaded in enforce mode (run: sudo make load-profile)");
}

/* Step 3. Reads our AppArmor label while still root (after setuid() the
 * /proc/self files belong to root and the profile's "owner" rule would no
 * longer match). Returns true if the kernel already attached the profile at
 * exec, which happens when the installed /usr/local/bin/confined_d is run,
 * and false if we are unconfined (e.g. ./confined_d run by the harness). */
static bool mac_attached(void)
{
    char label[256];
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("open /proc/self/attr/current");
    ssize_t n = read(fd, label, sizeof label - 1);
    if (n < 0) die("read /proc/self/attr/current");
    if (close(fd) != 0) die("close /proc/self/attr/current");
    label[n] = '\0';
    label[strcspn(label, "\n")] = '\0';

    if (strcmp(label, MAC_PROFILE " (enforce)") == 0) return true;
    if (strcmp(label, "unconfined") == 0) {
        check_profile_enforced();       /* we switch into it at step 8 */
        return false;
    }
    fprintf(stderr, "confined_d: MAC label is \"%s\"\n", label);
    die_msg("MAC: wrong profile, or not in enforce mode (run aa-enforce)");
}

/* Only when the profile is not attached. Opened after the drop and
 * NO_NEW_PRIVS, because the kernel only accepts a write to attr/current from
 * the same credentials that opened it, and before seccomp (step 7), because
 * the filter has no open/openat. */
static int open_mac_switch(void)
{
    int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) die("open /proc/self/attr/current for writing");
    return fd;
}

/* Step 8. If the profile was attached at exec there is nothing left to do.
 * Otherwise switch into it now, the same thing aa_change_profile() does.
 * That library call is not used because it opens /proc/self/attr itself,
 * which the seccomp filter would kill. Writing to the descriptor opened
 * earlier only needs write() and close(), which are already allowed. */
static void enter_mac(int switch_fd)
{
    if (switch_fd >= 0) {
        static const char cmd[] = "changeprofile " MAC_PROFILE;
        if (write(switch_fd, cmd, sizeof cmd - 1) != (ssize_t)(sizeof cmd - 1))
            die("MAC: changeprofile " MAC_PROFILE " (is the profile loaded?)");
        if (close(switch_fd) != 0) die("close /proc/self/attr/current");
    }
    fprintf(stderr, "confined_d: MAC label %s (enforce)\n", MAC_PROFILE);
}

/* Required startup order (steps 3-8; steps 1-2 and 9 live in main()).
 * --no-mac skips every MAC part: reading the label, the switch and the
 * check. It cannot remove a profile the kernel attached at exec, so a run
 * with no MAC at all must use the uninstalled ./confined_d. */
void confine(const struct confine_opts *o)
{
    bool attached = false;
    int switch_fd = -1;
    if (!o->no_mac) attached = mac_attached();                  /* 3 */

    if (!o->no_privdrop) drop_privileges(o->user);              /* 4 drop, 5 verify */
    set_no_new_privs();                                         /* 6 always, even with --no-privdrop */
    if (!o->no_mac && !attached) switch_fd = open_mac_switch(); /* still before the filter */
    if (!o->no_seccomp) install_seccomp();                      /* 7 */
    if (!o->no_mac) enter_mac(switch_fd);                       /* 8 */
}
