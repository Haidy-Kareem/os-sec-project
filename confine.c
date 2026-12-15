#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <seccomp.h>
/* #include <sys/apparmor.h>  // AppArmor option: link with -lapparmor */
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

static void enter_mac(void)
{
    /* TODO(student): AppArmor: aa_change_profile("confined_d") or rely on
     * an attached profile and verify /proc/self/attr/current.
     * SELinux: setcon("confined_d_t") from libselinux.
     * Abort if the label is still unconfined. */
}

/* Required startup order (steps 4-8; steps 1-3 and 9 live in main()). */
void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop) drop_privileges(o->user);   /* 4 drop, 5 verify */
    set_no_new_privs();                              /* 6 always, even with --no-privdrop */
    if (!o->no_seccomp) install_seccomp();           /* 7 */
    if (!o->no_mac) enter_mac();                     /* 8 */
}
