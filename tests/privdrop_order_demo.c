/* M2: shows WHY the order setgroups -> setgid -> setuid matters.
 * Build: gcc -Wall -Wextra -Werror -o privdrop_order_demo tests/privdrop_order_demo.c
 * Run as root, in the VM:  sudo ./privdrop_order_demo confd
 *
 * Each scenario runs in its own forked child, started with extra
 * supplementary groups so the effect is visible, and prints the IDs it ends up with. */
#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *step(int rc) { return rc == 0 ? "ok" : strerror(errno); }

static void show(const char *tag)
{
    gid_t g[64];
    int n = getgroups(64, g);
    printf("    %s uid=%u gid=%u supplementary-groups=%d [", tag,
           (unsigned)getuid(), (unsigned)getgid(), n);
    for (int i = 0; i < n; i++) printf("%s%u", i ? " " : "", (unsigned)g[i]);
    printf("]\n");
}

static void scenario(const char *title, const char *order, uid_t uid, gid_t gid)
{
    printf("%s\n", title);
    fflush(stdout);                  /* do not duplicate buffered output in the child */
    pid_t p = fork();
    if (p == 0) {
        gid_t extra[] = { 0, 6, 42 };            /* stand-ins for root, disk, shadow */
        if (setgroups(3, extra) != 0) { perror("setgroups(extra)"); _exit(2); }
        show("before:");
        int r;
        for (const char *c = order; *c; c++) {
            if (*c == 'G') { r = setgroups(0, NULL); printf("    setgroups(0,NULL) -> %s\n", step(r)); }
            if (*c == 'g') { r = setgid(gid);        printf("    setgid(%u)        -> %s\n", (unsigned)gid, step(r)); }
            if (*c == 'u') { r = setuid(uid);        printf("    setuid(%u)        -> %s\n", (unsigned)uid, step(r)); }
        }
        show("after: ");
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
    printf("\n");
}

int main(int argc, char **argv)
{
    if (geteuid() != 0) { fprintf(stderr, "run as root\n"); return 2; }
    struct passwd *pw = getpwnam(argc > 1 ? argv[1] : "confd");
    if (!pw) { fprintf(stderr, "unknown user\n"); return 2; }

    scenario("A) required order: setgroups, setgid, setuid", "Ggu", pw->pw_uid, pw->pw_gid);
    scenario("B) setgid before setgroups (both still run as root): also fine", "gGu", pw->pw_uid, pw->pw_gid);
    scenario("C) setuid FIRST, then the rest: setgroups/setgid lose their privilege", "uGg", pw->pw_uid, pw->pw_gid);
    scenario("D) setgroups skipped: setgid/setuid do not touch the supplementary groups", "gu", pw->pw_uid, pw->pw_gid);
    return 0;
}
