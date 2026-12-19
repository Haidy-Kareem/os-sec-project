#ifndef COMMON_H
#define COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* Fatal errors exit with 2 (= PROBE_ERROR). With --probe, 1 means "the
 * forbidden action was ALLOWED", so a setup failure must never exit with 1,
 * or the harness would report a security hole instead of a broken setup. */
#define EXIT_FATAL 2

#define die(what) do { fprintf(stderr, "%s: %s\n", (what), strerror(errno)); exit(EXIT_FATAL); } while (0)
#define die_msg(msg) do { fprintf(stderr, "%s\n", (msg)); exit(EXIT_FATAL); } while (0)

#endif
