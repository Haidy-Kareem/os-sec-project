#ifndef PROBES_H
#define PROBES_H

typedef enum { PROBE_BLOCKED = 0, PROBE_ALLOWED = 1, PROBE_ERROR = 2 } probe_result;

/* Runs one forbidden action. Returns BLOCKED if the kernel refused it with
 * EPERM or EACCES, ALLOWED if it succeeded, and ERROR for any other errno or
 * an unknown probe name. A seccomp kill (SIGSYS) never returns. */
probe_result run_probe(const char *name);

extern const char *const probe_names[];   /* NULL-terminated */

#endif
