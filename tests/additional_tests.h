#ifndef ADDITIONAL_TESTS_H
#define ADDITIONAL_TESTS_H

/* M5's extra probes (tests/additional_tests.c). Kept out of probes.h on
 * purpose: the grader may swap in their own probes.c and probes.h, and the
 * build must still work. Same return codes as run_probe(). */
#include "../probes.h"

probe_result run_extra_probe(const char *name);
extern const char *const extra_probe_names[];   /* NULL-terminated */

#endif
