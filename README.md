Build the binaries and tests using the commands below

```sh
gcc -Wall -Wextra -Werror -o confined_d confined_d.c confine.c probes.c tests/additional_tests.c -lseccomp
gcc -Wall -Wextra -o run_tests harness/run_tests.c probes.c
```
