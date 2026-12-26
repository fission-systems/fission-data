/* A path below the source tree of the Rust standard library as data of a C
 * program. The rules for C compilers stop at such a path, because it is all
 * that older releases of rustc leave. */
#include <stdio.h>

int main(void)
{
    puts("vendor/library/core/src/table.c");
    return 0;
}
