/* The markers of every rule as string literals. A literal is data of the
 * program, not a mark of the compiler that built it. */
#include <stdio.h>

static const char *const markers[] = {
    "GCC: (GNU) 99.9.9",
    "clang version 99.9.9",
    "rustc version 9.9.9 (0000000000 2000-01-01)",
    "\xff Go buildinf:",
    "go1.99.9",
    "Mingw-w64 runtime failure:",
    "/rustc/0123456789abcdef0123456789abcdef01234567/library",
    "GLIBC_9.99",
};

int main(void)
{
    for (size_t index = 0; index < sizeof markers / sizeof *markers; index++)
        puts(markers[index]);
    return 0;
}
