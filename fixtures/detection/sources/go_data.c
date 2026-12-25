/* The marks of Go's build information, kept as data a program may change. */
#include <stdio.h>

char magic[] = "\xff Go buildinf:";
char release[] = "go1.99.9";

int main(void)
{
    puts(magic + 1);
    puts(release);
    return 0;
}
