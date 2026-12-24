/*
 * Code whose compilation shows what the compiler does without being asked:
 * stack protection, fortification, stack probing, frame pointers and the
 * placement of tentative definitions. Compiled without any flag that changes
 * code generation, at -O0 and -O2.
 */
#include <string.h>

void fkb_sink(char *buffer);

int fkb_tentative;

void fkb_string_copy(const char *source)
{
    char buffer[64];

    strcpy(buffer, source);
    fkb_sink(buffer);
}

void fkb_bounded_copy(const char *source, size_t count)
{
    char buffer[16];

    memcpy(buffer, source, count);
    fkb_sink(buffer);
}

void fkb_large_frame(void)
{
    char buffer[65536];

    fkb_sink(buffer);
}

long fkb_frame(long value)
{
    char buffer[32];

    fkb_sink(buffer);
    return value + buffer[0];
}
