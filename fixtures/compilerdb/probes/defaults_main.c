/* Links the code of defaults.c into an executable. */
#include <stddef.h>

void fkb_string_copy(const char *source);
void fkb_bounded_copy(const char *source, size_t count);
void fkb_large_frame(void);
long fkb_frame(long value);

void fkb_sink(char *buffer)
{
    buffer[0] = 0;
}

int main(int argc, char **argv)
{
    fkb_string_copy("x");
    fkb_bounded_copy(argv[0], (size_t)argc);
    fkb_large_frame();
    return (int)fkb_frame(argc) - argc;
}
