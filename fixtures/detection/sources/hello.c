#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    char line[256];
    snprintf(line, sizeof line, "%.200s is %zu bytes long", argv[0], strlen(argv[0]));
    puts(line);
    return argc > 8 ? EXIT_FAILURE : EXIT_SUCCESS;
}
