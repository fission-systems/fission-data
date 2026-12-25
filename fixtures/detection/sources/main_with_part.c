#include <stdio.h>

int part(int value);

int main(int argc, char **argv)
{
    (void)argv;
    printf("%d\n", part(argc));
    return 0;
}
