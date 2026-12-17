#include <stdio.h>
#include <string.h>
#include "zlib.h"

int main(void) {
    const unsigned char input[] = "fission phase1 zlib fixture";
    unsigned char compressed[256];
    unsigned char output[256];
    uLongf clen = sizeof compressed;
    uLongf olen = sizeof output;
    int rc = compress2(compressed, &clen, input, (uLong)(sizeof input - 1), Z_BEST_SPEED);
    if (rc != Z_OK) {
        printf("compress2=%d\n", rc);
        return 1;
    }
    rc = uncompress(output, &olen, compressed, clen);
    if (rc != Z_OK || olen != sizeof input - 1 ||
        memcmp(input, output, (size_t)olen) != 0) {
        printf("uncompress=%d olen=%lu\n", rc, (unsigned long)olen);
        return 2;
    }
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, input, (uInt)(sizeof input - 1));
    printf("crc32=%08lx compressed=%lu output=%lu\n",
           (unsigned long)crc, (unsigned long)clen, (unsigned long)olen);
    return 0;
}
