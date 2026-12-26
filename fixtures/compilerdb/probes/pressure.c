/* A function that keeps more values alive than there are registers, and a
 * leaf function with a small frame. Both are inspected after compilation. */

volatile long fkb_seed[32];

void fkb_pressure(void)
{
#define LOAD(n) long v##n = fkb_seed[n];
#define MIX(n, a, b) v##n += v##a * v##b + round;
#define STORE(n) fkb_seed[n] = v##n;
#define EACH(F) F(0) F(1) F(2) F(3) F(4) F(5) F(6) F(7) F(8) F(9) F(10) F(11) \
    F(12) F(13) F(14) F(15) F(16) F(17) F(18) F(19) F(20) F(21) F(22) F(23) \
    F(24) F(25) F(26) F(27) F(28) F(29) F(30) F(31)
    EACH(LOAD)
    long round;
    for (round = 0; round < fkb_seed[0] + 3; round++) {
        MIX(0, 31, 1) MIX(1, 0, 2) MIX(2, 1, 3) MIX(3, 2, 4) MIX(4, 3, 5)
        MIX(5, 4, 6) MIX(6, 5, 7) MIX(7, 6, 8) MIX(8, 7, 9) MIX(9, 8, 10)
        MIX(10, 9, 11) MIX(11, 10, 12) MIX(12, 11, 13) MIX(13, 12, 14)
        MIX(14, 13, 15) MIX(15, 14, 16) MIX(16, 15, 17) MIX(17, 16, 18)
        MIX(18, 17, 19) MIX(19, 18, 20) MIX(20, 19, 21) MIX(21, 20, 22)
        MIX(22, 21, 23) MIX(23, 22, 24) MIX(24, 23, 25) MIX(25, 24, 26)
        MIX(26, 25, 27) MIX(27, 26, 28) MIX(28, 27, 29) MIX(29, 28, 30)
        MIX(30, 29, 31) MIX(31, 30, 0)
    }
    EACH(STORE)
}

long fkb_leaf(long index, long value)
{
    volatile long local[4];

    local[index & 3] = value;
    return local[(index + 1) & 3] + value;
}
