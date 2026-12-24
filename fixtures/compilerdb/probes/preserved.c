/*
 * Prints which registers keep their value across a call to fkb_pressure,
 * which needs more registers than there are: "register NAME preserved" or
 * "register NAME clobbered". The sentinels are set and read by
 * preserved_<arch>.S.
 */
#include <stdint.h>
#include <stdio.h>

#if defined(__x86_64__)
static const char *const NAMES[] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8",
    "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};
#elif defined(__aarch64__)
static const char *const NAMES[] = {
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8",
    "x9", "x10", "x11", "x12", "x13", "x14", "x15",
    "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"
};
#else
#error "no sentinel routine for this architecture"
#endif

#define COUNT (sizeof NAMES / sizeof NAMES[0])
#define SENTINEL(index) (UINT64_C(0x5e5e000000000000) + (index))

extern uint64_t fkb_after[];

void fkb_preserved(void (*callee)(void));
void fkb_pressure(void);

int main(void)
{
    size_t index;

    fkb_preserved(fkb_pressure);
    for (index = 0; index < COUNT; index++)
        printf("register %s %s\n", NAMES[index],
               fkb_after[index] == SENTINEL(index) ? "preserved" : "clobbered");
    return 0;
}
