/*
 * Measures where the compiler under test expects arguments and leaves return
 * values.
 *
 * Both directions are measured from the side of the code that the compiler
 * generates. The routines in callconv_<arch>.S call functions compiled by it
 * with a different marker in every argument register and stack word, and
 * return to code compiled by it with a different marker in every return
 * register. What that code reads from a parameter or from a result therefore
 * names the place the compiler takes it from, whatever copies it leaves in
 * other registers on the way.
 *
 * Output lines: "argument CASE INDEX LOCATION", "return CASE LOCATION[,...]"
 * and "fact NAME VALUE".
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__x86_64__)
#define GPR_COUNT 6
static const char *const GPR[GPR_COUNT] = {
    "rdi", "rsi", "rdx", "rcx", "r8", "r9"
};
#define RETURN_GPR_COUNT 2
static const char *const RETURN_GPR[RETURN_GPR_COUNT] = { "rax", "rdx" };
#define FPR_PREFIX "xmm"
#define RESULT_POINTER "rdi"
#elif defined(__aarch64__)
#define GPR_COUNT 8
static const char *const GPR[GPR_COUNT] = {
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"
};
#define RETURN_GPR_COUNT 4
static const char *const RETURN_GPR[RETURN_GPR_COUNT] = {
    "x0", "x1", "x2", "x3"
};
#define FPR_PREFIX "v"
#define RESULT_POINTER "x8"
#else
#error "no call routines for this architecture"
#endif

#define FPR_COUNT 8
#define STACK_WORDS 24
#define BUFFER_WORDS 8

/* An argument register holds the address of its own buffer, so that a value
 * passed by reference is found through it. */
uint64_t fkb_memory[GPR_COUNT][BUFFER_WORDS];
uint64_t fkb_fpr_marks[FPR_COUNT];
uint64_t fkb_stack_marks[STACK_WORDS];
uint64_t fkb_scratch[BUFFER_WORDS];
/* What the returning routines leave in the return registers, and what they
 * write to the storage of a result returned in memory. */
uint64_t fkb_return_marks[4];
uint64_t fkb_result_marks[4];
uint64_t fkb_entry_sp;
uint64_t fkb_entry_rax;
void (*fkb_target)(void);

void fkb_call_marked(void (*callee)(void));
void fkb_return_registers(void);
void fkb_return_memory(void);
void fkb_record_entry(void);

/* The halves of the floating point and stack markers differ, so that a four
 * byte value names the half it came from. */
#define MEMORY_MARK(reg, word) \
    (UINT64_C(0x5500000000000000) + (uint64_t)(reg) * 256 + (word))
#define FPR_LOW(reg) (UINT32_C(0x42200000) + (uint32_t)(reg))
#define FPR_HIGH(reg) (UINT32_C(0x41100000) + (uint32_t)(reg))
#define STACK_LOW(word) (UINT32_C(0x44400000) + (uint32_t)(word))
#define STACK_HIGH(word) (UINT32_C(0x43300000) + (uint32_t)(word))
#define PAIR(high, low) (((uint64_t)(high) << 32) | (low))
#define RETURN_MARK(reg) (UINT64_C(0x6600000000000000) + (uint64_t)(reg))
#define RESULT_MARK(word) (UINT64_C(0x7700000000000000) + (uint64_t)(word))

static void set_marks(void)
{
    int reg, word;
    for (reg = 0; reg < GPR_COUNT; reg++)
        for (word = 0; word < BUFFER_WORDS; word++)
            fkb_memory[reg][word] = MEMORY_MARK(reg, word);
    for (reg = 0; reg < FPR_COUNT; reg++)
        fkb_fpr_marks[reg] = PAIR(FPR_HIGH(reg), FPR_LOW(reg));
    for (word = 0; word < STACK_WORDS; word++)
        fkb_stack_marks[word] = PAIR(STACK_HIGH(word), STACK_LOW(word));
    for (word = 0; word < 4; word++) {
        fkb_return_marks[word] = RETURN_MARK(word);
        fkb_result_marks[word] = RESULT_MARK(word);
    }
}

/* What the function under test read from its parameters. */
#define SEEN 16
static uint64_t seen[SEEN];
static int seen_size[SEEN];

static void keep(int index, const void *value, int size)
{
    seen[index] = 0;
    memcpy(&seen[index], value, (size_t)size);
    seen_size[index] = size;
}

#define KEEP(index, value) keep((index), &(value), (int)sizeof(value))

struct int_pair { int first, second; };
struct long_pair { long first, second; };
struct float_pair { float first, second; };
struct double_pair { double first, second; };
struct long_double_pair { long first; double second; };
struct three_longs { long first, second, third; };
struct four_longs { long values[4]; };

void fkb_integers(long a0, long a1, long a2, long a3, long a4, long a5,
                  long a6, long a7, long a8, long a9)
{
    KEEP(0, a0); KEEP(1, a1); KEEP(2, a2); KEEP(3, a3); KEEP(4, a4);
    KEEP(5, a5); KEEP(6, a6); KEEP(7, a7); KEEP(8, a8); KEEP(9, a9);
}

void fkb_doubles(double a0, double a1, double a2, double a3, double a4,
                 double a5, double a6, double a7, double a8, double a9)
{
    KEEP(0, a0); KEEP(1, a1); KEEP(2, a2); KEEP(3, a3); KEEP(4, a4);
    KEEP(5, a5); KEEP(6, a6); KEEP(7, a7); KEEP(8, a8); KEEP(9, a9);
}

void fkb_mixed(long a0, double a1, long a2, double a3)
{
    KEEP(0, a0); KEEP(1, a1); KEEP(2, a2); KEEP(3, a3);
}

void fkb_struct_int_int(struct int_pair value)
{
    KEEP(0, value);
}

void fkb_struct_long_long(struct long_pair value)
{
    KEEP(0, value.first); KEEP(1, value.second);
}

void fkb_struct_float_float(struct float_pair value)
{
    KEEP(0, value.first); KEEP(1, value.second);
}

void fkb_struct_double_double(struct double_pair value)
{
    KEEP(0, value.first); KEEP(1, value.second);
}

void fkb_struct_long_double(struct long_double_pair value)
{
    KEEP(0, value.first); KEEP(1, value.second);
}

void fkb_struct_24_bytes(struct three_longs value)
{
    KEEP(0, value.first); KEEP(1, value.second); KEEP(2, value.third);
}

#ifdef __SIZEOF_INT128__
void fkb_long_int128(long first, unsigned __int128 wide)
{
    uint64_t low = (uint64_t)wide, high = (uint64_t)(wide >> 64);
    KEEP(0, first); KEEP(1, low); KEEP(2, high);
}
#endif

void fkb_variadic(long first, ...)
{
    va_list list;
    double second, fourth, fifth;
    long third;

    va_start(list, first);
    second = va_arg(list, double);
    third = va_arg(list, long);
    fourth = va_arg(list, double);
    fifth = va_arg(list, double);
    va_end(list);
    KEEP(0, first); KEEP(1, second); KEEP(2, third); KEEP(3, fourth);
    KEEP(4, fifth);
}

struct four_longs fkb_large_result(long first)
{
    struct four_longs result = { { 0, 0, 0, 0 } };
    KEEP(0, first);
    return result;
}

/* Prints the marker that `seen[index]` holds. */
static void locate(const char *name, int index)
{
    uint64_t value = seen[index];
    int reg, word;

    printf("argument %s %d ", name, index);
    if (seen_size[index] == 4) {
        uint32_t half = (uint32_t)value;
        for (reg = 0; reg < FPR_COUNT; reg++) {
            if (half == FPR_LOW(reg)) {
                printf(FPR_PREFIX "%d\n", reg);
                return;
            }
            if (half == FPR_HIGH(reg)) {
                printf(FPR_PREFIX "%d+4\n", reg);
                return;
            }
        }
        for (word = 0; word < STACK_WORDS; word++) {
            if (half == STACK_LOW(word)) {
                printf("stack+%d\n", word * 8);
                return;
            }
            if (half == STACK_HIGH(word)) {
                printf("stack+%d\n", word * 8 + 4);
                return;
            }
        }
    } else {
        for (reg = 0; reg < GPR_COUNT; reg++) {
            if (value == (uint64_t)(uintptr_t)fkb_memory[reg]) {
                printf("%s\n", GPR[reg]);
                return;
            }
            for (word = 0; word < BUFFER_WORDS; word++) {
                if (value == MEMORY_MARK(reg, word)) {
                    printf("memory_address_in_%s+%d\n", GPR[reg], word * 8);
                    return;
                }
            }
        }
        for (reg = 0; reg < FPR_COUNT; reg++) {
            if (value == PAIR(FPR_HIGH(reg), FPR_LOW(reg))) {
                printf(FPR_PREFIX "%d\n", reg);
                return;
            }
        }
        for (word = 0; word < STACK_WORDS; word++) {
            if (value == PAIR(STACK_HIGH(word), STACK_LOW(word))) {
                printf("stack+%d\n", word * 8);
                return;
            }
        }
    }
    printf("not_found\n");
}

static void call(void (*callee)(void), const char *name, int count)
{
    int index;

    set_marks();
    memset(seen, 0, sizeof seen);
    memset(seen_size, 0, sizeof seen_size);
    fkb_call_marked(callee);
    for (index = 0; index < count; index++)
        locate(name, index);
}

#define CASE(function, name, count) \
    call((void (*)(void))(function), (name), (count))

static void arguments(void)
{
    CASE(fkb_integers, "integers", 10);
    CASE(fkb_doubles, "doubles", 10);
    CASE(fkb_mixed, "mixed", 4);
    CASE(fkb_struct_int_int, "struct_int_int", 1);
    CASE(fkb_struct_long_long, "struct_long_long", 2);
    CASE(fkb_struct_float_float, "struct_float_float", 2);
    CASE(fkb_struct_double_double, "struct_double_double", 2);
    CASE(fkb_struct_long_double, "struct_long_double", 2);
    CASE(fkb_struct_24_bytes, "struct_24_bytes", 3);
#ifdef __SIZEOF_INT128__
    CASE(fkb_long_int128, "long_int128", 3);
#endif
    CASE(fkb_variadic, "variadic", 5);
    /* A result too large for registers takes the address of its storage. */
    CASE(fkb_large_result, "large_result_first_argument", 1);
}

/* Prints which return register or word of the result storage holds the
 * `size` bytes of `value`. */
static void returned(const void *value, int size)
{
    uint64_t wide = 0;
    int reg;

    memcpy(&wide, value, (size_t)size);
    for (reg = 0; reg < RETURN_GPR_COUNT; reg++) {
        if (size == 8 && wide == RETURN_MARK(reg)) {
            printf("%s", RETURN_GPR[reg]);
            return;
        }
    }
    for (reg = 0; reg < 4; reg++) {
        if (size == 8 && wide == PAIR(FPR_HIGH(reg), FPR_LOW(reg))) {
            printf(FPR_PREFIX "%d", reg);
            return;
        }
        if (size == 4 && (uint32_t)wide == FPR_LOW(reg)) {
            printf(FPR_PREFIX "%d", reg);
            return;
        }
        if (size == 4 && (uint32_t)wide == FPR_HIGH(reg)) {
            printf(FPR_PREFIX "%d+4", reg);
            return;
        }
    }
    printf("not_found");
}

/* One "return" line for a result of one or two values. */
static void report(const char *name, const void *first, const void *second,
                   int size)
{
    printf("return %s ", name);
    returned(first, size);
    if (second) {
        printf(",");
        returned(second, size);
    }
    printf("\n");
}

/* The routine that returns, called as a function returning `type`. The
 * pointer is volatile, so that the compiler cannot see the callee and has to
 * follow the convention of the type. */
static void (*volatile returning)(void);

#define RETURNED(type) (((type (*)(void))returning)())

static void returns(void)
{
    set_marks();
    returning = fkb_return_registers;
    {
        long value = RETURNED(long);
        report("long", &value, NULL, 8);
    }
    {
        double value = RETURNED(double);
        report("double", &value, NULL, 8);
    }
    {
        float value = RETURNED(float);
        report("float", &value, NULL, 4);
    }
    {
        struct long_pair value = RETURNED(struct long_pair);
        report("struct_long_long", &value.first, &value.second, 8);
    }
    {
        struct float_pair value = RETURNED(struct float_pair);
        report("struct_float_float", &value.first, &value.second, 4);
    }
    {
        struct double_pair value = RETURNED(struct double_pair);
        report("struct_double_double", &value.first, &value.second, 8);
    }
    {
        struct long_double_pair value = RETURNED(struct long_double_pair);
        report("struct_long_double", &value.first, &value.second, 8);
    }
#ifdef __SIZEOF_INT128__
    {
        unsigned __int128 value = RETURNED(unsigned __int128);
        uint64_t low = (uint64_t)value, high = (uint64_t)(value >> 64);
        report("int128", &low, &high, 8);
    }
#endif
    returning = fkb_return_memory;
    {
        struct four_longs value = RETURNED(struct four_longs);
        int index, stored = 1;
        for (index = 0; index < 4; index++)
            stored &= (uint64_t)value.values[index] == RESULT_MARK(index);
        printf("return struct_32_bytes %s\n",
               stored ? "memory_address_in_" RESULT_POINTER : "not_found");
    }
}

static void facts(void)
{
    void (*volatile record)(long, ...) =
        (void (*)(long, ...))fkb_record_entry;

    record(1L, 1.5, 2L, 2.5, 3.5);
    printf("fact entry_sp_mod_16 %d\n", (int)(fkb_entry_sp % 16));
#if defined(__x86_64__)
    /* %al bounds the vector registers that a variadic call uses. */
    printf("fact variadic_al %d\n", (int)(fkb_entry_rax & 0xff));
#endif
}

int main(void)
{
    arguments();
    returns();
    facts();
    return 0;
}
