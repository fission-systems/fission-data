#include <stdarg.h>
#include <stdio.h>
#include "shapes.h"

extern int declared_elsewhere(int value);

static inline int twice(int value) { return declared_elsewhere(value) * 2; }

int use_holder(holder_t *holder, compare_fn compare, factory_t make) {
    handler_t handler = make(holder->counter, 0);
    handler();
    return compare(holder, &holder->n) + twice(holder->inner.s) + twice(holder->pair[1]);
}

int log_all(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    int written = vfprintf(stdout, format, arguments);
    va_end(arguments);
    return written;
}

struct bits make_bits(struct bits bits) {
    bits.a += 1;
    return bits;
}

state_t next_state(state_t state) { return state == ST_IDLE ? ST_BUSY : ST_IDLE; }

union number pick(union number a, union number b, _Bool first) { return first ? a : b; }

void visit(const block_t block, struct table *table, bytes_ptr *out) {
    *out = block;
    table->grid[block[0] & 1][block[1] & 3] = table->cmp(block, block);
}

void (*install(int sig, void (*handler)(int)))(int) {
    handler(sig);
    return handler;
}

enum wide widen(enum color color, aligned_alias *aligned, opaque_t opaque) {
    return opaque && aligned->c == color ? WIDE : 0;
}
