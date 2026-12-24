typedef unsigned char Byte;
typedef signed char sbyte;
typedef unsigned long uLong;
typedef const Byte *bytes_ptr;
typedef struct node node;
struct node {
    node *next;
    const node *prev;
    volatile int flags;
    int *restrict alias;
    const volatile char *const name;
};
typedef struct {
    int x;
    double y;
} point_t;
struct bits {
    unsigned a : 3;
    unsigned b : 5;
    int c : 7;
    long d : 40;
    char e;
};
union number {
    int i;
    float f;
    long double ld;
    _Complex float z;
    _Bool b;
    uLong u;
};
enum color { RED = -1, GREEN = 0, ALSO_GREEN = 0, LAST = 0x7fffffff };
enum wide { WIDE = 0xffffffffffffULL };
typedef enum { ST_BUSY = 10, ST_IDLE = 0, ST_ZERO = 0 } state_t;
typedef int (*compare_fn)(const void *, const void *);
typedef int (*printf_like)(const char *format, ...);
typedef void (*handler_t)(void);
typedef handler_t (*factory_t)(int kind, handler_t fallback);
struct table {
    compare_fn cmp;
    int grid[3][4];
    handler_t handlers[2];
    char name[];
};
struct aligned {
    char c;
} __attribute__((aligned(16)));
typedef struct aligned aligned_alias;
struct opaque;
typedef struct opaque *opaque_t;
struct packed {
    char c;
    int i;
} __attribute__((packed));
struct holder {
    struct opaque *p;
    struct node n;
    union number num;
    enum color col;
    _Atomic int counter;
    struct {
        short s;
    } inner;
    union {
        long l;
        int pair[2];
    };
    struct packed packed;
    state_t state;
    __int128 huge;
};
typedef struct holder holder_t, *holder_ptr;
typedef const holder_t const_holder;
typedef Byte block_t[16];
typedef int function_type(holder_t *);
typedef void *(*signal_like(int sig, void *(*func)(int)))(int);

int use_holder(holder_t *holder, compare_fn compare, factory_t make);
int log_all(const char *format, ...);
struct bits make_bits(struct bits bits);
state_t next_state(state_t state);
union number pick(union number a, union number b, _Bool first);
void visit(const block_t block, struct table *table, bytes_ptr *out);
void (*install(int sig, void (*handler)(int)))(int);
enum wide widen(enum color color, aligned_alias *aligned, opaque_t opaque);
