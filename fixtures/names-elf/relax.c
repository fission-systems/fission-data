/*
 * Accesses that a static linker rewrites: through the GOT (compiled with
 * -fPIC -fno-plt), and thread-local storage in every access model. The masks
 * of `fpk3 names` have to cover every byte it changes.
 *
 * Compiled once per TLS dialect, with -DPREFIX naming the functions; the
 * objects make one archive that goes into the image with the C library.
 */
#define PASTE_(a, b) a##_##b
#define PASTE(a, b) PASTE_(a, b)
#define FN(name) PASTE(PREFIX, name)

extern int relax_value;
extern int relax_table[8];
extern int relax_helper(int);
extern __thread int relax_shared; /* general dynamic */
static __thread int relax_private[4]; /* local dynamic */
extern __thread int relax_early __attribute__((tls_model("initial-exec")));
extern void relax_missing(int) __attribute__((weak));

int FN(globals)(int i) {
  return relax_value * 3 + relax_table[i & 7] + relax_helper(i) * relax_value +
         relax_table[(i + 3) & 7] * PREFIX_SEED;
}

int FN(tls_general)(int i) {
  relax_shared += i * PREFIX_SEED;
  return relax_shared * 5 + relax_helper(relax_shared) + relax_shared / 3;
}

int FN(tls_local)(int i) {
  relax_private[i & 3] += i;
  relax_private[(i + 1) & 3] ^= PREFIX_SEED;
  return relax_private[i & 3] + relax_helper(relax_private[(i + 2) & 3]);
}

int FN(tls_initial)(int i) {
  relax_early += i * PREFIX_SEED;
  return relax_helper(relax_early) + i * relax_early + (relax_early >> 3);
}

void *FN(address)(int i) {
  if (i > PREFIX_SEED)
    return (void *)&relax_helper;
  if (i < -PREFIX_SEED)
    return (void *)&relax_table[2];
  return (void *)&relax_value;
}

void FN(weak)(int i) {
  if (relax_missing)
    relax_missing(i * 11);
  relax_value = relax_helper(i) + PREFIX_SEED;
  relax_table[i & 7] = relax_helper(relax_value) * 3;
}

int FN(compare)(int (*f)(int)) {
  return f == relax_helper ? relax_value + PREFIX_SEED
                           : f(relax_value) * 31 + relax_table[1];
}
