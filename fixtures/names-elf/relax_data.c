/* What relax.c refers to. */
int relax_value = 7;
int relax_table[8] = {1, 2, 3, 4, 5, 6, 7, 8};
__thread int relax_shared = 1;
__thread int relax_early = 2;

int relax_helper(int i) {
  int total = i;
  for (int step = 0; step < i; step++)
    total += step * relax_table[step & 7];
  return total;
}
