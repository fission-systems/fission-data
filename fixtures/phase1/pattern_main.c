/* Calls the pattern functions, so that a linked program holds them. */
int phase1_pattern_target(int x);
int phase1_pattern_negative(void);

int main(int argc, char **argv) {
    (void)argv;
    return phase1_pattern_target(argc) + phase1_pattern_negative();
}
