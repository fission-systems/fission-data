/* Sets a sentinel in every general purpose register but the stack pointer,
 * calls the function in rdi and stores the registers it left, System V
 * x86_64. */
        .text

        .macro  SENTINEL register, index
        movabsq $0x5e5e000000000000+\index, \register
        .endm

        .globl  fkb_preserved
        .type   fkb_preserved, @function
fkb_preserved:
        endbr64
        pushq   %rbx
        pushq   %rbp
        pushq   %r12
        pushq   %r13
        pushq   %r14
        pushq   %r15
        subq    $8, %rsp
        movq    %rdi, fkb_callee(%rip)
        SENTINEL %rax, 0
        SENTINEL %rbx, 1
        SENTINEL %rcx, 2
        SENTINEL %rdx, 3
        SENTINEL %rsi, 4
        SENTINEL %rdi, 5
        SENTINEL %rbp, 6
        SENTINEL %r8, 7
        SENTINEL %r9, 8
        SENTINEL %r10, 9
        SENTINEL %r11, 10
        SENTINEL %r12, 11
        SENTINEL %r13, 12
        SENTINEL %r14, 13
        SENTINEL %r15, 14
        call    *fkb_callee(%rip)
        movq    %rax, fkb_after+0(%rip)
        movq    %rbx, fkb_after+8(%rip)
        movq    %rcx, fkb_after+16(%rip)
        movq    %rdx, fkb_after+24(%rip)
        movq    %rsi, fkb_after+32(%rip)
        movq    %rdi, fkb_after+40(%rip)
        movq    %rbp, fkb_after+48(%rip)
        movq    %r8, fkb_after+56(%rip)
        movq    %r9, fkb_after+64(%rip)
        movq    %r10, fkb_after+72(%rip)
        movq    %r11, fkb_after+80(%rip)
        movq    %r12, fkb_after+88(%rip)
        movq    %r13, fkb_after+96(%rip)
        movq    %r14, fkb_after+104(%rip)
        movq    %r15, fkb_after+112(%rip)
        addq    $8, %rsp
        popq    %r15
        popq    %r14
        popq    %r13
        popq    %r12
        popq    %rbp
        popq    %rbx
        ret
        .size   fkb_preserved, .-fkb_preserved

        .bss
        .balign 8
fkb_callee:
        .zero   8
        .globl  fkb_after
fkb_after:
        .zero   120

        .section .note.GNU-stack,"",@progbits
