/* The call routines of the calling convention probe, System V x86_64. */
        .text

        /* Calls the function in rdi with a marker in every argument register
         * and stack word. */
        .globl  fkb_call_marked
        .type   fkb_call_marked, @function
fkb_call_marked:
        endbr64
        pushq   %rbp
        movq    %rsp, %rbp
        andq    $-16, %rsp
        subq    $192, %rsp
        movq    %rdi, fkb_target(%rip)
        .irp    word,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23
        movq    fkb_stack_marks+8*\word(%rip), %rax
        movq    %rax, 8*\word(%rsp)
        .endr
        .irp    reg,0,1,2,3,4,5,6,7
        movsd   fkb_fpr_marks+8*\reg(%rip), %xmm\reg
        .endr
        leaq    fkb_memory+0(%rip), %rdi
        leaq    fkb_memory+64(%rip), %rsi
        leaq    fkb_memory+128(%rip), %rdx
        leaq    fkb_memory+192(%rip), %rcx
        leaq    fkb_memory+256(%rip), %r8
        leaq    fkb_memory+320(%rip), %r9
        /* A variadic function saves as many vector registers as al says. */
        movl    $8, %eax
        call    *fkb_target(%rip)
        leave
        ret
        .size   fkb_call_marked, .-fkb_call_marked

        /* Returns with a marker in every return register. */
        .globl  fkb_return_registers
        .type   fkb_return_registers, @function
fkb_return_registers:
        endbr64
        movsd   fkb_fpr_marks+0(%rip), %xmm0
        movsd   fkb_fpr_marks+8(%rip), %xmm1
        movq    fkb_return_marks+0(%rip), %rax
        movq    fkb_return_marks+8(%rip), %rdx
        ret
        .size   fkb_return_registers, .-fkb_return_registers

        /* Writes a marker to every word of the result whose address is in
         * rdi and returns that address, as the convention requires. */
        .globl  fkb_return_memory
        .type   fkb_return_memory, @function
fkb_return_memory:
        endbr64
        .irp    word,0,1,2,3
        movq    fkb_result_marks+8*\word(%rip), %rax
        movq    %rax, 8*\word(%rdi)
        .endr
        movq    %rdi, %rax
        ret
        .size   fkb_return_memory, .-fkb_return_memory

        /* Stores the stack pointer and rax at entry. */
        .globl  fkb_record_entry
        .type   fkb_record_entry, @function
fkb_record_entry:
        endbr64
        movq    %rsp, fkb_entry_sp(%rip)
        movq    %rax, fkb_entry_rax(%rip)
        ret
        .size   fkb_record_entry, .-fkb_record_entry

        .section .note.GNU-stack,"",@progbits
