/* The call routines of the calling convention probe, AAPCS64. */
        .text

        .macro  ADDRESS register, symbol, offset=0
        adrp    \register, \symbol+\offset
        add     \register, \register, :lo12:\symbol+\offset
        .endm

        /* Calls the function in x0 with a marker in every argument register
         * and stack word. */
        .globl  fkb_call_marked
        .type   fkb_call_marked, %function
fkb_call_marked:
        hint    #34                     /* bti c */
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        sub     sp, sp, #192
        ADDRESS x9, fkb_target
        str     x0, [x9]
        ADDRESS x10, fkb_stack_marks
        .irp    word,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23
        ldr     x11, [x10, #8*\word]
        str     x11, [sp, #8*\word]
        .endr
        ADDRESS x10, fkb_fpr_marks
        .irp    reg,0,1,2,3,4,5,6,7
        ldr     d\reg, [x10, #8*\reg]
        .endr
        ADDRESS x8, fkb_scratch
        .irp    reg,0,1,2,3,4,5,6,7
        ADDRESS x\reg, fkb_memory, 64*\reg
        .endr
        ADDRESS x16, fkb_target
        ldr     x16, [x16]
        blr     x16
        mov     sp, x29
        ldp     x29, x30, [sp], #16
        ret
        .size   fkb_call_marked, .-fkb_call_marked

        /* Returns with a marker in every return register. */
        .globl  fkb_return_registers
        .type   fkb_return_registers, %function
fkb_return_registers:
        hint    #34
        ADDRESS x9, fkb_fpr_marks
        ldp     d0, d1, [x9]
        ldp     d2, d3, [x9, #16]
        ADDRESS x9, fkb_return_marks
        ldp     x0, x1, [x9]
        ldp     x2, x3, [x9, #16]
        ret
        .size   fkb_return_registers, .-fkb_return_registers

        /* Writes a marker to every word of the result whose address is in
         * x8. */
        .globl  fkb_return_memory
        .type   fkb_return_memory, %function
fkb_return_memory:
        hint    #34
        ADDRESS x9, fkb_result_marks
        ldp     x10, x11, [x9]
        ldp     x12, x13, [x9, #16]
        stp     x10, x11, [x8]
        stp     x12, x13, [x8, #16]
        ret
        .size   fkb_return_memory, .-fkb_return_memory

        /* Stores the stack pointer at entry. */
        .globl  fkb_record_entry
        .type   fkb_record_entry, %function
fkb_record_entry:
        hint    #34
        mov     x9, sp
        ADDRESS x10, fkb_entry_sp
        str     x9, [x10]
        ret
        .size   fkb_record_entry, .-fkb_record_entry

        .section .note.GNU-stack,"",%progbits
