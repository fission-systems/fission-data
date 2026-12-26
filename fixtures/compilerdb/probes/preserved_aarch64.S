/* Sets a sentinel in the general purpose registers but x16 to x18 and the
 * link register, calls the function in x0 and stores the registers it left,
 * AAPCS64. x16 and x17 carry the call, x18 is the platform register. */
        .text

        .macro  SENTINEL register, index
        movz    \register, #0x5e5e, lsl #48
        movk    \register, #\index
        .endm

        .globl  fkb_preserved
        .type   fkb_preserved, %function
fkb_preserved:
        hint    #34                     /* bti c */
        stp     x29, x30, [sp, #-96]!
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        stp     x23, x24, [sp, #48]
        stp     x25, x26, [sp, #64]
        stp     x27, x28, [sp, #80]
        adrp    x16, fkb_callee
        str     x0, [x16, :lo12:fkb_callee]
        SENTINEL x0, 0
        SENTINEL x1, 1
        SENTINEL x2, 2
        SENTINEL x3, 3
        SENTINEL x4, 4
        SENTINEL x5, 5
        SENTINEL x6, 6
        SENTINEL x7, 7
        SENTINEL x8, 8
        SENTINEL x9, 9
        SENTINEL x10, 10
        SENTINEL x11, 11
        SENTINEL x12, 12
        SENTINEL x13, 13
        SENTINEL x14, 14
        SENTINEL x15, 15
        SENTINEL x19, 16
        SENTINEL x20, 17
        SENTINEL x21, 18
        SENTINEL x22, 19
        SENTINEL x23, 20
        SENTINEL x24, 21
        SENTINEL x25, 22
        SENTINEL x26, 23
        SENTINEL x27, 24
        SENTINEL x28, 25
        SENTINEL x29, 26
        adrp    x16, fkb_callee
        ldr     x16, [x16, :lo12:fkb_callee]
        blr     x16
        adrp    x16, fkb_after
        add     x16, x16, :lo12:fkb_after
        stp     x0, x1, [x16, #0]
        stp     x2, x3, [x16, #16]
        stp     x4, x5, [x16, #32]
        stp     x6, x7, [x16, #48]
        stp     x8, x9, [x16, #64]
        stp     x10, x11, [x16, #80]
        stp     x12, x13, [x16, #96]
        stp     x14, x15, [x16, #112]
        stp     x19, x20, [x16, #128]
        stp     x21, x22, [x16, #144]
        stp     x23, x24, [x16, #160]
        stp     x25, x26, [x16, #176]
        stp     x27, x28, [x16, #192]
        str     x29, [x16, #208]
        ldp     x19, x20, [sp, #16]
        ldp     x21, x22, [sp, #32]
        ldp     x23, x24, [sp, #48]
        ldp     x25, x26, [sp, #64]
        ldp     x27, x28, [sp, #80]
        ldp     x29, x30, [sp], #96
        ret
        .size   fkb_preserved, .-fkb_preserved

        .bss
        .balign 8
fkb_callee:
        .zero   8
        .globl  fkb_after
fkb_after:
        .zero   216

        .section .note.GNU-stack,"",%progbits
