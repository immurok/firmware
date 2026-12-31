    .section .text.crypto_stack, "ax", @progbits
    .align 2
    .globl immurok_crypto_call_on_stack
    .type immurok_crypto_call_on_stack, @function
immurok_crypto_call_on_stack:
    addi sp, sp, -16
    sw ra, 12(sp)
    sw s0, 8(sp)
    mv s0, sp
    mv t0, a0
    mv a0, a1
    andi sp, a2, -16
    jalr ra, t0, 0
    mv sp, s0
    lw s0, 8(sp)
    lw ra, 12(sp)
    addi sp, sp, 16
    ret
    .size immurok_crypto_call_on_stack, .-immurok_crypto_call_on_stack
