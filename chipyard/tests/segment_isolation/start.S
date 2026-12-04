    .section .text.init, "ax"
    .global _start
    .global trap_vector
    .global enter_umode
    .global enter_smode
    .global noexec_helper

_start:
    la sp, _m_stack_top
    /* Zero BSS */
    la t0, _bss_start
    la t1, _bss_end
1:
    bgeu t0, t1, 2f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 1b
2:
    /* Set up M-mode trap handler */
    la t0, trap_vector
    csrw mtvec, t0

    /* Open PMP entry 0 as full NAPOT RWX so PMP does not block U/S mode */
    li t0, -1
    csrw pmpaddr0, t0
    li t0, 0x1f          /* A=NAPOT (3), R=1, W=1, X=1 */
    csrw pmpcfg0, t0

    /* Disable MMU (bare mode) and delegation (all traps to M-mode) */
    csrw satp, zero
    csrw medeleg, zero
    csrw mideleg, zero

    /* Jump to C main */
    call main

    /* Exit via HTIF tohost: (a0 == 0) ? 1 : ((a0 << 1) | 1) */
    beqz a0, 3f
    slli a0, a0, 1
    ori a0, a0, 1
    j 4f
3:
    li a0, 1
4:
    la t0, tohost
    sd a0, 0(t0)
5:
    j 5b

/*
 * M-mode trap vector:
 * Saves caller registers, calls C m_trap_handler(mcause, mepc, mtval, sp_ctx),
 * which returns the next mepc (or 0 to return to M-mode caller via saved context).
 */
    .align 4
trap_vector:
    /* Swap sp with mscratch (which holds M-mode trap stack top) */
    csrrw sp, mscratch, sp
    addi sp, sp, -256
    sd ra,   0(sp)
    sd t0,   8(sp)
    sd t1,  16(sp)
    sd t2,  24(sp)
    sd a0,  32(sp)
    sd a1,  40(sp)
    sd a2,  48(sp)
    sd a3,  56(sp)
    sd a4,  64(sp)
    sd a5,  72(sp)
    sd a6,  80(sp)
    sd a7,  88(sp)
    sd t3,  96(sp)
    sd t4, 104(sp)
    sd t5, 112(sp)
    sd t6, 120(sp)
    csrr t0, mscratch
    sd t0, 128(sp)       /* saved original sp */
    csrr a0, mcause
    csrr a1, mepc
    csrr a2, mtval
    mv a3, sp
    call m_trap_handler
    /* a0 = action:
     *   0 => resume U/S at updated mepc (already written by C handler)
     *   1 => return from enter_umode / enter_smode back to M-mode caller!
     */
    bnez a0, return_to_m_caller

    ld t0, 128(sp)
    csrw mscratch, t0
    ld ra,   0(sp)
    ld t0,   8(sp)
    ld t1,  16(sp)
    ld t2,  24(sp)
    ld a0,  32(sp)
    ld a1,  40(sp)
    ld a2,  48(sp)
    ld a3,  56(sp)
    ld a4,  64(sp)
    ld a5,  72(sp)
    ld a6,  80(sp)
    ld a7,  88(sp)
    ld t3,  96(sp)
    ld t4, 104(sp)
    ld t5, 112(sp)
    ld t6, 120(sp)
    addi sp, sp, 256
    csrrw sp, mscratch, sp
    mret

/*
 * uint64_t enter_priv_mode(uint64_t target_prv, void (*fn)(uint64_t), uint64_t arg, uint64_t stack_top)
 * Saves M-mode callee-saved regs on M-stack, sets mscratch = M-stack, mrets into target_prv.
 * When U/S mode executes `ecall` (or aborts), trap handler sets return value in g_mode_ret
 * and branches to return_to_m_caller.
 */
    .global enter_priv_mode
enter_priv_mode:
    addi sp, sp, -128
    sd ra,   0(sp)
    sd s0,   8(sp)
    sd s1,  16(sp)
    sd s2,  24(sp)
    sd s3,  32(sp)
    sd s4,  40(sp)
    sd s5,  48(sp)
    sd s6,  56(sp)
    sd s7,  64(sp)
    sd s8,  72(sp)
    sd s9,  80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)

    /* Save M-mode resume sp in mscratch */
    csrw mscratch, sp

    /* Set mstatus.MPP = a0 (0=U, 1=S) */
    csrr t0, mstatus
    li t1, ~(3 << 11)
    and t0, t0, t1
    slli t2, a0, 11
    or t0, t0, t2
    csrw mstatus, t0

    /* mepc = fn (a1), arg = a2 -> a0, sp = stack_top (a3) */
    csrw mepc, a1
    mv a0, a2
    mv sp, a3
    mret

return_to_m_caller:
    /* Restore M-stack (which is sp + 256) */
    addi sp, sp, 256
    la t0, g_mode_ret
    ld a0, 0(t0)
    ld ra,   0(sp)
    ld s0,   8(sp)
    ld s1,  16(sp)
    ld s2,  24(sp)
    ld s3,  32(sp)
    ld s4,  40(sp)
    ld s5,  48(sp)
    ld s6,  56(sp)
    ld s7,  64(sp)
    ld s8,  72(sp)
    ld s9,  80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 128
    ret

    /* Helper placed in a separate non-executable page (.noexec_code) to test X permission */
    .section .noexec_code, "ax"
    .align 4
noexec_helper:
    li a0, 0x1234
    ret

    .section .tohost, "aw", @progbits
    .align 6
    .global tohost
    .global fromhost
tohost:
    .dword 0
    .align 6
fromhost:
    .dword 0
