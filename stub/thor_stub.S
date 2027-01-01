.text

.balign 16
.globl JNI_OnLoad
.type JNI_OnLoad, %function
JNI_OnLoad:
    movz w0, #0x0006
    movk w0, #0x0001, lsl #16
    ret
.size JNI_OnLoad, .-JNI_OnLoad

// Callback 0: original libthor_utils global_func_ptr[0] is a bare ret
// that preserves x0.
.balign 16
.type cb0, %function
cb0:
    ret
.size cb0, .-cb0

// Callback 1: neutral zero return.
.balign 16
.type cb1, %function
cb1:
    mov x0, xzr
    ret
.size cb1, .-cb1

// Callback 2: neutral zero return.
.balign 16
.type cb2, %function
cb2:
    mov x0, xzr
    ret
.size cb2, .-cb2

// Callback 3: libil2cpp DT_INIT calls global_func_ptr[3](base, text_va, text_size).
// Original libthor_utils callback decrypts every 6th full text page (i % 6 == 0)
// by XORing all 0x1000 bytes with 0xe8, temporarily making the range RWX.
// x0 = ELF load bias, x1 = text vaddr, x2 = text size.
.balign 16
.type cb3, %function
cb3:
    stp x19, x20, [sp, #-16]!
    add x9, x0, x1              // x9 = text start
    lsr x10, x2, #12            // x10 = full page count (size >> 12)
    cbz x10, .Lcb3_done

    // Mprotect range covering all chunks we will touch: floor(text start)
    // through end of last i%6==0 chunk (rounded up to a page).
    sub x12, x10, #1
    mov x13, #6
    udiv x12, x12, x13
    mul x12, x12, x13
    add x12, x12, #1
    lsl x12, x12, #12
    add x12, x9, x12
    add x12, x12, #0xfff
    mov x13, #-4096
    and x12, x12, x13           // end page
    and x11, x9, x13            // start page
    sub x20, x12, x11           // length
    mov x19, x11                // start page

    mov x0, x11
    mov x1, x20
    mov w2, #7                  // PROT_READ | PROT_WRITE | PROT_EXEC
    mov x8, #226                // __NR_mprotect
    svc #0

    mov x11, #0                 // block index mod 6
    mov x16, #1                 // first block is plaintext in this binary
.Lcb3_loop:
    cbz x10, .Lcb3_restore
    cbnz x11, .Lcb3_next
    cbz x16, .Lcb3_decrypt
    mov x16, #0
    b .Lcb3_next

.Lcb3_decrypt:
    mov x12, x9
    add x13, x9, #0x1000
    movz x14, #0xe8e8
    movk x14, #0xe8e8, lsl #16
    movk x14, #0xe8e8, lsl #32
    movk x14, #0xe8e8, lsl #48
.Lcb3_xor:
    ldr x15, [x12]
    eor x15, x15, x14
    str x15, [x12], #8
    cmp x12, x13
    b.lo .Lcb3_xor

.Lcb3_next:
    add x9, x9, #0x1000
    sub x10, x10, #1
    add x11, x11, #1
    cmp x11, #6
    b.lo .Lcb3_loop
    mov x11, #0
    b .Lcb3_loop

.Lcb3_restore:
    mov x0, x19
    mov x1, x20
    mov w2, #5                  // PROT_READ | PROT_EXEC
    mov x8, #226
    svc #0
.Lcb3_done:
    ldp x19, x20, [sp], #16
    ret
.size cb3, .-cb3

// Callback 4: metadata mapping callback. Call the raw mmap syscall first; if
// the mapping starts with encrypted global-metadata magic 47 f3 59 12, copy it
// into a private RW anonymous mapping, XOR-decrypt with 0xe8, and return the
// decrypted mapping. This avoids relying on write permission for a shared
// file mapping.
.balign 16
.type cb4, %function
cb4:
    stp x19, x20, [sp, #-32]!
    str x21, [sp, #16]
    mov x8, #222                    // __NR_mmap
    svc #0
    cmn x0, #0x1000
    b.cs .Lcb4_fail
    mov x19, x0                     // source mapping
    mov x20, x1                     // length

    ldr w9, [x19]
    movz w10, #0xf347
    movk w10, #0x1259, lsl #16
    cmp w9, w10
    b.ne .Lcb4_return_source

    // Allocate private RW anonymous destination.
    mov x0, #0
    mov x1, x20
    mov w2, #3
    mov w3, #0x22                   // MAP_PRIVATE|MAP_ANONYMOUS
    mov x4, #-1
    mov x5, #0
    mov x8, #222
    svc #0
    cmn x0, #0x1000
    b.cs .Lcb4_return_source
    mov x21, x0

    // Copy encrypted source -> destination.
    mov x11, x19
    mov x12, x21
    add x13, x19, x20
.Lcb4_copy:
    ldr x14, [x11], #8
    str x14, [x12], #8
    cmp x11, x13
    b.lo .Lcb4_copy

    // XOR destination in place.
    mov x11, x21
    add x12, x21, x20
    movz x13, #0xe8e8
    movk x13, #0xe8e8, lsl #16
    movk x13, #0xe8e8, lsl #32
    movk x13, #0xe8e8, lsl #48
.Lcb4_xor:
    ldr x14, [x11]
    eor x14, x14, x13
    str x14, [x11], #8
    cmp x11, x12
    b.lo .Lcb4_xor

    // Release the encrypted source mapping; destination is returned.
    mov x0, x19
    mov x1, x20
    mov x8, #215                    // __NR_munmap
    svc #0
    mov x0, x21
    ldr x21, [sp, #16]
    ldp x19, x20, [sp], #32
    ret

.Lcb4_return_source:
    mov x0, x19
    ldr x21, [sp, #16]
    ldp x19, x20, [sp], #32
    ret
.Lcb4_fail:
    mov x0, #-1
    ldr x21, [sp, #16]
    ldp x19, x20, [sp], #32
    ret
.size cb4, .-cb4

// Constructor runs via DT_INIT before libil2cpp's own DT_INIT because
// libthor_utils is a DT_NEEDED dependency of libil2cpp. It populates the
// 80-byte global_func_ptr object with runtime pointers using PC-relative
// addressing only, so the stub needs zero dynamic relocations.
.balign 16
.globl _stub_init
.hidden _stub_init
.type _stub_init, %function
_stub_init:
    adrp x0, .Lgfp
    add x0, x0, :lo12:.Lgfp
    adrp x1, cb0
    add x1, x1, :lo12:cb0
    str x1, [x0, #0x00]
    adrp x1, cb1
    add x1, x1, :lo12:cb1
    str x1, [x0, #0x08]
    adrp x1, cb2
    add x1, x1, :lo12:cb2
    str x1, [x0, #0x10]
    adrp x1, cb3
    add x1, x1, :lo12:cb3
    str x1, [x0, #0x18]
    adrp x1, cb4
    add x1, x1, :lo12:cb4
    str x1, [x0, #0x20]
    ret
.size _stub_init, .-_stub_init

.section .bss,"aw",%nobits
.balign 8
.globl global_func_ptr
.type global_func_ptr, %object
global_func_ptr:
.Lgfp:
    .zero 80
.size global_func_ptr, .-global_func_ptr
