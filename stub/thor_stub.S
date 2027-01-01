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
// Return cleanly; the dynamic loader ignores DT_INIT's return value.
.balign 16
.type cb3, %function
cb3:
    mov x0, xzr
    ret
.size cb3, .-cb3

// Callback 4: libil2cpp redirects mmap() through global_func_ptr[4].
// Perform a raw arm64 Linux mmap syscall (__NR_mmap = 222) preserving args.
// Normalize kernel error returns (-errno in [-4095,-1]) to MAP_FAILED (-1).
.balign 16
.type cb4, %function
cb4:
    mov x8, #222
    svc #0
    cmn x0, #0x1000
    b.lo .Lcb4_ok
    mov x0, #-1
.Lcb4_ok:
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
