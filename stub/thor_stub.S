.text
.balign 16
.globl JNI_OnLoad
.type JNI_OnLoad, %function
JNI_OnLoad:
    movz w0, #0x0006
    movk w0, #0x0001, lsl #16
    ret
.size JNI_OnLoad, .-JNI_OnLoad

.balign 16
.globl global_func_ptr
.type global_func_ptr, %object
global_func_ptr:
    .rept 20
    ret
    .endr
.size global_func_ptr, .-global_func_ptr
