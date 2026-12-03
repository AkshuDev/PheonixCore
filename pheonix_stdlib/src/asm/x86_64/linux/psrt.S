.section .text

// Required C Functions
.extern main
.extern exit
.extern __plib_initialize

// Entry Points
.global __plib_psrt_start
.global _start

_start:
__plib_psrt_start:
    mov %rsp, %rax

	lea 8(%rax), %rdi // rdi = argv
    mov (%rax), %rsi // rsi = argc
    lea 16(%rax,%rsi,8), %rdx // rdx = envp

    xor %rcx, %rcx // rcx = envp_count
_start_count:
    mov (%rdx,%rcx,8), %rbx
    test %rbx, %rbx
    je _start_done
    inc %rcx
    jmp _start_count
_start_done:
    and $-16, %rsp // next push will align to 16
    sub $8, %rsp
    push %rax

    xor %rbp, %rbp
    // __plib_reset_env(argv, argc, envp, envp_count)
    call __plib_initialize // rdi = argc, rsi = argv, rdx = envp, rcx = envp_count

    pop %rax
    add $8, %rsp

    // main(argc, argv)
    mov (%rax), %rdi // rdi = argc
    lea 8(%rax), %rsi // rsi = argv
    call main

    mov %eax, %edi
    call exit

	ud2 // Undefined