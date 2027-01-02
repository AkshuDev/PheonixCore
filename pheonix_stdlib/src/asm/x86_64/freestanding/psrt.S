.section .rodata
	program_name: .asciz "<unknown program>"

.section .text

// Required C Functions
.extern main
.extern exit

// Entry Points
.global __plib_psrt_start
.global _start

__plib_psrt_start:
_start:
    and $-16, %rsp

	mov $1, %rdi
	sub $16, %rsp
    lea program_name(%rip), %rax
    mov %rax, 0(%rsp)
    movq $0, 8(%rsp)
	mov %rsp, %rsi

    // main(argc, argv)
    call main

    mov %eax, %edi
    call exit

	ud2 // Undefined