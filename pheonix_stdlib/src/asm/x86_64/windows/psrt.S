.section .bss
	.align 8

	__plib_psrt_argc: .zero 4
	__plib_psrt_argv: .zero 8
	__plib_psrt_envp: .zero 8

.section .text

// Required C Functions
.extern main
.extern exit
.extern __plib_initialize

// Required Windows Functions
.extern GetCommandLineW
.extern CommandLineToArgvW
.extern WideCharToMultiByte
.extern LocalFree
.extern GetProcessHeap
.extern HeapAlloc
.extern GetEnvironmentStrings
.extern FreeEnvironmentStringsA

// Entry Points
.global __plib_psrt_start
.global _start

_start:
__plib_psrt_start:
	mov %rsp, %rbp
	and $-16, %rsp

	// 32 bytes of shadow space
	sub $32, %rsp
	call GetCommandLineW // Gets command line args
	
	mov %rax, %rcx // Pass return of GetCommandLineW to CommandLineToArgvW
	lea __plib_psrt_argc(%rip), %rdx
	call CommandLineToArgvW

	mov %rax, %r12 // Save wchar_t** in r12
    mov __plib_psrt_argc(%rip), %r13d // Save Argc in r13d

	call GetProcessHeap // Get the Heap
    mov %rax, %rbx

	lea 1(%r13), %eax
    shl $3, %rax

	mov %rbx, %rcx // Heap Pointer
    xor %edx, %edx // Flags = 0
    mov %rax, %r8 // Size = (argc+1)*8
    call HeapAlloc

	test %rax, %rax // If return is NULL then error
    jz _start_error

    mov %rax, %r14 // Pointer to allocated memory

    xor %r15d, %r15d // Zero out r15d (loop index)
_start_convert_wargv_to_c_argv:
	cmp %r13d, %r15d
	jge _start_convert_wargv_to_c_argv_done

	mov (%r12,%r15,8), %rsi // Allocated Memory Pointer + (loop index * 8) = rsi

	sub $32, %rsp

    mov $65001, %ecx // CP_UTF8
    xor %edx, %edx // dwFlags = 0
    mov %rsi, %r8 // wchar_t** (UTF-16 string)
    mov $-1, %r9d // NULL terminated string

    movq $0, 32(%rsp) // Output buffer = NULL
    movl $0, 40(%rsp) // Output size = 0
    movq $0, 48(%rsp) // Default char = NULL
    movq $0, 56(%rsp) // Used default char = NULL

    call WideCharToMultiByte // Get the required size

    add $32, %rsp

	test %eax, %eax // If return is 0 then error
    jz _start_error

	mov %eax, %esi

	mov %rbx, %rcx // Heap Pointer
    xor %edx, %edx // Flags = 0
    mov %esi, %r8d // Size
    call HeapAlloc

	test %rax, %rax // If return is NULL then error
    jz _start_error

    mov %rax, %rdi // rdi = Allocated Memory pointer
	sub $32, %rsp

	mov $65001, %ecx // CP_UTF8
    xor %edx, %edx // dwFlags = 0
    mov (%r12,%r15,8), %r8 // wchar_t** (UTF-16 string)
    mov $-1, %r9d // NULL terminated string

    mov %rdi, 32(%rsp) // Output buffer
    mov %esi, 40(%rsp) // Output buffer size
    movq $0, 48(%rsp)
    movq $0, 56(%rsp)

    call WideCharToMultiByte

    add $32, %rsp

    test %eax, %eax // If return is 0 then error
    jz _start_error

    mov %rdi, (%r14,%r15,8) // Output = Allocated char** Memory + (loop index * 8)

    inc %r15d // loop index++
    jmp _start_convert_wargv_to_c_argv
_start_convert_wargv_to_c_argv_done:
    // NULL Terminate argv
    movq $0, (%r14,%r13,8) // Allocated char** Memory[argv*8] = 0

    mov %r12, %rcx
    call LocalFree // Free wchar_t** (UTF-16 String)

    mov %r14, __plib_psrt_argv(%rip) // Save final converted string to __plib_psrt_argv

	call GetEnvironmentStrings

	mov %rax, __plib_psrt_envp(%rip) // Save to __plib_psrt_envp

	mov %r14, %rcx // argv
	mov %r13d, %edx // argc
	mov %rax, %r8 // envp = return of GetEnvironmentStrings
	xor %r9, %r9 // envp_count = 0 (__plib_initialize auto resolves it since its Win32)
	call __plib_initialize

    mov %r13d, %ecx // Argc
    mov %r14, %rdx // Argv
    call main // main

	mov __plib_psrt_envp(%rip), %rcx // Get back envp
	call FreeEnvironmentStringsA

    mov %eax, %ecx // Error Value = return of main
    call exit // exit

    ud2 // Undefined
_start_error:
	xor %r12d, %r12d
	xor %r13d, %r13d
	xor %r14d, %r14d
	xor %r15d, %r15d
	xor %ebx, %ebx

	mov __plib_psrt_envp(%rip), %rcx // Get back envp
	test %rcx, %rcx
	jz _start_error2

	call FreeEnvironmentStringsA
_start_error2:
    test %r12, %r12 // if wchar_t** wasn't allocated then directly exit with error
    jz _start_error_exit

    mov %r12, %rcx // Pointer = wchar_t** (UTF-16 String)
    call LocalFree
_start_error_exit:
    mov $1, %ecx // Error Value = 1
    call exit // exit

    ud2 // Undefined