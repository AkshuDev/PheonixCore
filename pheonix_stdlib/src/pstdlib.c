// PStdlib C Source file

#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pio.h>
#include <pmaths.h>

#if __POS__ == __POS_linux__
    #include <sys/mman.h>
#elif __POS__ == __POS_windows__
	#include <windows.h>
	#include <sysinfoapi.h>
    #include <memoryapi.h>
    #include <winnt.h>
#endif

// Internal structures and macros
#define __PHM_HDR_FLAG_ALLOCATED__ (1 << 0)
#define __PHM_HDR_FLAG_AUTO_FREE__ (1 << 1)
#define __PHM_HDR_MAGIC__ 0xD3A74B91C62E805FULL

/*
PHM_Hdr: Pheonix Heap Memory Header
Reserved for Memory Allocation uses
*/
struct __attribute__((aligned(16))) PHM_Hdr {
    usize_t size; // Size of allocation
    u32 flags; // 32-bit Flags

    usize_t auto_free_idx; // Auto free idx (if auto_free == true)
    struct PHM_Hdr* next; // Next linked allocation
	struct PHM_Hdr* last; // The last (ending) linked allocation (ONLY SET IF HDR IS THE ROOT)
	struct PHM_Hdr* prev; // Previous linked allocation
	struct PHM_Hdr* root; // Root linked allocation

	u64 magic; // Magic of the header
};

/*
PEHdlr: Pheonix Exit Handler
*/
struct __attribute__((aligned(16))) PEHdlr {
	bool use_xfunc;
	void (*xfunc)(void* user_data);

	union {
    	void (*func)(void);
		void* xfunc_user_data; // for xFunc
	};

    struct PEHdlr* next;
};

// Forward declaration of static functions
static void _dealloc(void* ptr, struct PHM_Hdr* hdr, bool unlink, bool append_to_free_list, bool remove_from_auto_free);

// Internal Functions
static void __attribute__((noreturn)) __plib_abort_werror(const char* reason) {
	fprints(s_stderr, "<pstdlib: ABORTING>\n\tReason: %s\n", reason ? reason : "UNKNOWN");
	abort();
}

static bool __plib_initialized = false;
static char** __plib_argv = PNULL;
static usize_t __plib_argc = 0;

static char** __plib_env_vars = PNULL;
static usize_t __plib_env_count = 0;

static void** __plib_exalloc_ptrs = PNULL;
static usize_t __plib_exalloc_capacity = 0;
static usize_t __plib_exalloc_count = 0;
static usize_t* __plib_exalloc_free_stack = PNULL;
static usize_t __plib_exalloc_free_count = 0;

static struct PEHdlr* __plib_exit_handlers = PNULL;

#if defined(__FREESTANDING)

static PEnvironment __plib_environment = {0};

__IFN void __plib_set_environment(PEnvironment env) {
	__plib_environment = env;
}

__IFN PEnvironment __plib_get_environment(void) {
	return __plib_environment;
}

#endif

__IFN llong_t __plib_syscall(int id, ...) {
    llong_t ret = 0;
    llong_t args[6] = {0};

	#if __POS__ == __POS_windows__ || __POS__ == __POS_unknown__
		(void)args;
		return -1;
	#endif

    va_list ap;
    start_va(ap, id);
    for (int i = 0; i < 6; i++) args[i] = va_arg(ap, llong_t);
    end_va(ap);

	#if __PARCH__ == __PARCH_x86_64__
		#if __POS__ == __POS_linux__ || defined(__unix__)
			long raw;

			register long r10 asm("r10") = (long)args[3];
			register long r8 asm("r8") = (long)args[4];
			register long r9 asm("r9") = (long)args[5];

			__asm__ volatile (
				"syscall"
				: "=a"(raw)
				: "0"((long)id), "D"((long)args[0]), "S"((long)args[1]), "d"((long)args[2]), "r"(r10), "r"(r8), "r"(r9)
				: "rcx", "r11", "memory", "cc"
			);

			ret = (llong_t)raw;
		#endif
	#elif __PARCH__ == __PARCH_x86__
		#if __POS__ == __POS_linux__ || defined(__unix__)
			int raw;

			register int ebx asm("ebx") = (int)args[0];
			register int ecx asm("ecx") = (int)args[1];
			register int edx asm("edx") = (int)args[2];
			register int esi asm("esi") = (int)args[3];
			register int edi asm("edi") = (int)args[4];
			register int ebp asm("ebp") = (int)args[5];

			__asm__ volatile (
				"int $0x80"
				: "=a"(raw)
				: "0"(id), "b"(ebx), "c"(ecx), "d"(edx), "S"(esi), "D"(edi), "r"(ebp)
				: "memory", "cc"
			);

			ret = (llong_t)raw;
		#endif
	#elif __PARCH__ == __PARCH_arm64__
		register long x0 asm("x0") = (long)args[0];
		register long x1 asm("x1") = (long)args[1];
		register long x2 asm("x2") = (long)args[2];
		register long x3 asm("x3") = (long)args[3];
		register long x4 asm("x4") = (long)args[4];
		register long x5 asm("x5") = (long)args[5];
		register long x8 asm("x8") = (long)id;

		__asm__ volatile (
			"svc 0"
			: "+r"(x0)
			: "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
			: "memory", "cc"
		);

		ret = (llong_t)x0;
	#elif __PARCH__ == __PARCH_arm32__
		register long r0 asm("r0") = (long)args[0];
		register long r1 asm("r1") = (long)args[1];
		register long r2 asm("r2") = (long)args[2];
		register long r3 asm("r3") = (long)args[3];
		register long r4 asm("r4") = (long)args[4];
		register long r5 asm("r5") = (long)args[5];
		register long r7 asm("r7") = (long)id;

		__asm__ volatile (
			"svc 0"
			: "+r"(r0)
			: "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
			: "memory", "cc"
		);

		ret = (llong_t)r0;
	#else
		#error Unsupported architecture
	#endif

    return ret;
}

__IFN void __plib_reset_env(char** envp, usize_t envp_count) {
	__plib_env_count = 0;
	__plib_env_vars = PNULL;

	#if __POS__ == __POS_windows__
		(void)envp_count;
		char* block = (char*)envp;

		int count = 0;
		if (block) {
			for (char* p = block; *p; p += strlen(p) + 1) count++;
		}

		__plib_env_vars = exalloc((count + 1) * sizeof(char*), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
		if (!__plib_env_vars) return;

		if (block) {
			char* p = block;
			for (int i = 0; i < count; i++) {
				__plib_env_vars[i] = p;
				p += strlen(p) + 1;
			}
		}

		__plib_env_vars[count] = PNULL;
		__plib_env_count = count;
	#else
		__plib_env_vars = exalloc((envp_count + 1) * sizeof(char*), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
		if (!__plib_env_vars) return;
		
		if (envp_count > 0) copybuf(__plib_env_vars, envp, sizeof(char*) * envp_count);
		__plib_env_vars[envp_count] = PNULL;

		__plib_env_count = envp_count;
	#endif
}

__IFN void __plib_initialize(char** argv, usize_t argc, char** envp, usize_t envp_count) {
	if (__plib_initialized) return;

	__plib_argc = argc;
	__plib_argv = argv;

	__plib_reset_env(envp, envp_count);
	__pio_init_streams();

	__plib_initialized = true;
}

__IFN void __plib_deinitialize(void) {
	if (!__plib_initialized) return;

	if (__plib_exalloc_ptrs) {
        for (usize_t i = 0; i < __plib_exalloc_count; i++) {
			if (!__plib_exalloc_ptrs[i]) continue;
			
			struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)__plib_exalloc_ptrs[i] - sizeof(struct PHM_Hdr));
            _dealloc(__plib_exalloc_ptrs[i], hdr, true, false, false);
        }
        
		struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)__plib_exalloc_ptrs - sizeof(struct PHM_Hdr));
        _dealloc(__plib_exalloc_ptrs, hdr, true, false, false);
		__plib_exalloc_ptrs = PNULL;
    }
	__plib_exalloc_count = 0;
	__plib_exalloc_capacity = 0;

	if (__plib_exalloc_free_stack) {
		struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)__plib_exalloc_free_stack - sizeof(struct PHM_Hdr));
        _dealloc(__plib_exalloc_free_stack, hdr, true, false, false);
		__plib_exalloc_free_stack = PNULL;
	}
	__plib_exalloc_free_count = 0;

	if (__plib_exit_handlers) {
		struct PEHdlr* hdlr = __plib_exit_handlers;
		while (hdlr) {
			struct PEHdlr* to_free = hdlr;
			hdlr = hdlr->next;

			struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)to_free - sizeof(struct PHM_Hdr));
        	_dealloc(to_free, hdr, true, false, false);
		}

		__plib_exit_handlers = PNULL;
	}

	if (__plib_env_vars) {
		struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)__plib_env_vars - sizeof(struct PHM_Hdr));
        _dealloc(__plib_env_vars, hdr, true, false, false);
		__plib_env_vars = PNULL;
	}
	__plib_env_count = 0;

	__plib_argv = PNULL;
	__plib_argc = 0;
	
	__plib_initialized = false;
}

__IFN void __main(void) {
	__plib_initialize(PNULL, 0, PNULL, 0);
}

__IFN uoff_t findbyte(const void* search_area, byte_t byte, usize_t size) {
    // Not Yet implemented
	(void)search_area; (void)byte; (void)size;
	return 0;
}

static void _linkalloc(struct PHM_Hdr* hdr, void* link) {
	struct PHM_Hdr* lhdr = (struct PHM_Hdr*)((u8*)link - sizeof(struct PHM_Hdr));
	if (hdr == lhdr) __plib_abort_werror("(in function linkalloc) Cannot link an allocation to itself!");

	if (lhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided link pointer is corrupt/invalid!");
	if (!(lhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided link pointer is corrupt/invalid!");
	if (!lhdr->root) __plib_abort_werror("(in function linkalloc) Provided link pointer is corrupt/invalid!");

	struct PHM_Hdr* rhdr = lhdr->root;
	if (rhdr != lhdr) {
		if (rhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided link pointer's link chain is corrupt/invalid!");
		if (!(rhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided link pointer's link chain is corrupt/invalid!");
		if (!rhdr->last || !rhdr->next || rhdr->root != rhdr) __plib_abort_werror("(in function linkalloc) Provided link pointer's link chain is corrupt/invalid!");
	}

	if (hdr->root == rhdr) __plib_abort_werror("(in function linkalloc) Cannot link an allocation to its own chain!");

	struct PHM_Hdr* hhdr = hdr->root;
	if (hhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (!(hhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (hhdr->root != hhdr) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");

	if (rhdr->last) {
		struct PHM_Hdr* llhdr = rhdr->last;
		if (llhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided link pointer's last linked allocation is corrupt/invalid!");
		if (!(llhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided link pointer's last linked allocation is corrupt/invalid!");
		if (llhdr->next || llhdr->root != rhdr) __plib_abort_werror("(in function linkalloc) Provided link pointer's last linked allocation is corrupt/invalid!");

		llhdr->next = hhdr;
		hhdr->prev = llhdr;
		hhdr->root = rhdr;
		rhdr->last = hhdr->last ? hhdr->last : hhdr;
	} else {
		// If it doesn't have a last that means the root is lhdr itself
		lhdr->next = hhdr;
		hhdr->prev = lhdr;
		hhdr->root = lhdr;
		lhdr->last = hhdr->last ? hhdr->last : hhdr;
	}

	if (!hhdr->next || !hhdr->last) { // Fix pointer if broken + skip children root update
		if (hhdr->next || hhdr->last) __plib_abort_werror("(in function linkalloc) Provided pointer is corrupt/invalid!");
		return;
	} 

	struct PHM_Hdr* chdr = hhdr->next;
	while (chdr) {
		if (chdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");
		if (!(chdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");

		if (chdr->root == hhdr->root) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is recursive!");
		
		chdr->root = hhdr->root;
		chdr->last = PNULL; // Fix pointer chain if possible
		chdr = chdr->next;
	}
}

__IFN void linkalloc(void* ptr, void* link) {
	struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)ptr - sizeof(struct PHM_Hdr));
	if (hdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided pointer is corrupt/invalid!");
	if (!(hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided pointer is corrupt/invalid!");
	if (!hdr->root) __plib_abort_werror("(in function linkalloc) Provided pointer is corrupt/invalid!");
	
	_linkalloc(hdr, link);
}

static void _unlinkalloc(struct PHM_Hdr* hdr) {
	struct PHM_Hdr* rhdr = hdr->root;
	if (rhdr == hdr) return; // No chain to unlink from

	if (rhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (!(rhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (!rhdr->last || !rhdr->next || rhdr->root != rhdr) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");

	struct PHM_Hdr* lhdr = hdr->prev;
	if (!lhdr) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (lhdr == hdr) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is recursive!");

	if (lhdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (!(lhdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (lhdr->root != rhdr) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	if (lhdr->next != hdr) __plib_abort_werror("(in function unlinkalloc) Provided pointer's link chain is corrupt/invalid!");
	
	lhdr->next = PNULL;
	rhdr->last = (lhdr == rhdr) ? PNULL : lhdr;

	struct PHM_Hdr* chdr = hdr->next;
	while (chdr) {
		if (chdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");
		if (!(chdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is corrupt/invalid!");
		if (chdr->root == hdr) __plib_abort_werror("(in function linkalloc) Provided pointer's link chain is recursive!");
		
		chdr->root = hdr;
		chdr->last = PNULL; // Fix pointer chain if possible
		
		if (!chdr->next) break;
		chdr = chdr->next;
	}

	hdr->root = hdr;
	hdr->last = chdr; // Break statement in loop ensures chdr stays the last connected child
}

__IFN void unlinkalloc(void* ptr) {
	struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)ptr - sizeof(struct PHM_Hdr));
	if (hdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function unlinkalloc) Provided pointer is corrupt/invalid!");
	if (!(hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function unlinkalloc) Provided pointer is corrupt/invalid!");
	if (!hdr->root) __plib_abort_werror("(in function unlinkalloc) Provided pointer is corrupt/invalid!");

	_unlinkalloc(hdr);
}

__IFN void* exalloc(usize_t size, PAllocMemoryTypes type, void* link, bool auto_free) {
	if (size < 1) return PNULL;

    void* ptr = PNULL;
    uint_t prot = 0;

    #if __POS__ == __POS_linux__
        if (type & ALLOC_MEMTYPE_EXEC)
            prot |= PROT_EXEC;
        if (type & ALLOC_MEMTYPE_NONE)
            prot |= PROT_NONE;
        if (type & ALLOC_MEMTYPE_READ)
            prot |= PROT_READ;
        if (type & ALLOC_MEMTYPE_WRITE)
            prot |= PROT_WRITE;
        
		#if __PARCH__ == __PARCH_x86_64__
			ptr = (void*)(uptr_t)__plib_syscall(0x9, PNULL, (llong_t)(size + sizeof(struct PHM_Hdr)), (llong_t)prot, (llong_t)(MAP_PRIVATE | MAP_ANONYMOUS), -1LL, 0LL);
		#elif __PARCH__ == __PARCH_x86__
			ptr = (void*)(uptr_t)__plib_syscall(0xC0, PNULL, (llong_t)(size + sizeof(struct PHM_Hdr)), (llong_t)prot, (llong_t)(MAP_PRIVATE | MAP_ANONYMOUS), -1LL, 0LL);
		#elif __PARCH__ == __PARCH_arm32__
			ptr = (void*)(uptr_t)__plib_syscall(0xC0, PNULL, (llong_t)(size + sizeof(struct PHM_Hdr)), (llong_t)prot, (llong_t)(MAP_PRIVATE | MAP_ANONYMOUS), -1LL, 0LL);
		#elif __PARCH__ == __PARCH_arm64__
			ptr = (void*)(uptr_t)__plib_syscall(0xDE, PNULL, (llong_t)(size + sizeof(struct PHM_Hdr)), (llong_t)prot, (llong_t)(MAP_PRIVATE | MAP_ANONYMOUS), -1LL, 0LL);
		#else
			#error Unsupported architecture
		#endif
	
        if (ptr == MAP_FAILED) {
            ptr = PNULL;
        }
    #elif __POS__ == __POS_windows__
        if ((type & ALLOC_MEMTYPE_EXEC) && (type & ALLOC_MEMTYPE_READ) && (type & ALLOC_MEMTYPE_WRITE))
            prot = PAGE_EXECUTE_READWRITE;
        else if ((type & ALLOC_MEMTYPE_EXEC) && (type & ALLOC_MEMTYPE_READ))
            prot = PAGE_EXECUTE_READ;
        else if (type & ALLOC_MEMTYPE_EXEC) 
            prot = PAGE_EXECUTE;
        else if (type & ALLOC_MEMTYPE_NONE)
            prot = PAGE_NOACCESS;
        else if (type & ALLOC_MEMTYPE_WRITE)
            prot = PAGE_READWRITE;
        else if (type & ALLOC_MEMTYPE_READ)
            prot = PAGE_READONLY;
        else
            prot = PAGE_NOACCESS;

        ptr = VirtualAlloc(PNULL, size + sizeof(struct PHM_Hdr), MEM_COMMIT | MEM_RESERVE, prot);
    #else
		(void)prot;

		if (!__plib_environment.allocate_memory) return PNULL;
		ptr = __plib_environment.allocate_memory(size + sizeof(struct PHM_Hdr), type);
    #endif
    
    if (!ptr) return PNULL;

    struct PHM_Hdr* hdr = (struct PHM_Hdr*)ptr;
    hdr->size = size;
    hdr->flags = auto_free ? __PHM_HDR_FLAG_AUTO_FREE__ | __PHM_HDR_FLAG_ALLOCATED__ : __PHM_HDR_FLAG_ALLOCATED__;
    hdr->auto_free_idx = 0;
	hdr->root = hdr;
	hdr->next = PNULL;
	hdr->prev = PNULL;
	hdr->last = PNULL;
    
	if (link) _linkalloc(hdr, link);

	hdr->magic = __PHM_HDR_MAGIC__;

    void* rptr = (void*)((ubyte_t*)ptr + sizeof(struct PHM_Hdr));
    if (auto_free) {
        usize_t idx = 0;
        if (__plib_exalloc_free_count > 0) {
            idx = __plib_exalloc_free_stack[--__plib_exalloc_free_count];
        } else {
            if (__plib_exalloc_count >= __plib_exalloc_capacity) {
                usize_t newcap = __plib_exalloc_capacity ? __plib_exalloc_capacity * 2 : 16;
                
                void* nptr = exalloc(newcap * sizeof(void*), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
                if (!nptr) return rptr; // Cant auto free this
                copybuf(nptr, __plib_exalloc_ptrs, sizeof(void*) * __plib_exalloc_capacity);
                dealloc(__plib_exalloc_ptrs);
                __plib_exalloc_ptrs = nptr;

                nptr = exalloc(newcap * sizeof(usize_t), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
                if (!nptr) return rptr;
                copybuf(nptr, __plib_exalloc_free_stack, sizeof(usize_t) * __plib_exalloc_capacity);
                dealloc(__plib_exalloc_free_stack);
                __plib_exalloc_free_stack = nptr;

                __plib_exalloc_capacity = newcap;
            }

            idx = __plib_exalloc_count++;
        }

        __plib_exalloc_ptrs[idx] = rptr;

        hdr->auto_free_idx = idx;
    }

    return rptr;
}

__IFN void* alloc(usize_t size) {
    return exalloc(size, ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, true);
}

static void _dealloc(void* ptr, struct PHM_Hdr* hdr, bool unlink, bool append_to_free_list, bool remove_from_auto_free) {
    if (!hdr) return;

	if (hdr->magic != __PHM_HDR_MAGIC__) __plib_abort_werror("(in function dealloc) Provided pointer is corrupt/invalid!");
    if (!(hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) __plib_abort_werror("(in function dealloc) Provided pointer is corrupt/invalid!");

	if (unlink) _unlinkalloc(hdr); // unlink allocation from chain

	if (hdr->next) _dealloc((void*)((u8*)hdr->next + sizeof(struct PHM_Hdr)), hdr->next, false, append_to_free_list, remove_from_auto_free);
    if (hdr->flags & __PHM_HDR_FLAG_AUTO_FREE__) {
        // Add a free slot
        if (hdr->auto_free_idx < __plib_exalloc_count && __plib_exalloc_ptrs[hdr->auto_free_idx] == ptr) {
            if (remove_from_auto_free) __plib_exalloc_ptrs[hdr->auto_free_idx] = PNULL;
            if (append_to_free_list && __plib_exalloc_free_count < __plib_exalloc_capacity)
                __plib_exalloc_free_stack[__plib_exalloc_free_count++] = hdr->auto_free_idx;
        }
    }

    usize_t size = hdr->size + sizeof(struct PHM_Hdr);
    fillbuf(hdr, 0, sizeof(struct PHM_Hdr)); // Invalidate

    #if __POS__ == __POS_linux__
		#if __PARCH__ == __PARCH_x86_64__
			(void)__plib_syscall(0x0B, (llong_t)(uptr_t)hdr, (llong_t)size, 0, 0, 0, 0);
		#elif __PARCH__ == __PARCH_x86__
			(void)__plib_syscall(0x5B, (llong_t)(uptr_t)hdr, (llong_t)size, 0, 0, 0, 0);
		#elif __PARCH__ == __PARCH_arm32__
			(void)__plib_syscall(0x5B, (llong_t)(uptr_t)hdr, (llong_t)size, 0, 0, 0, 0);
		#elif __PARCH__ == __PARCH_arm64__
			(void)__plib_syscall(0xD7, (llong_t)(uptr_t)hdr, (llong_t)size, 0, 0, 0, 0);
		#else
			#error Unsupported architecture
		#endif

    #elif __POS__ == __POS_windows__
        VirtualFree((void* )hdr, size, MEM_RELEASE);
	#else
		(void)size;

		if (!__plib_environment.deallocate_memory) __plib_abort_werror("(in function dealloc) Under freestanding environment, there is no deallocate function! (Killed the program to prevent leaking memory)");
		__plib_environment.deallocate_memory(hdr);
    #endif
}

__IFN void dealloc(void* ptr) {
	if (!ptr) return;

	struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)ptr - sizeof(struct PHM_Hdr));
    _dealloc(ptr, hdr, true, true, true);
}

__IFN void* zalloc(usize_t size) {
	if (size < 1) return PNULL;

    void* ptr = exalloc(size, ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, true);
    if (!ptr) return PNULL;

    if (!fillbuf(ptr, 0, size)) {
        dealloc(ptr);
        return PNULL;
    }
    return ptr;
}

__IFN void* ralloc(void* ptr, usize_t size) {
	if (size < 1) {
		if (ptr) dealloc(ptr);
		return PNULL;
	}

    void* nptr = exalloc(size, ALLOC_MEMTYPE_WRITE | ALLOC_MEMTYPE_READ, PNULL, true);
    if (!nptr) return PNULL;

	if (!ptr) return nptr;

    struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)ptr - sizeof(struct PHM_Hdr));
	// Cant move old data if these conditions are not met
	if (!(hdr->magic & __PHM_HDR_MAGIC__)) return nptr;
    if (!(hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) return nptr;
    
	if (!copybuf(nptr, ptr, min(size, hdr->size))) {
		dealloc(nptr);
		return PNULL;
	}

    dealloc(ptr);
    return nptr;
}

__IFN void* rzalloc(void* ptr, usize_t size) {
	if (size < 1) {
		if (ptr) dealloc(ptr);
		return PNULL;
	}

	void* nptr = exalloc(size, ALLOC_MEMTYPE_WRITE | ALLOC_MEMTYPE_READ, PNULL, true);
    if (!nptr) return PNULL;
	
	if (!fillbuf(nptr, 0, size)) {
		dealloc(nptr);
		return PNULL;
	}

	if (!ptr) return nptr;

    struct PHM_Hdr* hdr = (struct PHM_Hdr*)((u8*)ptr - sizeof(struct PHM_Hdr));
    // Cant move old data if these conditions are not met
	if (!(hdr->magic & __PHM_HDR_MAGIC__)) return nptr;
    if (!(hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) return nptr;
    
	if (!copybuf(nptr, ptr, min(size, hdr->size))) {
		dealloc(nptr);
		return PNULL;
	}

    dealloc(ptr);
    return nptr;
}

__IFN bool isallocated(void* ptr) {
	if (!__plib_exalloc_ptrs || __plib_exalloc_capacity < 1) return false;
	for (usize_t i = 0; i < __plib_exalloc_count; i++) {
		if (ptr == __plib_exalloc_ptrs[i]) return true;
	}
	return false;
}

__IFN void* alignptr(void* ptr, usize_t alignment) {
	if (!(alignment > 0 && (alignment & (alignment - 1)) == 0)) return PNULL;

    uptr_t addr = (uptr_t)ptr;
    return (void*)((addr + alignment - 1) & ~(alignment - 1));
}

__IFN void* alignbuf(void* buf, usize_t alignment) {
    return alignptr(buf, alignment);
}

__IFN bool isaligned(void* ptr, usize_t alignment) {
    return ((uptr_t)ptr % alignment) == 0;
}

__IFN usize_t alignup(usize_t val, usize_t alignment) {
    return (val + alignment - 1) & ~(alignment - 1);
}

__IFN usize_t aligndown(usize_t val, usize_t alignment) {
    return val & ~(alignment - 1);
}

__IFN bool strcopy(char* dest, const char* src) {
	if (!dest || !src) return false;

	usize_t n = strlen(src) + 1; // +NULL Terminator
    return copybuf(dest, src, n);
}

__IFN bool strscopy(char* dest, const char* src, usize_t size) {
	if (!dest || !src) return false;
	if (size == 0) return true;

    usize_t n = min(strlen(src), size); // +NULL Terminator
    if (!copybuf(dest, src, n)) return false;
	dest[n] = '\0';
	return true;
}

__IFN int strcmp(const char* a, const char* b) {
	if (!a || !b) return -1;

    usize_t n1 = strlen(a);
    usize_t n2 = strlen(b);
    
	int cmp = cmpbuf(a, b, min(n1, n2));
	if (cmp != 0) return cmp;
    return (n1 > n2) - (n1 < n2);
}

__IFN int strscmp(const char* a, const char* b, usize_t size) {
	if (!a || !b) return -1;
	if (size == 0) return 0;

    usize_t n1 = strlen(a);
    usize_t n2 = strlen(b);
	usize_t n = min(min(n1, n2), size);

    int cmp = cmpbuf(a, b, n);
    if (cmp != 0) return cmp;
	
    if (n == size) return 0;
    return (n1 > n2) - (n1 < n2);
}

__IFN const char* strfindstr(const char* str, const char* substr, psize_t occurrence) {
	if (!str || !substr) return PNULL;

    usize_t n = strlen(str);
	usize_t sn = strlen(substr);
	if (sn > n || sn < 1) return PNULL; // Substring bigger than string, yeah ain't happening

    usize_t coccur = 0;
	const char* last_occur = PNULL;
    const char* cstr = str;

    for (usize_t i = 0; i <= n - sn; i++) {
        cstr = (const char*)(str + i);
        if (str[i] == substr[0]) {
			if (strscmp(cstr, substr, sn) != 0) continue;

			last_occur = cstr;
            coccur++;

			if (occurrence < 0) continue;

            if ((usize_t)occurrence == 0 || coccur == (usize_t)occurrence) {
                return cstr;
            }
        }
    }

	if (occurrence < 0) return last_occur;
    return PNULL;
}

__IFN const char* strfindc(const char* str, char c, psize_t occurrence) {
	if (!str) return PNULL;

	usize_t coccur = 0;

	const char* last_occur = PNULL;
	const char* cstr = str;

	for (usize_t i = 0;; i++) {
		cstr = (const char*)(str + i);
		if (str[i] == c) {
			last_occur = cstr;
			coccur++;

			if (occurrence < 0) goto end_loop;
			if ((usize_t)occurrence == 0 || coccur == (usize_t)occurrence) {
				return cstr;
			}
		}

		end_loop: {
			if (!str[i]) break;
		}
	}

	if (occurrence < 0) return last_occur;
	return PNULL;
}

__IFN char** strsplit(usize_t* out_count, const char* str, char c) {
	if (!str || !out_count || c == '\0') return PNULL;
	*out_count = 0;

	usize_t last_n = 0;
	usize_t fsz = strlen(str) + 1; // Optimisation
	usize_t fcnt = 1;

    for (const char* p = str; *p; p++) {
        if (*p == c) fcnt++;
    }

	if (fcnt < 2) return PNULL; // Nothing to split
	if (fcnt > ((usize_t)-1 - fsz) / sizeof(char*)) return PNULL; // Overflow

	char** arr = (char**)alloc(fcnt*sizeof(char*) + fsz); // Array | Data
	if (!arr) return PNULL;
	char* data = (char*)(arr + fcnt);

	*out_count = fcnt;

	last_n = 0;
	usize_t part = 0;
	const char* last_p = str;

	for (const char* p = str; *p; p++) {
		char ch = *p;

		if (ch == c) {
			char* to = data;
			
			if (last_n > 0) copybuf(to, last_p, last_n);
			to[last_n] = '\0';

			arr[part++] = to;
			data += last_n + 1;
			
			last_n = 0;
			last_p = (const char*)((u8*)p + 1);
			continue;
		}

		last_n++;
	}
	
	char* final_to = data;

	last_n = strlen(last_p);
	if (last_n > 0) copybuf(final_to, last_p, last_n);
	final_to[last_n] = '\0';

	arr[part++] = final_to;
	return arr;
}

__IFN bool strconcat(char* dest, const char* src) {
	if (!dest || !src) return false;

	usize_t n = strlen(dest);
	char* f = (char*)(dest + n);

	usize_t n1 = strlen(src) + 1; // +1 for NULL Terminator
	return copybuf(f, src, n1);
}

__IFN bool strsconcat(char* dest, const char* src, usize_t size) {
	if (!dest || !src) return false;
	if (size < 1) return true;

	usize_t n = strlen(dest);
	usize_t n1 = strlen(src);
	usize_t sz = min(size, n1);
	char* f = (char*)(dest + n);
	
	if (!copybuf(f, src, sz)) return false;
	f[sz] = '\0';
	return true;
}

__IFN char* retenv(const char* name) {
    if (!__plib_env_vars || !name) return PNULL;

    usize_t len = strlen(name);
    for (usize_t i = 0; i < __plib_env_count; i++) {
        char* e = __plib_env_vars[i];
        if (!e) continue;

        if (!strscmp(e, (char*)name, len) && e[len] == '=') {
            return e + len + 1;
        }
    }
    return PNULL;
}

__IFN bool assignenv(const char* name, const char* val, bool overwrite) {
    if (!__plib_env_vars || !name || !val) return false;

    usize_t nlen = strlen(name);
    usize_t vlen = strlen(val);

    // Search existing
    for (usize_t i = 0; i < __plib_env_count; i++) {
        char* e = __plib_env_vars[i];
        if (!e) continue;

        if (!strscmp(e, (char*)name, nlen) && e[nlen] == '=') {
            if (!overwrite) return false;

            // Replace existing
            usize_t len = nlen + 1 + vlen + 1;
            char* ne = (char*)alloc(len);
            if (!ne) return false;

            // build "name=value"
            copybuf(ne, name, nlen);
            ne[nlen] = '=';
            copybuf(ne + nlen + 1, val, vlen);
            ne[len - 1] = '\0';

            __plib_env_vars[i] = ne;
            return true;
        }
    }

    // Not found then append
	usize_t new_env_size = sizeof(char*) * (__plib_env_count + 2);
	char** new_env = (char**)exalloc(new_env_size, ALLOC_MEMTYPE_WRITE | ALLOC_MEMTYPE_READ, PNULL, false); // +1 Extra for NULL
    if (!new_env) return false;

	struct PHM_Hdr* env_vars_hdr = (struct PHM_Hdr*)((u8*)__plib_env_vars - sizeof(struct PHM_Hdr));
	// Cant move old data if these conditions are not met
	if (!(env_vars_hdr->magic & __PHM_HDR_MAGIC__)) goto change;
    if (!(env_vars_hdr->flags & __PHM_HDR_FLAG_ALLOCATED__)) goto change;

	if (!copybuf(new_env, __plib_env_vars, min(new_env_size, env_vars_hdr->size))) {
		dealloc(new_env);
		return false;
	}

	dealloc(__plib_env_vars);
	change: {
    	__plib_env_vars = new_env;
	}

    usize_t len = nlen + 1 + vlen + 1;
    char* ne = alloc(len);
    if (!ne) return false;

    copybuf(ne, name, nlen);
    ne[nlen] = '=';
    copybuf(ne + nlen + 1, val, vlen);
    ne[len - 1] = '\0';

    __plib_env_vars[__plib_env_count++] = ne;
	__plib_env_vars[__plib_env_count] = PNULL;

    return true;
}

__IFN char* i64_to_str(i64 v, char* buf, int base) {
    char* p = buf;
    bool neg = false;

    u64 val;
    if (base == 10 && v < 0) {
        neg = true;
        val = (u64)(-(v + 1)) + 1;
    } else {
        val = (u64)v;
    }

    do {
        u64 digit = val % base;
        *p++ = (digit < 10) ? ('0' + digit) : ('a' + digit - 10);
        val /= base;
    } while (val);

    if (neg)
        *p++ = '-';

    *p = '\0';

    char* start = buf;
    char* end = p - 1;

    while (start < end) {
        char tmp = *start;
        *start++ = *end;
        *end-- = tmp;
    }

    return buf;
}

__IFN char* u64_to_str(u64 v, char* buf, int base) {
    char* p = buf;

    u64 val = (u64)v;

    do {
        u64 digit = val % base;
        *p++ = (digit < 10) ? ('0' + digit) : ('a' + digit - 10);
        val /= base;
    } while (val);

    *p = '\0';

    char* start = buf;
    char* end = p - 1;

    while (start < end) {
        char tmp = *start;
        *start++ = *end;
        *end-- = tmp;
    }

    return buf;
}

__IFN char* double_to_str(double v, char* buf, int precision) {
    if (!buf) return NULL;
    if (precision < 0) precision = 6;

	float64 f64 = (float64){.d=v};

	bool neg = f64.bits >> ((sizeof(double)*8)-1);
	if (isnan(v)) return strcopy(buf, neg ? "-NaN" : "NaN") ? buf : NULL;
	if (isinf(v)) return strcopy(buf, neg ? "-Inf" : "Inf") ? buf : NULL;

	if (precision > 15) return NULL;
	if (v >= 9223372036854775808.0 || v <= -9223372036854775808.0) return NULL; // MAX/MIN Threshold

    char* p = buf;
    if (neg) {
        *p++ = '-';
        v = -v;
    }

    u64 int_part = (u64)v;
    double frac = v - (double)int_part;

    u64 scale = 1;
    for (int i = 0; i < precision; i++) scale *= 10;

    double scaled = frac * (double)scale;
    u64 frac_part = (u64)scaled;
    double remainder = scaled - (double)frac_part;

	if (remainder > 0.5 || (remainder == 0.5 && (frac_part & 1))) frac_part++;
    if (frac_part >= scale && precision > 0) {
        frac_part = 0;
        int_part++;
    }

    char tmp[32];
    char* t = tmp;

    do {
        *t++ = '0' + (int)(int_part % 10);
        int_part /= 10;
    } while (int_part);
	
    while (t > tmp) *p++ = *--t;

    if (precision > 0) {
        *p++ = '.';

        u64 divisor = scale / 10;
        for (int i = 0; i < precision; i++) {
            u64 digit = frac_part / divisor;
            *p++ = '0' + (char)digit;
            
			frac_part %= divisor;
            if (i + 1 < precision) divisor /= 10;
        }
    }

    *p = '\0';
    return buf;
}

__IFN int char_to_digit(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';

    if (c >= 'a' && c <= 'z')
        return c - 'a' + 10;

    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;

    return -1;
}

__IFN u64 str_to_u64(const char* str, char** endptr, int base) {
	if (endptr) *endptr = (char*)str;
    if (!str || base > 36) return 0;

	while (*str && c_is_space(*str)) str++;
	if (!*str) return 0;

    u64 result = 0;
	bool converted = false;

    if (*str == '+') str++;
	if (base == 0) {
        if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
            base = 16;
            str += 2;
        } else if (str[0] == '0') {
            base = 8;
        } else if (str[0] == '0' && (str[1] == 'b' || str[1] == 'B')) {
			base = 2;
			str += 2;
		} else {
            base = 10;
        }
    } else if (base == 16 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        str += 2;
    }

    while (*str) {
        int digit = char_to_digit(*str);
        if (digit < 0 || digit >= base) break;

		converted = true;

        if (result > (UINT64_MAX - digit) / base) {
			while (*str) {
                int d = char_to_digit(*str);
                if (d < 0 || d >= base) break;
                str++;
            }

			if (endptr) *endptr = (char*)str;
            return UINT64_MAX;
        }

        result = result * base + digit;
        str++;
	}

	if (!converted) return 0; // endptr remains at start
	if (endptr) *endptr = (char*)str;
    return result;
}

__IFN s64 str_to_i64(const char* str, char** endptr, int base) {
	if (endptr) *endptr = (char*)str;
    if (!str || base > 36) return 0;

	while (*str && c_is_space(*str)) str++;
	if (!*str) return 0;

	bool neg = false;

    if (*str == '-') {
        neg = true;
        str++;
    } else if (*str == '+') {
        str++;
    }

	if (base == 0) {
        if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
            base = 16;
            str += 2;
        } else if (str[0] == '0') {
            base = 8;
        } else if (str[0] == '0' && (str[1] == 'b' || str[1] == 'B')) {
			base = 2;
			str += 2;
		} else {
            base = 10;
        }
    } else if (base == 16 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        str += 2;
    }

    u64 result = 0;
	u64 limit = neg ? (u64)INT64_MAX + 1 : (u64)INT64_MAX;
	bool converted = false;

    while (*str) {
        int digit = char_to_digit(*str);
        if (digit < 0 || digit >= base) break;

		converted = true;

        if (result > (limit - digit) / base) {
			while (*str) {
                int d = char_to_digit(*str);
                if (d < 0 || d >= base) break;
                str++;
            }

			if (endptr) *endptr = (char*)str;
            return neg ? INT64_MIN : INT64_MAX;
        }

        result = result * base + digit;
        str++;
    }

	if (!converted) return 0;
	if (endptr) *endptr = (char*)str;

    if (neg) {
        if (result == (u64)INT64_MAX + 1) return INT64_MIN;
        return -(s64)result;
    }

    return (s64)result;
}

__IFN double str_to_double(const char* str, char** endptr) {
	if (endptr) *endptr = (char*)str;
    if (!str) return 0.0;

	while (*str && c_is_space(*str)) str++;
	if (!*str) return 0.0;

    double result = 0.0;
    double frac = 0.0;
    double div = 1.0;
    int sign = 1;

    if (*str == '-') { sign = -1; str++; }
    else if (*str == '+') { str++; }

	bool converted = false;
    while (c_is_digit(*str)) {
		converted = true;
        result = result * 10.0 + (*str - '0');
        str++;
    }

    if (*str == '.') {
        str++;

        while (c_is_digit(*str)) {
			converted = true;

            frac = frac * 10.0 + (*str - '0');
            div *= 10.0;
            str++;
        }
        result += frac / div;
    }

	if (!converted) return 0.0;
	if (endptr) *endptr = (char*)str;
    return result * sign;
}

__IFN bool c_is_space(char c) {
	return (
		c == ' '  ||
        c == '\t' ||
        c == '\n' ||
        c == '\r' ||
        c == '\v' ||
        c == '\f'
	);
}

__IFN bool c_is_alpha(char c) {
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
}

__IFN bool c_is_digit(char c) {
    return (c >= '0' && c <= '9');
}

__IFN bool c_is_alphanum(char c) {
    return c_is_alpha(c) || c_is_digit(c);
}

__IFN char c_to_lower(char c) {
	if (!c_is_alpha(c)) return c;
	return c | 0x20;
}

__IFN char c_to_upper(char c) {
	if (!c_is_alpha(c)) return c;
	return c & (~0x20);
}

__IFN bool is_space(const char* s) {
	if (!s || !*s) return false;
	
    for (const char* p = s; *p; p++) {
        if (!c_is_space(*p)) return false;
    }
    return true;
}

__IFN bool is_alpha(const char* s) {
	if (!s || !*s) return false;

    for (const char* p = s; *p; p++) {
        if (!c_is_alpha(*p)) return false;
    }
    return true;
}

__IFN bool is_digit(const char* s) {
	if (!s || !*s) return false;

    for (const char* p = s; *p; p++) {
        if (!c_is_digit(*p)) return false;
    }
    return true;
}

__IFN bool is_alphanum(const char* s) {
	if (!s || !*s) return false;

    for (const char* p = s; *p; p++) {
        if (!c_is_alphanum(*p)) return false;
    }
    return true;
}

__IFN bool is_float(const char* s) {
    if (!s || !*s) return false;

    bool has_digit = false;
    bool has_dot = false;

    if (*s == '+' || *s == '-') s++;

    while (*s) {
        if (c_is_digit(*s)) {
            has_digit = true;
        } else if (*s == '.' && !has_dot) {
            has_dot = true;
        } else {
            return false;
        }
        s++;
    }

    return has_digit;
}

__IFN bool to_lower(char* s){
	if (!s || !*s) return false;

	for (char* p = s; *p; p++) {
		char c = *p;
        *p = c_to_lower(c);
    }
	return true;
}

__IFN bool to_upper(char* s){
	if (!s || !*s) return false;

	for (char* p = s; *p; p++) {
		char c = *p;
        *p = c_to_upper(c);
    }
	return true;
}

__IFN timestamp_t time_unix(void) {
	#if __POS__ == __POS_windows__
		SYSTEMTIME t;
		FILETIME ft;

		GetSystemTime(&t);
		SystemTimeToFileTime(&t, &ft);

		ULARGE_INTEGER ticks;
    	ticks.LowPart = ft.dwLowDateTime;
    	ticks.HighPart = ft.dwHighDateTime;

		return (timestamp_t)((ticks.QuadPart / 10000000ULL) - TIME_UNIX_EPOCH);
	#elif __POS__ == __POS_linux__
		struct timespec {
         	long int tv_sec;// seconds
            long tv_nsec; // nanoseconds
        };

		struct timespec ts;

		#if __PARCH__ == __PARCH_x86_64__
            if (__plib_syscall(228, 0LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_x86__
            if (__plib_syscall(265, 0LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm32__
            if (__plib_syscall(263, 0LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm64__
            if (__plib_syscall(113, 0LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
		#else
			#error Unsupported architecture
        #endif

		return (timestamp_t)ts.tv_sec;
	#else
		if (!__plib_environment.get_timestamp) return (timestamp_t)0;
		return __plib_environment.get_timestamp();
	#endif
}

__IFN nstime_t time_ns(void) {
	#if __POS__ == __POS_windows__
		LARGE_INTEGER t;
		LARGE_INTEGER f;
		if (!QueryPerformanceCounter(&t)) return 0;
		if (!QueryPerformanceFrequency(&f)) return 0;

		u64 ticks = (u64)t.QuadPart;
    	u64 freq = (u64)f.QuadPart;
		u64 seconds = ticks / freq;
    	u64 remainder = ticks % freq;

		return (nstime_t)((seconds * 1000000000ULL) + ((remainder * 1000000000ULL) / freq));
	#elif __POS__ == __POS_linux__
		struct timespec {
         	long int tv_sec;// seconds
            long tv_nsec; // nanoseconds
        };

		struct timespec ts = {0};
		#if __PARCH__ == __PARCH_x86_64__
            if (__plib_syscall(228, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_x86__
            if (__plib_syscall(265, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm32__
            if (__plib_syscall(263, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm64__
            if (__plib_syscall(113, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
		#else
			#error Unsupported architecture
        #endif

		return (nstime_t)((ts.tv_sec * 1000000000LL) + ts.tv_nsec);
	#else
		if (!__plib_environment.get_time_ns) return (nstime_t)0;
		return __plib_environment.get_time_ns();
	#endif
}

__IFN ustime_t time_us(void) {
	return (ustime_t)(time_ns() / 1000);
}

__IFN mstime_t time_ms(void) {
	return (mstime_t)(time_ns() / 1000000);
}

__IFN stime_t time_s(void) {
	#if __POS__ == __POS_windows__
		LARGE_INTEGER t;
		LARGE_INTEGER f;
		if (!QueryPerformanceCounter(&t)) return 0;
		if (!QueryPerformanceFrequency(&f)) return 0;

		return (stime_t)(t.QuadPart / f.QuadPart);
	#elif __POS__ == __POS_linux__
		struct timespec {
         	long int tv_sec;// seconds
            long tv_nsec; // nanoseconds
        };

		struct timespec ts = {0};
		#if __PARCH__ == __PARCH_x86_64__
            if (__plib_syscall(228, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_x86__
            if (__plib_syscall(265, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm32__
            if (__plib_syscall(263, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
        #elif __PARCH__ == __PARCH_arm64__
            if (__plib_syscall(113, 1LL, (llong_t)(uptr_t)&ts, 0, 0, 0, 0) < 0) return 0;
		#else
			#error Unsupported architecture
        #endif

		return (stime_t)ts.tv_sec;
	#else
		if (!__plib_environment.get_time_s) return (stime_t)0;
		return __plib_environment.get_time_s();
	#endif
}

__IFN i64 append_i64(i64 a, i64 b) {
    if (b == 0) return a * 10;

    i64 tmp = b;
    i64 mult = 1;

    while (tmp > 0) {
        mult *= 10;
        tmp /= 10;
    }

    return a * mult + b;
}

__IFN bool aexitf(void (*func)(void)) {
    if (!func) return false;

    struct PEHdlr* new_handler = (struct PEHdlr*)exalloc(sizeof(struct PEHdlr), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
    if (!new_handler) return false;

	new_handler->use_xfunc = false;
    new_handler->func = func;
    new_handler->next = __plib_exit_handlers;
    __plib_exit_handlers = new_handler;

    return true;
}

__IFN bool aexitxf(void (*func)(void* user_data), void* user_data) {
    if (!func) return false;

    struct PEHdlr* new_handler = (struct PEHdlr*)exalloc(sizeof(struct PEHdlr), ALLOC_MEMTYPE_READ | ALLOC_MEMTYPE_WRITE, PNULL, false);
    if (!new_handler) return false;

	new_handler->use_xfunc = true;
    new_handler->xfunc = func;
	new_handler->xfunc_user_data = user_data;
    new_handler->next = __plib_exit_handlers;
    __plib_exit_handlers = new_handler;

    return true;
}

__IFN __attribute__((noreturn)) void exit(int status) {
    // Cleanup
    // Exit Functions
    struct PEHdlr* curef = __plib_exit_handlers;
    while (curef) {
        if (curef->use_xfunc) curef->xfunc(curef->xfunc_user_data);
		else curef->func();

        curef = curef->next;
    }

    __plib_deinitialize(); // Deinitializes everything!

    #if __POS__ == __POS_linux__
        // Calls exit_group
        #if __PARCH__ == __PARCH_x86_64__
            __plib_syscall(231, (llong_t)status, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_x86__
            __plib_syscall(252, (llong_t)status, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_arm32__
            __plib_syscall(248, (llong_t)status, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_arm64__
            __plib_syscall(94, (llong_t)status, 0, 0, 0, 0, 0);
		#else
			#error Unsupported architecture
        #endif
    #elif __POS__ == __POS_windows__
        ExitProcess((unsigned int)status);
	#else
		if (!__plib_environment.exit) __builtin_trap();
		__plib_environment.exit(status);
    #endif

	__builtin_trap();
    __builtin_unreachable();
}

__IFN __attribute__((noreturn)) void abort(void) {
    #if __POS__ == __POS_linux__
        // Calls exit_group with status 134 (128 + SIGABRT)
        #if __PARCH__ == __PARCH_x86_64__
            __plib_syscall(231, 134, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_x86__
            __plib_syscall(252, 134, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_arm32__
            __plib_syscall(248, 134, 0, 0, 0, 0, 0);
        #elif __PARCH__ == __PARCH_arm64__
            __plib_syscall(94, 134, 0, 0, 0, 0, 0);
		#else
			#error Unsupported architecture
        #endif
    #elif __POS__ == __POS_windows__
        TerminateProcess(GetCurrentProcess(), 6);
	#else
		if (!__plib_environment.abort) __builtin_trap();
		__plib_environment.abort();
    #endif

	__builtin_trap();
    __builtin_unreachable();
}
