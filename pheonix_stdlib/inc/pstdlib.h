/*
Pheonix Standard Library

NOTES:
    its recommended to compile without normal STDLIB to force Pheonix Stdlib, as well as the Pheonix Startup Runtime (PSRT) so specific functios like retenv or assignenv work.
*/

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

// Macros

#if defined(NULL)
#else
    #define NULL ((void*)0) // NULL
#endif

/*
Pheonix Style Null -
```c
void*(0)
```

May need casting like for preventing warnings -
```c
char* str = (char*)PNULL;
```
*/
#define PNULL ((void*)0)

// Supported Architectures
#define __PARCH_unknown__ 0
#define __PARCH_x86_64__ 1
#define __PARCH_x86__ 2
#define __PARCH_arm64__ 3
#define __PARCH_arm32__ 4

#if defined(__x86_64__) || defined(_M_X64)
    #define __PARCH__ __PARCH_x86_64__
#elif defined(__i386__) || defined(_M_IX86)
    #define __PARCH__ __PARCH_x86__
#elif defined(__aarch64__)
    #define __PARCH__ __PARCH_arm64__
#elif defined(__arm__)
    #define __PARCH__ __PARCH_arm32__
#else
    #define __PARCH__ __PARCH_unknown__
	#define __FREESTANDING 1

	#warning "Unsupported Architecture, enabling FREESTANDING mode"
#endif

// Supported Operating-Systems
#define __POS_unknown__ 0
#define __POS_windows__ 1
#define __POS_linux__ 2

#if defined(_WIN32)
	#define __POS__ __POS_windows__
#elif defined(__linux__)
	#define __POS__ __POS_linux__
#else
	#define __POS__ __POS_unknown__
	#define __FREESTANDING 1
	#warning "Unsupported Operating-System, enabling FREESTANDING mode"
#endif

// Bool
#if __STDC_VERSION__ >= 199901L
    #include <stdbool.h> // Better and safer
#elif defined(__cplusplus) // Already keywords
#else
    #if defined(bool)
        #if defined(true)
        #else
            #define true((bool)1)
        #endif
        #if defined(false)
        #else
            #define false ((bool)0)
        #endif
    #else
        typedef char bool; // Bool (0 = False, 1 = True)
        #if defined(true)
        #else
            #define true ((bool)1)
        #endif
        #if defined(false)
        #else
            #define false ((bool)0)
        #endif
    #endif
#endif

// Limits
#define INT64_MAX 0x7FFFFFFFFFFFFFFFLL
#define INT64_MIN (-0x7FFFFFFFFFFFFFFFLL - 1LL)
#define INT32_MAX 0x7FFFFFFF
#define INT32_MIN (-0x7FFFFFFF - 1)
#define INT16_MAX 0x7FFF
#define INT16_MIN (-0x7FFF - 1)
#define INT8_MAX 0x7F
#define INT8_MIN (-0x7F - 1)

#define INT_MAX INT32_MAX
#define INT_MIN INT32_MIN

#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL
#define UINT64_MIN 0ULL
#define UINT32_MAX 0xFFFFFFFFU
#define UINT32_MIN 0U
#define UINT16_MAX 0xFFFFU
#define UINT16_MIN 0U
#define UINT8_MAX 0xFFU
#define UINT8_MIN 0U

#define UINT_MAX UINT32_MAX
#define UINT_MIN UINT32_MIN

// Typedefs
typedef char byte_t; // Byte
typedef long long_t; // Long
typedef long long llong_t; // Long Long

typedef unsigned char ubyte_t; // Unsigned Byte
typedef unsigned char uchar_t; // Unsigned Character
typedef unsigned int uint_t; // Unsigned Integer
typedef unsigned short ushort_t; // Unsigned Short
typedef unsigned long ulong_t; // Unsigned Long
typedef unsigned long long ullong_t; // Unsigned Long Long

typedef signed char s8; // Signed 8-bit
typedef signed short s16; // Signed 16-bit
typedef signed int s32; // Signed 32-bit
#if defined(__SIZEOF_LONG__) && __SIZEOF_LONG__ == 8
    typedef signed long s64; // Signed 64-bit
#else
    typedef signed long long s64; // Signed 64-bit
#endif

typedef s8 i8; // Signed 8-bit
typedef s16 i16; // Signed 16-bit
typedef s32 i32; // Signed 32-bit
typedef s64 i64; // Signed 64-bit

typedef unsigned char u8; // Unsigned 8-bit
typedef unsigned short u16; // Unsigned 16-bit
typedef unsigned int u32; // Unsigned 32-bit
#if defined(__SIZEOF_LONG__) && __SIZEOF_LONG__ == 8
    typedef unsigned long u64; // Unsigned 64-bit
#else
    typedef unsigned long long u64; // Unsigned 64-bit
#endif

typedef unsigned int uint; // Unsigned int

#if defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ == 8
	// 64-bit
    typedef u64 uptr_t; // Unsigned Pointer
    typedef i64 ptr_t; // Signed Pointer
    typedef u64 usize_t; // Unsigned Size
    typedef i64 psize_t; // Signed Size
    
    #define UPTR_MAX UINT64_MAX
    #define USIZE_MAX UINT64_MAX
    
    #define PTR_MAX INT64_MAX
    #define PTR_MIN INT64_MIN
    #define PSIZE_MAX INT64_MAX
    #define PSIZE_MIN INT64_MIN
#else
	// 32-bit
    typedef u32 uptr_t; // Unsigned Pointer
    typedef i32 ptr_t; // Signed Pointer
    typedef u32 usize_t; // Unsigned Size
    typedef i32 psize_t; // Signed Size
    
    #define UPTR_MAX UINT32_MAX
    #define USIZE_MAX UINT32_MAX
    
    #define PTR_MAX INT32_MAX
    #define PTR_MIN INT32_MIN
    #define PSIZE_MAX INT32_MAX
    #define PSIZE_MIN INT32_MIN
#endif

typedef i64 len_t; // Signed Length
typedef u64 ulen_t; // Unsigned Length
typedef u64 upos_t; // Unsigned Position

typedef ubyte_t* uoff_t; // Unsigned Byte Pointer
typedef byte_t* poff_t; // Byte Pointer

typedef ubyte_t flag_t; // 1 = True / 0 = False (Just an example can be used for any type of flag)

typedef u64 timestamp_t; // UNIX Timestamp
typedef u64 stime_t; // Low-Resolution Time (in seconds)
typedef u64 mstime_t; // Medium-Resolution Time (in milliseconds)
typedef u64 ustime_t; // High-Resolution Time (in microseconds)
typedef u64 nstime_t; // Ultra-Resolution Time (in nanoseconds)

// Enums

/*
PStreamFlags: Pheonix Stream Flags
Provides the Flags for PStream
*/
typedef enum {
	PSTREAM_FLAG_NONE = 0, // None
    PSTREAM_FLAG_READ = (1 << 0), // Read
    PSTREAM_FLAG_WRITE = (1 << 1), // Write
    PSTREAM_FLAG_EXEC = (1 << 2), // Execute (Disallowed in streams of type: String)
    PSTREAM_FLAG_APPEND = (1 << 3), // Append (Disallowed in streams of type: String)
    PSTREAM_FLAG_EOF = (1 << 4), // End Of File (Disallowed in streams of type: String)
    PSTREAM_FLAG_ERR = (1 << 5), // Error (Disallowed in streams of type: String)
    PSTREAM_FLAG_BINARY = (1 << 6), // Binary (Disallowed in streams of type: String)
} PStreamFlags;

/*
PStreamType: Pheonix Stream Type
Provides the types for PStream
*/
typedef enum {
	PSTREAM_TYPE_UNKNOWN = 0, // Unknown type; usually error
	PSTREAM_TYPE_FILE, // File
	PSTREAM_TYPE_DIR, // Directory
	PSTREAM_TYPE_STRING, // String (yes, strings)
} PStreamType;

/*
PAllocMemoryTypes: Pheonix Allocation Memory Types
Provides various memory permissions/types for 'exalloc' function
*/
typedef enum {
	ALLOC_MEMTYPE_NONE = 1 << 0, // Memory Type: None (Will be not accessed)
	ALLOC_MEMTYPE_EXEC = 1 << 1, // Memory Type: Executable
	ALLOC_MEMTYPE_READ = 1 << 2, // Memory Type: Read
	ALLOC_MEMTYPE_WRITE = 1 << 3, // Memory Type: Write
} PAllocMemoryTypes;

// Structures

/*
PStream: Pheonix Stream.

Provides a unified interface for reading, writing, and seeking
across various data sources such as files, memory buffers, or network streams.
*/
typedef struct {
    ptr_t handle; // Internal Stream Handle
	
    len_t filepos; // Current File Position
	len_t sfilepos; // Current System File Position (Changed via system calls only)
    
	ulen_t spos; // Starting position in file - of the internal buffer
	ulen_t len; // Length of the internal buffer
	ulen_t cap; // Capacity of inernal buffer
    
	PStreamFlags flags; // Flags
	PStreamType type; // Type of stream

    u8* buf; // Internal buffer
    int md_err; // Meta Data: Stores Last Error
} PStream;

// Functions
#if __POS__ == __POS_windows__
    #if defined(__IPSTDLIB_BUILD)
        #define __IFN __declspec(dllexport) // Internal Function
    #else
        #define __IFN __declspec(dllimport) // Internal Function
    #endif
#else
    #define __IFN // Internal Function
#endif

// Quick Maths
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))

#if defined(__FREESTANDING)
	#if defined(__POS__)
		#undef __POS__
	#endif
	#define __POS__ __POS_unknown__

typedef struct {
	timestamp_t creation_time; // The time of creation of the file
	timestamp_t modified_time; // The time of modification of the file
	timestamp_t last_access_time; // The time of the last access of the file

	ulen_t file_size; // The size of the file in bytes
} PEnvironment_FileMD;

typedef struct {
	void* (*allocate_memory)(usize_t size, PAllocMemoryTypes type); // Should return `size` bytes of allocated memory which follows the `type` bitmask. NULL on error
	void (*deallocate_memory)(void* ptr); // Should deallocate memory corrosponding to `ptr` argument

	timestamp_t (*get_timestamp)(void); // Should return UNIX-Compatible timestamp
	nstime_t (*get_time_ns)(void); // Should return Monotick time in nano-seconds
	stime_t (*get_time_s)(void); // Should return Monotick time in seconds

	int (*get_stdout_fd)(void); // Should return the file descriptor of `stdout`
	int (*get_stdin_fd)(void); // Should return the file descriptor of `stdin`
	int (*get_stderr_fd)(void); // Should return the file descriptor of `stderr`

	PEnvironment_FileMD* (*get_filemd_onpath)(const char* path); // Should return a `PEnvironment_FileMD` structure whose values are filled based on the file path. NULL on error
	PEnvironment_FileMD* (*get_filemd)(int fd); // Should return a `PEnvironment_FileMD` structure whose values are filled based on the file descriptor. NULL on error
	int (*open_directory)(const char* path); // Should return a file descriptor of a directory based on the path and flags (PStreamFlags bitmask). Negative value on error
	int (*open_file)(const char* path, PStreamFlags flags); // Should return a file descriptor of a file based on the path and flags (PStreamFlags bitmask). Negative value on error
	int (*close_fd)(int fd); // Should close a file/directory based on the file descriptor. Positive value on success, negative value on error
	int (*seek_file)(ulen_t off, int origin); // Should seek `off` bytes (based on `origin` which can be SEEK_SET,SEEK_CUR,SEEK_END) into a file based on the file descriptor. Negative value on error
	usize_t (*read_file)(usize_t size, void* buf, int fd); // Should read `size` bytes of data from a file based on the file descriptor  into `buf`, it should also return the bytes read
	usize_t (*write_file)(usize_t size, const void* buf, int fd); // Should write `size` bytes of data from `buf` to a file based on the file descriptor, it should also return the bytes written

	void (*exit)(int status); // Should exit the process with `status`, and terminate it normally. THIS FUNCTION SHOULD NEVER RETURN
	void (*abort)(void); // Should abort the process, and terminate it as a failure. THIS FUNCTION SHOULD NEVER RETURN
} PEnvironment;

/*
Set/Update the Environment of PStdlib
This allows one to use non-freestanding Pstdlib functions in freestanding environment
*/
__IFN void __plib_set_environment(PEnvironment env);

/*
Get the Environment of PStdlib
Returns the current active freestanding Pstdlib environment
*/
__IFN PEnvironment __plib_get_environment(void);

#endif

/*
Do a System Call

Needs Arguments based on OS, all of size llong_t, if the Machine doesn't support
64-bit then the values will be truncated to fit

NOTE: Doesn't Support Windows as windows itself prefers using NTDLL
*/
__IFN llong_t __plib_syscall(int id, ...);

/*
Reset Environment Variables -
Do not use, only to be used by PSRT (Pheonix Startup Runtime) or `__plib_initialize`
*/
__IFN void __plib_reset_env(char** envp, usize_t envp_count);

/*
Process Wide PStdlib Initializer -
Use it (in the very start) only if the process is not compiled with PSRT (Pheonix Startup Runtime) or PStdlib is compiled as freestanding
*/
__IFN void __plib_initialize(char** argc, usize_t argv, char** envp, usize_t envp_count);

/*
Process Wide PStdlib Deinitializer -
Use it (in the very end) only if the process is not compiled with PSRT (Pheonix Startup Runtime) and the pstdlib's `exit` function is not called
*/
__IFN void __plib_deinitialize(void);

/* Copy Buffer -
Copy Memory from one place to another with specified size
*/
__IFN bool copybuf(void* restrict dest, const void* restrict source, usize_t size);

/* Fill Buffer -
Fills Memory of specified size with the specified value
*/
__IFN bool fillbuf(void* buf, byte_t value, usize_t size);

/* Move Buffer -
Move Memory of specified size from one place to another
*/
__IFN bool movebuf(void* dest, const void* source, usize_t size); 

/* Compare Buffer -
Compare two blocks of Memory of the specified size, and returns the byte difference of the first differing byte, and smallest int value incase of error
*/
__IFN int cmpbuf(const void* a, const void* b, usize_t size);

/* Find Byte -
Finds the specified byte in a block of Memory of the specified size, returns the
location.
*/
__IFN uoff_t findbyte(const void* search_area, byte_t byte, usize_t size);

/*
Link Alloc :
Link two allocations together

NOTE: Even if `ptr` is not a Root-Allocation then it WILL link the the entire allocation INCULDING the Root-Allocation. If you want to only link from that node, first unlink the node from its previous chain.
NOTE: `link` argument allows you to connect `ptr` to the `link` allocation's linking chain. (In simple words, `link` acts as a way to describe "parent allocation")
NOTE: This function is guarenteed to work (based on logic), because upon any failure/corruption the function will abort

The allocations are connected in the following manner :
`link <-> [previous links if present] <-> ptr`
*/
__IFN void linkalloc(void* ptr, void* link);

/*
Un-Link Alloc :
Unlinks an allocation along with its chain from its parent chain

NOTE: This function is guarenteed to work (based on logic), because upon any failure/corruption the function will abort

The chain is unlinked in the following manner :
`link <-> [previous links if present] </> ptr <-> [next links if present]`
Unlinking happens at `</>`
*/
__IFN void unlinkalloc(void* ptr);

/*
Extended Memory Alloc :
Allocate Memory on the Heap, Can provide types of memory, such as Exec

NOTE: `type` argument is a bitmask of PAllocMemoryTypes
NOTE: `link` argument allows you to connect the current allocation if allocated to the `link` allocation's linking chain. (In simple words, `link` acts as a way to describe "parent allocation")
Incase of linking, the allocations are connected in the following manner :
`link <-> [previous links if present] <-> allocation (return value)`

NOTE: `auto_free` argument makes the allocation automatically deallocated upon exit if not already deallocated
*/
__IFN void* exalloc(usize_t size, PAllocMemoryTypes type, void* link, bool auto_free);

/*
Memory Alloc -
Allocate Memory on the heap with type Read/Write
*/
__IFN void* alloc(usize_t size);

/* De Alloc -
Deallocate the heap Allocated Memory
If the allocation contains a linking chain, it will also deallocate the linked allocations within the chain
*/
__IFN void dealloc(void* ptr);

/*
Zeroed Memory Allocation -
Allocate Zeroed Memory on the heap with type Read/Write
*/
__IFN void* zalloc(usize_t size);

/*
Re Memory Allocation -
Reallocate Memory on the heap with type Read/Write
*/
__IFN void* ralloc(void* ptr, usize_t size);

/*
Zeroed Re Memory Allocation -
Reallocate Zeroed Memory on the heap with type Read/Write
*/
__IFN void* rzalloc(void* ptr, usize_t size);

/*
Is Allocated -
Returns true if `ptr` is allocated, else false

NOTE: This function will NOT work for any pointer allocated from non-pstdlib allocators or `exalloc` function (if its auto-free is not enabled)
*/
__IFN bool isallocated(void* ptr);

/*
Align Pointer: Aligns a pointer 
*/
__IFN void* alignptr(void* ptr, usize_t alignment);

/*
Align Buffer: Aligns a buffer and returns a pointer to the aligned memory
*/
__IFN void* alignbuf(void* buf, usize_t alignment);

/*
Is Aligned: Checks if a pointer is already aligned to the given boundry
*/
__IFN bool isaligned(void* ptr, usize_t alignment);

/*
Align Up: Aligns a value up to the nearest multiple of alignment
*/
__IFN usize_t alignup(usize_t val, usize_t alignment);

/*
Align Down: Aligns a value down to the nearest multiple of the alignment
*/
__IFN usize_t aligndown(usize_t val, usize_t alignment);

/*
String Length -
Returns the length of a string (char*)
*/
__IFN usize_t strlen(const char* str);

/*
String Copy -
Copy a string from one place to another
*/
__IFN bool strcopy(char* dest, const char* src);

/*
String Size Copy -
Copy a string of the specified size from one place to another
*/
__IFN bool strscopy(char* dest, const char* src, usize_t size);

/*
String Compare -
Compare a string with another string

Returns the byte difference of the first differing byte
*/
__IFN int strcmp(const char* a, const char* b);

/*
String Size Compare -
Compare specified bytes of a string with another string

Returns the byte difference of the first differing byte
*/
__IFN int strscmp(const char* a, const char* b, usize_t size);

/*
String Find Character  -
Find the specified occurrence of the provided character and return the part of the string with that character and after it

Special Values for `occurrence`:
	0: The first occurrence
	<0: The last occurrence
*/
__IFN const char* strfindc(const char* str, char c, psize_t occurrence);

/*
String Find Sub-String  -
Find the specified occurrence of the provided sub-string and return the part of the string with that sub-string's first character and after it

Special Values for `occurrence`:
	0: The first occurrence
	<0: The last occurrence
*/
__IFN const char* strfindstr(const char* str, const char* substr, psize_t occurrence);

/*
String Split -
Splits a string by the specified character (doesn't include the character itself), and returns an allocated array of `char*`, while also writing the length of the array into `out_count`.

NOTES: 
	1. The value of `c` cannot be 0.
	2. `out_count` must be present and valid
	3. Ensure to use `dealloc` to free the returned array once use is complete
*/
__IFN char** strsplit(usize_t* out_count, const char* str, char c);

/*
String Concatenate -
Appends the `src` string to `dest` string.
NOTE: `dest` string must be large enough to hold both `src` and `dest`
*/
__IFN bool strconcat(char* dest, const char* src);

/*
String Size Concatenate -
Appends `size` characters of `src` string to `dest` string.
NOTE: `dest` string must be large enough to hold both `size` characters of `src` and `dest`
*/
__IFN bool strsconcat(char* dest, const char* src, usize_t size);

/*
Retrieve Environment -
Retrieve and returns an environment variable
*/
__IFN char* retenv(const char* name);

/*
Assign Environment -
Assigns and returns an environment variable
*/
__IFN bool assignenv(const char* name, const char* val, bool overwrite);

/*
i64_to_str: Int 64 to String

Convert an integer of size 8 bytes or 64 bits to string
*/
__IFN char* i64_to_str(i64 v, char* buf, int base);

/*
int_to_str: Int to String

Convert an integer of size 4 bytes or 32 bits to string
*/
#define int_to_str(v, buf, base) i64_to_str((int)(v), (buf), (base))

/*
i32_to_str: Int 32 to String

Convert an integer of size 4 bytes or 32 bits to string
*/
#define i32_to_str(v, buf, base) i64_to_str((i32)(v), (buf), (base))

/*
i16_to_str: Int 16 to String

Convert an integer of size 2 bytes or 16 bits to string
*/
#define i16_to_str(v, buf, base) i64_to_str((i16)(v), (buf), (base))

/*
i8_to_str: Int 8 to String

Convert an integer of size 1 bytes or 8 bits to string
*/
#define i8_to_str(v, buf, base) i64_to_str((i8)(v), (buf), (base))

/*
u64_to_str: Unsigned Int 64 to String

Convert an unsigned integer of size 8 bytes or 64 bits to string
*/
__IFN char* u64_to_str(u64 v, char* buf, int base);

/*
uint_to_str: Unsigned Int to String

Convert an unsigned integer of size 4 bytes or 32 bits to string
*/
#define uint_to_str(v, buf, base) u64_to_str((uint)(v), (buf), (base))

/*
u32_to_str: Unsigned Int 32 to String

Convert an unsigned integer of size 4 bytes or 32 bits to string
*/
#define u32_to_str(v, buf, base) u64_to_str((u32)(v), (buf), (base))

/*
u16_to_str: Unsigned Int 16 to String

Convert an unsigned integer of size 2 bytes or 16 bits to string
*/
#define u16_to_str(v, buf, base) u64_to_str((u16)(v), (buf), (base))

/*
u8_to_str: Unsigned Int 8 to String

Convert an unsigned integer of size 1 bytes or 8 bits to string
*/
#define u8_to_str(v, buf, base) u64_to_str((u8)(v), (buf), (base))

/*
double_to_str: double to String

Convert a double to string
*/
__IFN char* double_to_str(double v, char* buf, int precision);

/*
float_to_str: float to String

Convert a float to string
*/
#define float_to_str(v, buf, precision) double_to_str((float)(v), (buf), (precision))

/*
Character to Digit
Converts Characters to digits
*/
__IFN int char_to_digit(char c);

/*
str_to_i64: String to Int 64

Convert a string to an integer of size 8 bytes or 64 bits
*/
__IFN i64 str_to_i64(const char* str, char** endptr, int base);

/*
str_to_int: String to Int

Convert a string to an integer of size 4 bytes or 32 bits
*/
#define str_to_int(str, endptr, base) (int)str_to_i64((str), (endptr), (base))

/*
str_to_i32: String to Int 32

Convert a string to an integer of size 4 bytes or 32 bits
*/
#define str_to_i32(str, endptr, base) (i32)str_to_i64((str), (endptr), (base))

/*
str_to_i16: String to Int 16

Convert a string to an integer of size 2 bytes or 16 bits
*/
#define str_to_i16(str, endptr, base) (i16)str_to_i64((str), (endptr), (base))

/*
str_to_i8: String to Int 8

Convert a string to an integer of size 1 bytes or 8 bits
*/
#define str_to_i8(str, endptr, base) (i8)str_to_i64((str), (endptr), (base))

/*
str_to_u64: String to Unsigned Int 64

Convert a string to an unsigned integer of size 8 bytes or 64 bits
*/
__IFN u64 str_to_u64(const char* str, char** endptr, int base);

/*
str_to_uint: String to Unsigned Int

Convert a string to an unsigned integer of size 4 bytes or 32 bits
*/
#define str_to_uint(str, endptr, base) (uint)str_to_u64((str), (endptr), (base))

/*
str_to_u32: String to Unsigned Int 32

Convert a string to an unsigned integer of size 4 bytes or 32 bits
*/
#define str_to_u32(str, endptr, base) (u32)str_to_u64((str), (endptr), (base))

/*
str_to_u16: String to Unsigned Int 16

Convert a string to an unsigned integer of size 2 bytes or 16 bits
*/
#define str_to_u16(str, endptr, base) (u16)str_to_u64((str), (endptr), (base))

/*
str_to_u8: String to Unsigned Int 8

Convert a string to an unsigned integer of size 1 bytes or 8 bits
*/
#define str_to_u8(str, endptr, base) (u8)str_to_u64((str), (endptr), (base))

/*
str_to_double: String to double

Convert a string to an double
*/
__IFN double str_to_double(const char* str, char** endptr);

/*
str_to_float: String to float

Convert a string to an float
*/
#define str_to_float(str, endptr) (float)str_to_double((str), (endptr))

/*
c_is_space: Character is Whitespace
Returns true if character is a whitespace character else false
*/
__IFN bool c_is_space(char c);

/*
c_is_alpha: Character is Alphabetical
Returns true if character is Alphabetical else false
*/
__IFN bool c_is_alpha(char c);

/*
c_is_digit: Character is Numeric
Returns true if character is a representation of a digit else false
*/
__IFN bool c_is_digit(char c);

/*
c_is_alphanum: Character is Alphanumeric
Returns true if character is Alphanumeric else false
*/
__IFN bool c_is_alphanum(char c);

/*
c_to_lower: Character to Lower-Case
Converts any ASCII character to its lower case representation (if present) and returns it, if it couldn't do it, it returns the same character.
*/
__IFN char c_to_lower(char c);

/*
c_to_upper: Character to Upper-Case
Converts any ASCII character to its upper case representation (if present) and returns it, if it couldn't do it, it returns the same character.
*/
__IFN char c_to_upper(char c);

/*
is_space: String is Whitespace
Returns true if string is just whitespace else false
*/
__IFN bool is_space(const char* s);

/*
is_alpha: String is Alphabetical
Returns true if string is Alphabetical else false
*/
__IFN bool is_alpha(const char* s);

/*
is_digit: String is Numeric
Returns true if string is a representation of a number else false
*/
__IFN bool is_digit(const char* s);

/*
is_alphanum: String is Alphanumeric
Returns true if string is Alphanumeric else false
*/
__IFN bool is_alphanum(const char* s);

/*
is_float: String is float
Returns true if string is a representation of float else false
*/
__IFN bool is_float(const char* s);

/*
to_lower: String to Lower-Case
Converts any ASCII String to its lower case representation by overwriting its characters and returns true, if it couldn't do it, it returns false
*/
__IFN bool to_lower(char* s);

/*
to_upper: String to Upper-Case
Converts any ASCII String to its upper case representation by overwriting its characters and returns true, if it couldn't do it, it returns false
*/
__IFN bool to_upper(char* s);

/*
Append Int 64
Decimal Concatinates the 2 specified arguments, and returns them.
*/
__IFN i64 append_i64(i64 a, i64 b);

/*
Append Int
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_int(a, b) (int)append_i64((i64)((int)(a)), (i64)((int)(b)))

/*
Append Int 32
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_i32(a, b) (i32)append_i64((i64)((i32)(a)), (i64)((i32)(b)))

/*
Append Int 16
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_i16(a, b) (i16)append_i64((i64)((i16)(a)), (i64)((i16)(b)))

/*
Append Int 8
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_i8(a, b) (i8)append_i64((i64)((i8)(a)), (i64)((i8)(b)))

/*
Append Unsigned Int 64
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_u64(a, b) (u64)append_i64((i64)((u64)(a)), (i64)((u64)(b)))

/*
Append Unsigned Int
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_uint(a, b) (uint)append_i64((i64)((uint)(a)), (i64)((uint)(b)))

/*
Append Unsigned Int 32
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_u32(a, b) (u32)append_i64((i64)((u32)(a)), (i64)((u32)(b)))

/*
Append Unsigned Int 16
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_u16(a, b) (u16)append_i64((i64)((u16)(a)), (i64)((u16)(b)))

/*
Append Unsigned Int 8
Decimal Concatinates the 2 specified arguments, and returns them.
*/
#define append_u8(a, b) (u8)append_i64((i64)((u8)(a)), (i64)((u8)(b)))

#define TIME_UNIX_EPOCH 11644473600ULL // UNIX Epoch Time

/*
Returns the current time in the form of a unix timestamp
*/
__IFN timestamp_t time_unix(void);

/*
Returns the system uptime, in nanoseconds
*/
__IFN nstime_t time_ns(void);

/*
Returns the system uptime, in microseconds
*/
__IFN ustime_t time_us(void);

/*
Returns the system uptime, in milliseconds
*/
__IFN mstime_t time_ms(void);

/*
Returns the system uptime, in seconds
*/
__IFN stime_t time_s(void);

/*
Append Exit Function -
Add a new entry to a list of functions that is executed upon exit (not abort)

NOTE: These functions are executed from last appended to first appended (`aexitxf` included)
*/
__IFN bool aexitf(void (*func)(void));

/*
Append Exit Extended Function -
Add a new extended entry to a list of functions that is executed upon exit (not abort)

NOTE: These functions are executed from last appended to first appended (`aexitf` included)
*/
__IFN bool aexitxf(void (*func)(void* user_data), void* user_data);

/*
Exit -
Exits the program gracefully, flushing everything properly
*/
__IFN __attribute__((noreturn)) void exit(int status);

/*
Abort -
Immedietly Terminates the program with a core dump
*/
__IFN __attribute__((noreturn)) void abort(void);

// Externals

/*
start_va: Start Variadic Arguments
Starts Variadic Arguments
*/
#define start_va __builtin_va_start
/*
va_arg: Variadic Argument
Returns the next Variadic Argument
*/
#define va_arg __builtin_va_arg
/*
end_va: End Variadic Arguments
Ends Variadic Arguments
*/
#define end_va __builtin_va_end
/*
va_list: Variadic Argument List
*/
#define va_list __builtin_va_list

#ifdef __cplusplus
}
#endif

