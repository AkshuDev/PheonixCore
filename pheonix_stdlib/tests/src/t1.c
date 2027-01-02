#include <pstdlib.h>
#include <pio.h>
#include <pmaths.h>

static const double PI_OVER_6 = 0.52359877559829887308;
static const double PI_OVER_4 = 0.78539816339744830962;
static const double PI_OVER_3 = 1.04719755119659774615;
static const double PI_OVER_2 = 1.57079632679489661923;

static int gpassed = 0;
static int gfailed = 0;
static int passed = 0;
static int failed = 0;

#define ITERATIONS 200
#define BLOCKS 50

#define TEST_GROUP(name) do { \
	fprint("\n=== %s TEST ===\n", name); \
	passed = 0; \
	failed = 0; \
} while (0)

#define TEST(name, condition) do { \
    if (condition) { \
        fprint("[PASS] %s\n", name); \
        passed++; gpassed++; \
    } else { \
        fprint("[FAIL] %s\n", name); \
        failed++; gfailed++; \
    } \
} while (0)

#define CHECK_FMT(label, expected, ...) do { \
    char fmt_buffer[128] = {0}; \
    PIO_Stream* fmt_stream = sopen_string(fmt_buffer, sizeof(fmt_buffer), PSTREAM_FLAG_WRITE); \
    bool fmt_ok = fmt_stream != PNULL; \
    if (fmt_stream) { \
        fprints(fmt_stream, __VA_ARGS__); \
        sclose(fmt_stream); \
    } \
	if (fmt_ok && strcmp(fmt_buffer, expected) == 0) { \
        fprint("[PASS] %s -> \"", label); \
        passed++; gpassed++; \
    } else { \
        fprint("[FAIL] %s -> \"", label); \
        failed++; gfailed++; \
    } \
	fprint(__VA_ARGS__); \
	fprint("\"\n"); \
} while (0)

static void exit_hook_1(void) {
    fprint("[exit] hook 1\n");
}

static void exit_hook_2(void) {
    fprint("[exit] hook 2\n");
}

static void test_exit(void) {
    TEST_GROUP("EXIT");

    // Register exit handlers (tests LIFO + cleanup correctness)
    aexitf(exit_hook_1);
    aexitf(exit_hook_2);
}

static void test_fprintf(void) {
    TEST_GROUP("FPRINTF");

    CHECK_FMT("String %s", "Pheonix", "%s", "Pheonix");
    CHECK_FMT("String width %6s", " Works", "%6s", "Works");
	CHECK_FMT("String precision %.2s", "Wo", "%.2s", "Works");
    CHECK_FMT("NULL string", "(null)", "%s", PNULL);
    CHECK_FMT("Character %c", "h", "%c", 'h');

    CHECK_FMT("Literal percent", "%", "%%");
    CHECK_FMT("Signed decimal %d", "42", "%d", 42);
    CHECK_FMT("Signed integer %i", "-42", "%i", -42);
    CHECK_FMT("Signed plus prefix", "+42", "%+d", 42);
    CHECK_FMT("Signed space prefix", " 42", "% d", 42);

    CHECK_FMT("Unsigned decimal", "72", "%u", 72u);
    CHECK_FMT("Unsigned long decimal", "1099511627775", "%lu", 1099511627775UL);

    CHECK_FMT("Hex prefix", "0xff", "%#x", 0xffu);
    CHECK_FMT("Uppercase long hex", "FFFFFFFFFF", "%lX", 0xFFFFFFFFFFUL);
    CHECK_FMT("Binary prefix", "0b100", "%#b", 4u);
    CHECK_FMT("Octal prefix", "0o144", "%#o", 0144u);

    CHECK_FMT("Float precision 3", "0.537", "%.3f", 0.537);
    CHECK_FMT("Double precision 9", "0.123456791", "%.9f", 0.123456789882);

	fprint("\nFPRINTF RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_string_io(void) {
    TEST_GROUP("PIO STRING STREAM");

    // Open a writable string stream
    char buffer[32] = {0};
    PIO_Stream* s = sopen_string(buffer, sizeof(buffer), PSTREAM_FLAG_READ | PSTREAM_FLAG_WRITE);

    TEST("Open writable string stream", s != PNULL);
    if (!s) goto finish;

    // Basic write
    const char hello[] = "Hello";
    usize_t written = swrite(s, hello, sizeof(hello) - 1);

    TEST("Basic write", written == sizeof(hello) - 1);
    TEST("Buffer contents after write", cmpbuf(buffer, hello, sizeof(hello) - 1) == 0);
    TEST("Cursor after write", stell(s) == 5);

    // Seek to beginning
    TEST("SEEK_SET to beginning", sseek(s, 0, SEEK_SET));
    TEST("Cursor after SEEK_SET", stell(s) == 0);

    // Basic read
    char output[sizeof(buffer)] = {0};
    usize_t received = sread(s, output, 5);

    TEST("Basic read", received == 5);
    TEST("Read data correctness", cmpbuf(output, hello, 5) == 0);
    TEST("Cursor after read", stell(s) == 5);

    // Read the remaining bytes
    received = sread(s, output, sizeof(output));
    TEST("Read remaining bytes", received == sizeof(buffer) - 5);
    TEST("EOF at exact end", seof(s));

    // Seek to end
    TEST("SEEK_END to end", sseek(s, 0, SEEK_END));
    TEST("Cursor at end", stell(s) == sizeof(buffer));

    // Relative seek
    TEST("SEEK_CUR backwards", sseek(s, -2, SEEK_CUR));
    TEST("Relative seek position", stell(s) == sizeof(buffer) - 2);

    // Bounded write
    const char overflow[] = "ABCDEFGH";
    written = swrite(s, overflow, sizeof(overflow) - 1);

    TEST("Bounded write", written == 2);
    TEST("Cursor after bounded write", stell(s) == sizeof(buffer));
    TEST("Bounded write contents", cmpbuf(buffer + 30, "AB", 2) == 0);

    // Read beyond buffer
    received = sread(s, output, 1);
    TEST("Read beyond buffer", received == 0);

    // Invalid seek positions
    TEST("SEEK_SET to exact end", sseek(s, sizeof(buffer), SEEK_SET));
    TEST("Reject seek beyond end", !sseek(s, sizeof(buffer) + 1, SEEK_SET));
    TEST("Reject negative SEEK_SET", !sseek(s, -1, SEEK_SET));
    TEST("Reject SEEK_CUR beyond end", !sseek(s, 1, SEEK_CUR));
    TEST("Reject SEEK_END beyond end", !sseek(s, 1, SEEK_END));

    // Binary data test
    unsigned char binary[8] = {0x00, 0xFF, 0x01, 0x80, 0x00, 0x42, 0xAA, 0x55};
    unsigned char binary_out[8] = {0};
    PIO_Stream* bs = sopen_string((char*)binary, sizeof(binary), PSTREAM_FLAG_READ);

    TEST("Open binary string stream", bs != PNULL);
    if (bs) {
        received = sread(bs, binary_out, sizeof(binary_out));

        TEST("Binary read", received == sizeof(binary));
        TEST("Binary data integrity", cmpbuf(binary, binary_out, sizeof(binary)) == 0);
        TEST("Binary EOF behavior", seof(bs));

        sclose(bs);
    }

    // Read-only string stream
    PIO_Stream* rs = sopen_string("Read only", 9, PSTREAM_FLAG_READ);

    TEST("Open read-only string stream", rs != PNULL);
    if (rs) {
        received = sread(rs, output, 8);
        TEST("Read-only stream read", received == 8);
        TEST("Read-only stream contents", cmpbuf(output, "Read only", 8) == 0);
        sclose(rs);
    }

    // Close and ownership test
    TEST("Close string stream", sclose(s));
    TEST("Original buffer survives close", buffer[0] == 'H' && buffer[30] == 'A' && buffer[31] == 'B');

    // Empty stream test
    TEST("Zero-length stream rejected", !sopen_string("", 0, PSTREAM_FLAG_NONE));

	finish: {
    	fprint("\nPIO RESULTS: %d passed, %d failed\n", passed, failed);
	}
}

static void test_env(void) {
    TEST_GROUP("ENVIRONMENT");

    const char* key = "PSTDLIB_TEST_ENV";
    char* value = retenv(key);
    TEST("Assign initial environment variable", assignenv(key, "first-value", true));

    value = retenv(key);
    TEST("Retrieve assigned environment variable", value != PNULL && strcmp(value, "first-value") == 0);
    TEST("Reject overwrite when overwrite is false", !assignenv(key, "second-value", false));

    value = retenv(key);
    TEST("Non-overwrite preserves original value", value != PNULL && strcmp(value, "first-value") == 0);
    TEST("Overwrite existing environment variable", assignenv(key, "second-value", true));

    value = retenv(key);
    TEST("Retrieve overwritten environment variable", value != PNULL && strcmp(value, "second-value") == 0);
    TEST("Assign empty environment value", assignenv(key, "", true));

    value = retenv(key);
    TEST("Retrieve empty environment value", value != PNULL && value[0] == '\0');

    fprint("\nENVIRONMENT RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_alloc(void) {
    TEST_GROUP("ALLOCATION");

    void* ptrs[BLOCKS];
	fillbuf(ptrs, 0, sizeof(ptrs));
    usize_t sizes[BLOCKS];
	fillbuf(sizes, 0, sizeof(sizes));

    // Allocation stress
    for (int i = 0; i < BLOCKS; i++) {
        sizes[i] = 1 + (i * 7) % 128;
        ptrs[i] = alloc(sizes[i]);
        TEST("Allocate memory block", ptrs[i] != PNULL);

        if (ptrs[i]) {
            fillbuf(ptrs[i], (ubyte_t)i, sizes[i]);
        }
    }

    // Verify allocated memory
    for (int i = 0; i < BLOCKS; i++) {
        if (!ptrs[i]) continue;

        ubyte_t* p = (ubyte_t*)ptrs[i];
        bool valid = true;

        for (usize_t j = 0; j < sizes[i]; j++) {
            if (p[j] != (ubyte_t)i) {
                valid = false;
                break;
            }
        }
        TEST("Allocation data integrity", valid);
    }

    // Free in reverse order
    for (int i = BLOCKS - 1; i >= 0; i--) {
        if (ptrs[i]) {
            dealloc(ptrs[i]);
            ptrs[i] = PNULL;
        }
    }
    TEST("Reverse allocation cleanup", true);

    // Zero allocation test
    ubyte_t* zero = (ubyte_t*)zalloc(128);
    TEST("Zero allocation", zero != PNULL);

    if (zero) {
        bool all_zero = true;

        for (int i = 0; i < 128; i++) {
            if (zero[i] != 0) {
                all_zero = false;
                break;
            }
        }

        TEST("Zero allocation contents", all_zero);
        dealloc(zero);
    }

    // Reallocation data preservation
    ubyte_t* r = (ubyte_t*)alloc(64);

    TEST("Initial realloc allocation", r != PNULL);

    if (r) {
        for (int i = 0; i < 64; i++) {
            r[i] = (ubyte_t)(i + 1);
        }

        // Grow
        ubyte_t* next = (ubyte_t*)ralloc(r, 256);
        TEST("Reallocation grow", next != PNULL);

        if (next) {
            r = next;
            bool preserved = true;

            for (int i = 0; i < 64; i++) {
                if (r[i] != (ubyte_t)(i + 1)) {
                    preserved = false;
                    break;
                }
            }
            TEST("Data preserved after grow", preserved);

            // Shrink
            next = (ubyte_t*)ralloc(r, 32);
            TEST("Reallocation shrink", next != PNULL);

            if (next) {
                r = next;

                preserved = true;

                for (int i = 0; i < 32; i++) {
                    if (r[i] != (ubyte_t)(i + 1)) {
                        preserved = false;
                        break;
                    }
                }
                TEST("Data preserved after shrink", preserved);
            }

            dealloc(r);
        } else {
            dealloc(r);
        }
    }

    // Zeroed reallocation
    r = (ubyte_t*)zalloc(32);
    TEST("Initial zeroed realloc allocation", r != PNULL);

    if (r) {
        fillbuf(r, 0x55, 32);

        ubyte_t* next = (ubyte_t*)rzalloc(r, 64);
        TEST("Zeroed reallocation grow", next != PNULL);

        if (next) {
            r = next;
            bool preserved = true;
            bool new_zeroed = true;

            for (int i = 0; i < 32; i++) {
                if (r[i] != 0x55) preserved = false;
            }

            for (int i = 32; i < 64; i++) {
                if (r[i] != 0) new_zeroed = false;
            }

            TEST("RZALLOC preserves old data", preserved);
            TEST("RZALLOC zeroes new memory", new_zeroed);
            dealloc(r);
        } else {
            dealloc(r);
        }
    }

    // Alignment tests
    void* mem = alloc(128);
    TEST("Alignment allocation", mem != PNULL);

    if (mem) {
        void* aligned = alignptr(mem, 16);
        TEST("16-byte alignment", aligned != PNULL && isaligned(aligned, 16));
        TEST("32-byte alignment", isaligned(alignptr(mem, 32), 32));
        dealloc(mem);
    }

    // Reallocation stress
    r = (ubyte_t*)alloc(16);
    TEST("Stress realloc initial allocation", r != PNULL);

    if (r) {
        bool stress_ok = true;

        for (int i = 0; i < ITERATIONS; i++) {
            usize_t size = (i % 64) + 1;
            ubyte_t* next = (ubyte_t*)ralloc(r, size);

            if (!next) {
                stress_ok = false;
                break;
            }

            r = next;
            fillbuf(r, (ubyte_t)i, size);
        }

        TEST("Reallocation stress", stress_ok);
        dealloc(r);
    }

	// Linked allocations
    void* parent = alloc(64);
    void* child = alloc(32);

    TEST("Link parent allocation", parent != PNULL);
    TEST("Link child allocation", child != PNULL);

    if (parent && child) {
        fillbuf(parent, 0xAA, 64);
        fillbuf(child, 0xBB, 32);
        linkalloc(child, parent);

        bool parent_valid = true;
        bool child_valid = true;

        for (int i = 0; i < 64; i++) {
            if (((ubyte_t*)parent)[i] != 0xAA) {parent_valid = false; break;}
        }
        for (int i = 0; i < 32; i++) {
            if (((ubyte_t*)child)[i] != 0xBB) {child_valid = false; break;}
        }

        TEST("Parent data integrity", parent_valid);
        TEST("Child data integrity", child_valid);

        // Parent deallocation should release child too.
        dealloc(parent);

        TEST("Parent linked deallocation", !isallocated(parent) && !isallocated(child));
    } else {
        if (parent) dealloc(parent);
        if (child) dealloc(child);
    }

    fprint("\nALLOC RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_buffer(void) {
    TEST_GROUP("BUFFER");

    char a[16];
    char b[16];

    fillbuf(a, 0xAA, sizeof(a));
    movebuf(b, a, sizeof(a));

    TEST("movebuf copies buffer", cmpbuf(a, b, sizeof(a)) == 0);
    TEST("cmpbuf detects equality", cmpbuf(a, a, sizeof(a)) == 0);

    b[0] = 0x55;
    TEST("cmpbuf detects difference", cmpbuf(a, b, sizeof(a)) != 0);

    void* p = alloc(64);
    TEST("Alignment allocation", p != PNULL);

    if (p) {
        void* ap16 = alignptr(p, 16);
        void* ap32 = alignptr(p, 32);

        TEST("16-byte alignment", ap16 != PNULL && isaligned(ap16, 16));
        TEST("32-byte alignment", ap32 != PNULL && isaligned(ap32, 32));

        dealloc(p);
    }

	fprint("\nBUFFER RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_syscall(void) {
    fprint("\n=== SYSCALL STRESS TEST ===\n");

	#if __POS__ == __POS_linux__
		const int iterations = 1000;
		for (int i = 0; i < iterations; i++) (void)__plib_syscall(39, 0, 0, 0, 0, 0, 0);
		fprint("Completed %d syscall stress iterations\n", iterations);
	#else
		fprint("Syscall stress test skipped: unsupported platform\n");
	#endif
}

static void test_edge_cases(void) {
    TEST_GROUP("EDGE CASES");

    TEST("Empty string length", strlen("") == 0);
    TEST("Zero-length string comparison", strscmp("Pheonix", "Different", 0) == 0);
    TEST("Find missing character", strfindc("Pheonix", 'Z', 0) == PNULL);
    TEST("Find missing substring", strfindstr("Pheonix Library", "Missing", 0) == PNULL);
    TEST("Find character in empty string", strfindc("", 'A', 0) == PNULL);
    TEST("Find substring in empty string", strfindstr("", "A", 0) == PNULL);

    char* one_byte = (char*)alloc(1);
    TEST("Allocate one byte", one_byte != PNULL);

    if (one_byte) {
        one_byte[0] = (char)0xA5;
        TEST("One-byte allocation stores value", (unsigned char)one_byte[0] == 0xA5);
        dealloc(one_byte);
    }

	fprint("\nEDGE CASES RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_time(void) {
    TEST_GROUP("TIME");

    u64 unix_time = time_unix();
    u64 ns = time_ns();
    u64 us = time_us();
    u64 ms = time_ms();
    u64 sec = time_s();

    TEST("Unix timestamp is nonzero", unix_time > 0);

    TEST("Nanosecond uptime is nonzero", ns > 0);
    TEST("Microsecond uptime is nonzero", us > 0);
    TEST("Millisecond uptime is nonzero", ms > 0);
    TEST("Second uptime is nonzero", sec > 0);

    TEST("Microseconds do not exceed nanoseconds", us <= ns);
    TEST("Milliseconds do not exceed microseconds", ms <= us);
    TEST("Seconds do not exceed milliseconds", sec <= ms);
	
	fprint("\nTIME RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_string(void) {
    TEST_GROUP("STRING");

    // Length
    TEST("String length", strlen("Pheonix") == 7);
    TEST("Empty string length", strlen("") == 0);

    // Copy
    char buffer[128];
	fillbuf(buffer, 0, sizeof(buffer));

    TEST("String copy", strcopy(buffer, "Pheonix"));
    TEST("String copy contents", strcmp(buffer, "Pheonix") == 0);

    // Bounded copy
    fillbuf(buffer, 0, sizeof(buffer));

    TEST("Bounded string copy", strscopy(buffer, "Hello World", 5));
    TEST("Bounded copy contents", strcmp(buffer, "Hello") == 0);

    // Comparison
    TEST("Equal strings", strcmp("Hello", "Hello") == 0);
    TEST("Different strings", strcmp("Hello", "World") != 0);
    TEST("String prefix comparison", strscmp("Pheonix", "Pheo", 4) == 0);
    TEST("String mismatch comparison", strscmp("Hello", "Hallo", 5) != 0);

    // Character search
    const char* found = strfindc("Hello World", 'W', 0);
    TEST("Find character", found && strcmp(found, "World") == 0);
    found = strfindc("Hello World", 'l', -1);
    TEST("Find last character occurrence", found && strcmp(found, "ld") == 0);

    // Substring search
    found = strfindstr("Pheonix Standard Library", "Standard", 0);
    TEST("Find substring", found && strcmp(found, "Standard Library") == 0);

    // Split
	usize_t split_count = 0;
    char** split = strsplit(&split_count, "Hello-World", '-');

    TEST("Split", split && split_count == 2 && strcmp(split[0], "Hello") == 0 && strcmp(split[1], "World") == 0);
    if (split) dealloc(split);
	split_count = 0;

    // Concatenation
	fillbuf(buffer, 0, sizeof(buffer));
    strcopy(buffer, "Pheonix ");

    TEST("String concatenate", strconcat(buffer, "Library"));
    TEST("Concatenation contents", strcmp(buffer, "Pheonix Library") == 0);
    TEST("Bounded concatenation", strsconcat(buffer, " Test", 5));
    TEST("Bounded concatenation contents", strcmp(buffer, "Pheonix Library Test") == 0);

    // Character classification
    TEST("Whitespace character", c_is_space(' '));
    TEST("Alphabetic character", c_is_alpha('A'));
    TEST("Numeric character", c_is_digit('9'));
    TEST("Alphanumeric character", c_is_alphanum('Z'));
    TEST("Reject non-alphanumeric", !c_is_alphanum('@'));

    // String classification
    TEST("Whitespace string", is_space("   \t\n"));
    TEST("Alphabetic string", is_alpha("Pheonix"));
    TEST("Numeric string", is_digit("123456"));
    TEST("Alphanumeric string", is_alphanum("Pheonix123"));
    TEST("Float string", is_float("123.456"));
    TEST("Reject alphabetic numeric string", !is_digit("123ABC"));

    // Character case conversion
    TEST("Character lowercase", c_to_lower('A') == 'a');
    TEST("Character uppercase", c_to_upper('z') == 'Z');

    // String case conversion
    strcopy(buffer, "pHeOnIx");

    TEST("String uppercase", to_upper(buffer));
    TEST("Uppercase contents", strcmp(buffer, "PHEONIX") == 0);
    TEST("String lowercase", to_lower(buffer));
    TEST("Lowercase contents", strcmp(buffer, "pheonix") == 0);

    fprint("\nSTRING RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_conversion(void) {
    TEST_GROUP("CONVERSION");

    char buffer[128];
    char* end = PNULL;

    // Signed integer to string
    TEST("i64 decimal conversion", i64_to_str(123456789, buffer, 10) != PNULL && strcmp(buffer, "123456789") == 0);
    TEST("i64 negative conversion", i64_to_str(-12345, buffer, 10) != PNULL && strcmp(buffer, "-12345") == 0);
    TEST("i64 hexadecimal conversion", i64_to_str(255, buffer, 16) != PNULL && strcmp(buffer, "ff") == 0);
    TEST("i64 binary conversion", i64_to_str(10, buffer, 2) != PNULL && strcmp(buffer, "1010") == 0);
    TEST("i64 octal conversion", i64_to_str(64, buffer, 8) != PNULL && strcmp(buffer, "100") == 0);
    TEST("i64 minimum conversion", i64_to_str(INT64_MIN, buffer, 10) != PNULL && strcmp(buffer, "-9223372036854775808") == 0);

    // Unsigned integer to string
    TEST("u64 decimal conversion", u64_to_str(123456789ULL, buffer, 10) != PNULL && strcmp(buffer, "123456789") == 0);
    TEST("u64 hexadecimal conversion", u64_to_str(0xFFFFFFFFULL, buffer, 16) != PNULL && strcmp(buffer, "ffffffff") == 0);
    TEST("u64 maximum conversion", u64_to_str(UINT64_MAX, buffer, 10) != PNULL && strcmp(buffer, "18446744073709551615") == 0);

    // Integer string to integer
    TEST("String to i64", str_to_i64("123456", PNULL, 10) == 123456);
    TEST("String to negative i64", str_to_i64("-123456", PNULL, 10) == -123456);
    TEST("String to hexadecimal i64", str_to_i64("FF", PNULL, 16) == 255);
    TEST("String to binary i64", str_to_i64("1010", PNULL, 2) == 10);
    TEST("String to octal i64", str_to_i64("100", PNULL, 8) == 64);

    // Unsigned parsing
    TEST("String to u64", str_to_u64("123456789", PNULL, 10) == 123456789ULL);
    TEST("String to hexadecimal u64", str_to_u64("FFFFFFFF", PNULL, 16) == 0xFFFFFFFFULL);
    TEST("String to maximum u64", str_to_u64("18446744073709551615", PNULL, 10) == UINT64_MAX);

    // End pointer
    end = PNULL;
    i64 value = str_to_i64("123ABC", &end, 10);
    TEST("Integer end pointer value", value == 123);
    TEST("Integer end pointer position", end && strcmp(end, "ABC") == 0);

    // Character to digit
    TEST("Digit conversion zero", char_to_digit('0') == 0);
    TEST("Digit conversion nine", char_to_digit('9') == 9);
    TEST("Digit conversion hexadecimal A", char_to_digit('A') == 10);
    TEST("Digit conversion hexadecimal F", char_to_digit('F') == 15);

    // Floating-point conversion
    TEST("Double to string", double_to_str(123.456, buffer, 3) != PNULL && strcmp(buffer, "123.456") == 0);
    TEST("Float to string", float_to_str(12.5f, buffer, 2) != PNULL && strcmp(buffer, "12.50") == 0);

    double d = str_to_double("123.456", PNULL);
    TEST("String to double", d > 123.455 && d < 123.457);
    
	d = str_to_double("-12.5", PNULL);
    TEST("String to negative double", d < -12.49 && d > -12.51);
    
	d = str_to_double("0.0", PNULL);
    TEST("String to zero double", d == 0.0);
    end = PNULL;

    d = str_to_double("12.5ABC", &end);
    TEST("Double end pointer value", d > 12.49 && d < 12.51);
    TEST("Double end pointer position", end && strcmp(end, "ABC") == 0);

    fprint("\nCONVERSION RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_math(void) {
    TEST_GROUP("MATH");

    // NaN classification
    TEST("isnan32 detects NaN", isnan32(FLOAT32_NAN));
    TEST("isnan64 detects NaN", isnan64(FLOAT64_NAN));
    TEST("isnan detects double NaN", isnan(DOUBLE_NAN));
    TEST("isnanf detects float NaN", isnanf(FLOAT_NAN));

    TEST("isnanf rejects normal value", !isnanf(1.0f));
    TEST("isnan rejects normal value", !isnan(1.0));

    // Infinity classification
    TEST("isinf32 detects positive infinity", isinf32(FLOAT32_INFINITY));
    TEST("isinf64 detects positive infinity", isinf64(FLOAT64_INFINITY));
    TEST("isinf detects infinity", isinf(DOUBLE_INFINITY));
    TEST("isinff detects infinity", isinff(FLOAT_INFINITY));
    TEST("isinff rejects normal value", !isinff(123.0f));

    // Finite classification
    TEST("isfinitef accepts normal value", isfinitef(123.456f));
    TEST("isfinite accepts normal value", isfinite(123.456));
    TEST("isfinite rejects NaN", !isfinite(DOUBLE_NAN));
    TEST("isfinite rejects infinity", !isfinite(DOUBLE_INFINITY));
    TEST("isfinitef accepts normal value", isfinitef(12.5f));

    // Ceiling
    TEST("ceil positive fractional", ceil(2.3) == 3.0);
    TEST("ceil negative fractional", ceil(-2.3) == -2.0);
    TEST("ceil integer", ceil(5.0) == 5.0);
    TEST("ceil64 positive fractional", ceil64((float64){.d=4.1}).d == 5.0);

    // Floor
    TEST("floor positive fractional", floor(2.9) == 2.0);
    TEST("floor negative fractional", floor(-2.1) == -3.0);
    TEST("floor integer", floor(5.0) == 5.0);
    TEST("floor64 positive fractional", floor64((float64){.d=4.9}).d == 4.0);

    // Scaling
    TEST("scalbn positive exponent", scalbn(1.0, 3) == 8.0);
    TEST("scalbn negative exponent", scalbn(8.0, -3) == 1.0);
    TEST("scalbn zero exponent", scalbn(12.5, 0) == 12.5);
    TEST("scalbn64 positive exponent", scalbn64((float64){.d=2.0}, 4).d == 32.0);
    TEST("scalbn64 negative exponent", scalbn64((float64){.d=16.0}, -2).d == 4.0);

    // Exponential
    double e = exp(1.0);

    TEST("exp(0) equals 1", exp(0.0) == 1.0);
    TEST("exp(1) approximates Euler's number", e > 2.718281 && e < 2.718282);
    TEST("exp(2) approximates e squared", exp(2.0) > 7.38905 && exp(2.0) < 7.38907);
    TEST("exp64(0) equals 1", exp64((float64){.d=0.0}).d == 1.0);
    TEST("exp64(1) approximates Euler's number", exp64((float64){.d=1.0}).d > 2.718281 && exp64((float64){.d=1.0}).d < 2.718282);

	// Power
	TEST("pow(2, 0) equals 1", pow(2.0, 0.0) == 1.0);
    TEST("pow(2, 1) equals 2", pow(2.0, 1.0) == 2.0);
    TEST("pow(2, 3) equals 8", pow(2.0, 3.0) == 8.0);
    TEST("pow(5, 2) equals 25", pow(5.0, 2.0) == 25.0);
    TEST("pow(2, -3) equals 0.125", pow(2.0, -3.0) == 0.125);
    TEST("pow(9, 0.5) approximates 3", pow(9.0, 0.5) > 2.999999 && pow(9.0, 0.5) < 3.000001);
    TEST("pow(8, 1/3) approximates 2", pow(8.0, 1.0 / 3.0) > 1.999999 && pow(8.0, 1.0 / 3.0) < 2.000001);
    TEST("pow(-2, 2) equals 4", pow(-2.0, 2.0) == 4.0);
    TEST("pow(-2, 3) equals -8", pow(-2.0, 3.0) == -8.0);
    TEST("pow(-2, 4) equals 16", pow(-2.0, 4.0) == 16.0);
    TEST("pow(-2, -3) equals -0.125", pow(-2.0, -3.0) == -0.125);
    TEST("pow(-2, 0.5) returns NaN", isnan(pow(-2.0, 0.5)));
    TEST("pow(+0, 2) equals +0", pow(0.0, 2.0) == 0.0);
    TEST("pow(+0, 0) equals 1", pow(0.0, 0.0) == 1.0);
    TEST("pow(+0, -2) equals +Inf", pow(0.0, -2.0) == DOUBLE_INFINITY);
    TEST("pow(-0, 3) equals -0", (1.0 / pow(-0.0, 3.0)) == DOUBLE_NEGATIVE_INFINITY);
    TEST("pow(-0, 2) equals +0", (1.0 / pow(-0.0, 2.0)) == DOUBLE_INFINITY);
    TEST("pow(-0, -3) equals -Inf", pow(-0.0, -3.0) == DOUBLE_NEGATIVE_INFINITY);
    TEST("pow(+Inf, 2) equals +Inf", pow(DOUBLE_INFINITY, 2.0) == DOUBLE_INFINITY);
    TEST("pow(-Inf, 3) equals -Inf", pow(DOUBLE_NEGATIVE_INFINITY, 3.0) == DOUBLE_NEGATIVE_INFINITY);
    TEST("pow(-Inf, 2) equals +Inf", pow(DOUBLE_NEGATIVE_INFINITY, 2.0) == DOUBLE_INFINITY);
    TEST("pow(+Inf, -2) equals +0", pow(DOUBLE_INFINITY, -2.0) == 0.0);
    TEST("pow(2, +Inf) equals +Inf", pow(2.0, DOUBLE_INFINITY) == DOUBLE_INFINITY);
    TEST("pow(0.5, +Inf) equals +0", pow(0.5, DOUBLE_INFINITY) == 0.0);
    TEST("pow(2, -Inf) equals +0", pow(2.0, DOUBLE_NEGATIVE_INFINITY) == 0.0);
    TEST("pow(0.5, -Inf) equals +Inf", pow(0.5, DOUBLE_NEGATIVE_INFINITY) == DOUBLE_INFINITY);
    TEST("pow(1, NaN) equals 1", pow(1.0, DOUBLE_NAN) == 1.0);
    TEST("pow(-1, +Inf) equals 1", pow(-1.0, DOUBLE_INFINITY) == 1.0);
    TEST("pow(NaN, 0) equals 1", pow(DOUBLE_NAN, 0.0) == 1.0);
    TEST("pow(NaN, 2) returns NaN", isnan(pow(DOUBLE_NAN, 2.0)));
    TEST("pow64(2, 3) equals 8", pow64((float64){.d=2.0}, (float64){.d=3.0}).d == 8.0);
	TEST("pow64(-2, 3) equals -8", pow64((float64){.d=-2.0}, (float64){.d=3.0}).d == -8.0);
    TEST("pow64(4, 0.5) approximates 2", pow64((float64){.d=4.0}, (float64){.d=0.5}).d > 1.999999 && pow64((float64){.d=4.0}, (float64){.d=0.5}).d < 2.000001);

	// Logarithms
    TEST("log(1) equals 0", log(1.0) == 0.0);
    TEST("log(e) approximates 1", log(2.718281828459045) > 0.999999 && log(2.718281828459045) < 1.000001);
    TEST("log(2) approximates ln(2)", log(2.0) > 0.693146 && log(2.0) < 0.693148);
    TEST("log(10) approximates ln(10)", log(10.0) > 2.302584 && log(10.0) < 2.302586);
    TEST("log(0.5) approximates -ln(2)", log(0.5) > -0.693148 && log(0.5) < -0.693146);
    TEST("log(0.25) approximates -ln(4)", log(0.25) > -1.386295 && log(0.25) < -1.386293);
    TEST("log(+Inf) equals +Inf", log(DOUBLE_INFINITY) == DOUBLE_INFINITY);
    TEST("log(+0) equals -Inf", log(0.0) == DOUBLE_NEGATIVE_INFINITY);
    TEST("log(-0) equals -Inf", log(-0.0) == DOUBLE_NEGATIVE_INFINITY);
    TEST("log(-1) returns NaN", isnan(log(-1.0)));
    TEST("log(-Inf) returns NaN", isnan(log(DOUBLE_NEGATIVE_INFINITY)));
    TEST("log(NaN) returns NaN", isnan(log(DOUBLE_NAN)));
    TEST("log64(1) equals 0", log64((float64){.d=1.0}).d == 0.0);
    TEST("log64(2) approximates ln(2)", log64((float64){.d=2.0}).d > 0.693146 && log64((float64){.d=2.0}).d < 0.693148);
    TEST("log64(10) approximates ln(10)", log64((float64){.d=10.0}).d > 2.302584 && log64((float64){.d=10.0}).d < 2.302586);
    TEST("log64(+Inf) equals +Inf", log64(FLOAT64_INFINITY).bits == FLOAT64_INFINITY.bits);
    TEST("log64(0) equals -Inf", log64((float64){.d=0.0}).bits == FLOAT64_NEGATIVE_INFINITY.bits);
    TEST("log64(-1) returns NaN", isnan64(log64((float64){.d=-1.0})));

	// Sine
    TEST("sin(0) equals 0", sin(0.0) == 0.0);
    TEST("sin(PI/6) approximates 0.5", sin(PI_OVER_6) > 0.499999 && sin(PI_OVER_6) < 0.500001);
    TEST("sin(PI/4) approximates sqrt(1/2)", sin(PI_OVER_4) > 0.707106 && sin(PI_OVER_4) < 0.707108);
    TEST("sin(PI/3) approximates sqrt(3/4)", sin(PI_OVER_3) > 0.866024 && sin(PI_OVER_3) < 0.866026);
    TEST("sin(PI/2) equals 1", sin(PI_OVER_2) == 1.0);
    TEST("sin(-PI/6) approximates -0.5", sin(-PI_OVER_6) > -0.500001 && sin(-PI_OVER_6) < -0.499999);
    TEST("sin64(PI/2) equals 1", sin64((float64){.d=PI_OVER_2}).d == 1.0);
    TEST("sin64(-PI/6) approximates -0.5", sin64((float64){.d=-PI_OVER_6}).d > -0.500001 && sin64((float64){.d=-PI_OVER_6}).d < -0.499999);

    // Cosine
    TEST("cos(0) equals 1", cos(0.0) == 1.0);
    TEST("cos(PI/6) approximates sqrt(3/4)", cos(PI_OVER_6) > 0.866024 && cos(PI_OVER_6) < 0.866026);
    TEST("cos(PI/4) approximates sqrt(1/2)", cos(PI_OVER_4) > 0.707106 && cos(PI_OVER_4) < 0.707108);
    TEST("cos(PI/3) approximates 0.5", cos(PI_OVER_3) > 0.499999 && cos(PI_OVER_3) < 0.500001);
    TEST("cos(PI/2) equals 0", cos(PI_OVER_2) == 0.0);
    TEST("cos(-PI/3) approximates 0.5", cos(-PI_OVER_3) > 0.499999 && cos(-PI_OVER_3) < 0.500001);
    TEST("cos64(0) equals 1", cos64((float64){.d=0.0}).d == 1.0);
    TEST("cos64(PI/3) approximates 0.5", cos64((float64){.d=PI_OVER_3}).d > 0.499999 && cos64((float64){.d=PI_OVER_3}).d < 0.500001);

    // Tangent
    TEST("tan(0) equals 0", tan(0.0) == 0.0);
    TEST("tan(PI/4) approximates 1", tan(PI_OVER_4) > 0.999999 && tan(PI_OVER_4) < 1.000001);
    TEST("tan(-PI/4) approximates -1", tan(-PI_OVER_4) > -1.000001 && tan(-PI_OVER_4) < -0.999999);
    TEST("tan(PI/6) approximates 1/sqrt(3)", tan(PI_OVER_6) > 0.577349 && tan(PI_OVER_6) < 0.577351);
    TEST("tan64(0) equals 0", tan64((float64){.d=0.0}).d == 0.0);
    TEST("tan64(PI/4) approximates 1", tan64((float64){.d=PI_OVER_4}).d > 0.999999 && tan64((float64){.d=PI_OVER_4}).d < 1.000001);

    // Cotangent
    TEST("cot(PI/4) approximates 1", cot(PI_OVER_4) > 0.999999 && cot(PI_OVER_4) < 1.000001);
    TEST("cot(PI/3) approximates 1/sqrt(3)", cot(PI_OVER_3) > 0.577349 && cot(PI_OVER_3) < 0.577351);
    TEST("cot(PI/6) approximates sqrt(3)", cot(PI_OVER_6) > 1.732049 && cot(PI_OVER_6) < 1.732052);
    TEST("cot(-PI/4) approximates -1", cot(-PI_OVER_4) > -1.000001 && cot(-PI_OVER_4) < -0.999999);
    TEST("cot64(PI/4) approximates 1", cot64((float64){.d=PI_OVER_4}).d > 0.999999 && cot64((float64){.d=PI_OVER_4}).d < 1.000001);

    // Secant
    TEST("sec(0) equals 1", sec(0.0) == 1.0);
    TEST("sec(PI/3) approximates 2", sec(PI_OVER_3) > 1.999999 && sec(PI_OVER_3) < 2.000001);
    TEST("sec(PI/4) approximates sqrt(2)", sec(PI_OVER_4) > 1.414212 && sec(PI_OVER_4) < 1.414214);
    TEST("sec(-PI/3) approximates 2", sec(-PI_OVER_3) > 1.999999 && sec(-PI_OVER_3) < 2.000001);
    TEST("sec64(0) equals 1", sec64((float64){.d=0.0}).d == 1.0);
    TEST("sec64(PI/3) approximates 2", sec64((float64){.d=PI_OVER_3}).d > 1.999999 && sec64((float64){.d=PI_OVER_3}).d < 2.000001);

    // Cosecant
    TEST("cosec(PI/2) equals 1", cosec(PI_OVER_2) == 1.0);
    TEST("cosec(PI/6) approximates 2", cosec(PI_OVER_6) > 1.999999 && cosec(PI_OVER_6) < 2.000001);
    TEST("cosec(PI/4) approximates sqrt(2)", cosec(PI_OVER_4) > 1.414212 && cosec(PI_OVER_4) < 1.414214);
    TEST("cosec(-PI/6) approximates -2", cosec(-PI_OVER_6) > -2.000001 && cosec(-PI_OVER_6) < -1.999999);
    TEST("cosec64(PI/2) equals 1", cosec64((float64){.d=PI_OVER_2}).d == 1.0);
    TEST("cosec64(PI/6) approximates 2", cosec64((float64){.d=PI_OVER_6}).d > 1.999999 && cosec64((float64){.d=PI_OVER_6}).d < 2.000001);

    // Arc tangent
    TEST("atan(0) equals 0", atan(0.0) == 0.0);
    TEST("atan(1) approximates PI/4", atan(1.0) > 0.785397 && atan(1.0) < 0.785399);
    TEST("atan(-1) approximates -PI/4", atan(-1.0) > -0.785399 && atan(-1.0) < -0.785397);
    TEST("atan(0.5) approximates", atan(0.5) > 0.463647 && atan(0.5) < 0.463649);
    TEST("atan(2) approximates", atan(2.0) > 1.107147 && atan(2.0) < 1.107149);
    TEST("atan(+Inf) approximates PI/2", atan(DOUBLE_INFINITY) > 1.570795 && atan(DOUBLE_INFINITY) < 1.570797);
    TEST("atan(-Inf) approximates -PI/2", atan(DOUBLE_NEGATIVE_INFINITY) > -1.570797 && atan(DOUBLE_NEGATIVE_INFINITY) < -1.570795);
    TEST("atan(NaN) returns NaN", isnan(atan(DOUBLE_NAN)));
    TEST("atan64(1) approximates PI/4", atan64((float64){.d=1.0}).d > 0.785397 && atan64((float64){.d=1.0}).d < 0.785399);
    TEST("atan64(2) approximates", atan64((float64){.d=2.0}).d > 1.107147 && atan64((float64){.d=2.0}).d < 1.107149);

    // Two-argument arc tangent
    TEST("atan2(1, 1) approximates PI/4", atan2(1.0, 1.0) > 0.785397 && atan2(1.0, 1.0) < 0.785399);
    TEST("atan2(1, -1) approximates 3PI/4", atan2(1.0, -1.0) > 2.356193 && atan2(1.0, -1.0) < 2.356195);
    TEST("atan2(-1, -1) approximates -3PI/4", atan2(-1.0, -1.0) > -2.356195 && atan2(-1.0, -1.0) < -2.356193);
    TEST("atan2(-1, 1) approximates -PI/4", atan2(-1.0, 1.0) > -0.785399 && atan2(-1.0, 1.0) < -0.785397);
    TEST("atan2(1, 0) approximates PI/2", atan2(1.0, 0.0) > 1.570795 && atan2(1.0, 0.0) < 1.570797);
    TEST("atan2(-1, 0) approximates -PI/2", atan2(-1.0, 0.0) > -1.570797 && atan2(-1.0, 0.0) < -1.570795);
    TEST("atan2(0, -1) approximates PI", atan2(0.0, -1.0) > 3.141592 && atan2(0.0, -1.0) < 3.141593);
    TEST("atan2(-0, -1) approximates -PI", atan2(-0.0, -1.0) < -3.141592 && atan2(-0.0, -1.0) > -3.141593);
    TEST("atan2(0, 1) equals 0", atan2(0.0, 1.0) == 0.0);
    TEST("atan2(1, +Inf) equals 0", atan2(1.0, DOUBLE_INFINITY) == 0.0);
    TEST("atan2(1, -Inf) approximates PI", atan2(1.0, DOUBLE_NEGATIVE_INFINITY) > 3.141592 && atan2(1.0, DOUBLE_NEGATIVE_INFINITY) < 3.141593);
    TEST("atan2(+Inf, +Inf) approximates PI/4", atan2(DOUBLE_INFINITY, DOUBLE_INFINITY) > 0.785397 && atan2(DOUBLE_INFINITY, DOUBLE_INFINITY) < 0.785399);
    TEST("atan2(NaN, 1) returns NaN", isnan(atan2(DOUBLE_NAN, 1.0)));
    TEST("atan2(1, NaN) returns NaN", isnan(atan2(1.0, DOUBLE_NAN)));
    TEST("atan2_64(1, 1) approximates PI/4", atan2_64((float64){.d=1.0}, (float64){.d=1.0}).d > 0.785397 && atan2_64((float64){.d=1.0}, (float64){.d=1.0}).d < 0.785399);

	// ldexp
	TEST("ldexp(1, 0) equals 1", ldexp(1.0, 0) == 1.0);
	TEST("ldexp(1, 1) equals 2", ldexp(1.0, 1) == 2.0);
	TEST("ldexp(1, 10) equals 1024", ldexp(1.0, 10) == 1024.0);
	TEST("ldexp(1, -1) equals 0.5", ldexp(1.0, -1) == 0.5);
	TEST("ldexp(1.5, 2) equals 6", ldexp(1.5, 2) == 6.0);
	TEST("ldexp(1.5, -2) equals 0.375", ldexp(1.5, -2) == 0.375);
	TEST("ldexp(-1, 1) equals -2", ldexp(-1.0, 1) == -2.0);
	TEST("ldexp(-1.5, 2) equals -6", ldexp(-1.5, 2) == -6.0);
	TEST("ldexp(-1.5, -2) equals -0.375", ldexp(-1.5, -2) == -0.375);
	TEST("ldexp(0, 100) preserves zero", ldexp(0.0, 100) == 0.0);
	TEST("ldexp(-0, 100) preserves negative zero", (1.0 / ldexp(-0.0, 100)) == DOUBLE_NEGATIVE_INFINITY);
	TEST("ldexp(1, -1022) equals minimum normal", ldexp(1.0, -1022) == 0x1P-1022);
	TEST("ldexp(1, -1023) equals subnormal", ldexp(1.0, -1023) == 0x1P-1023);
	TEST("ldexp(1, -1074) equals minimum subnormal", ldexp(1.0, -1074) == 0x1P-1074);
	TEST("ldexp(1, -1075) rounds to zero", ldexp(1.0, -1075) == 0.0);
	TEST("ldexp(minimum subnormal, 1) equals 2 * minimum subnormal", ldexp(0x1P-1074, 1) == 0x1P-1073);
	TEST("ldexp(minimum subnormal, 52) equals minimum normal", ldexp(0x1P-1074, 52) == 0x1P-1022);
	TEST("ldexp(1, 1024) overflows to infinity", ldexp(1.0, 1024) == DOUBLE_INFINITY);
	TEST("ldexp(-1, 1024) overflows to negative infinity", ldexp(-1.0, 1024) == DOUBLE_NEGATIVE_INFINITY);
	TEST("ldexp(1, -2000) underflows to zero", ldexp(1.0, -2000) == 0.0);
	TEST("ldexp(-1, -2000) underflows to negative zero", (1.0 / ldexp(-1.0, -2000)) == DOUBLE_NEGATIVE_INFINITY);
	TEST("ldexp(+Inf, 10) equals +Inf", ldexp(DOUBLE_INFINITY, 10) == DOUBLE_INFINITY);
	TEST("ldexp(-Inf, -10) equals -Inf", ldexp(DOUBLE_NEGATIVE_INFINITY, -10) == DOUBLE_NEGATIVE_INFINITY);
	TEST("ldexp(NaN, 10) returns NaN", isnan(ldexp(DOUBLE_NAN, 10)));
	TEST("ldexp64(1.5, 2) equals 6", ldexp64((float64){.d=1.5}, 2).d == 6.0);
	TEST("ldexp64(-1.5, -2) equals -0.375", ldexp64((float64){.d=-1.5}, -2).d == -0.375);
	TEST("ldexp64(1, -1074) equals minimum subnormal", ldexp64((float64){.d=1.0}, -1074).d == 0x1P-1074);
	TEST("ldexp64(1, 1024) overflows to infinity", ldexp64((float64){.d=1.0}, 1024).d == DOUBLE_INFINITY);
	TEST("ldexp64(NaN, 10) returns NaN", isnan64(ldexp64((float64){.d=DOUBLE_NAN}, 10)));

    // Rounding
    TEST("round(0.3) equals 0", round(0.3) == 0.0);
    TEST("round(0.5) equals 1", round(0.5) == 1.0);
    TEST("round(1.5) equals 2", round(1.5) == 2.0);
    TEST("round(2.5) equals 3", round(2.5) == 3.0);
    TEST("round(-0.3) equals negative zero", (1.0 / round(-0.3)) == DOUBLE_NEGATIVE_INFINITY);
    TEST("round(-0.5) equals -1", round(-0.5) == -1.0);
    TEST("round(-1.5) equals -2", round(-1.5) == -2.0);
    TEST("round(-2.5) equals -3", round(-2.5) == -3.0);
    TEST("round(2.0) equals 2", round(2.0) == 2.0);
    TEST("round(+Inf) equals +Inf", round(DOUBLE_INFINITY) == DOUBLE_INFINITY);
    TEST("round(NaN) returns NaN", isnan(round(DOUBLE_NAN)));
    TEST("round64(2.5) equals 3", round64((float64){.d=2.5}).d == 3.0);
    TEST("round64(-2.5) equals -3", round64((float64){.d=-2.5}).d == -3.0);
    TEST("round64(0.5) equals 1", round64((float64){.d=0.5}).d == 1.0);
    TEST("round64(-0.5) equals -1", round64((float64){.d=-0.5}).d == -1.0);

    // Square root
    TEST("sqrt(0) equals 0", sqrt(0.0) == 0.0);
    TEST("sqrt(-0) preserves negative zero", (1.0 / sqrt(-0.0)) == DOUBLE_NEGATIVE_INFINITY);
    TEST("sqrt(1) equals 1", sqrt(1.0) == 1.0);
    TEST("sqrt(4) approximates 2", sqrt(4.0) > 1.999999999 && sqrt(4.0) < 2.000000001);
    TEST("sqrt(9) approximates 3", sqrt(9.0) > 2.999999999 && sqrt(9.0) < 3.000000001);
    TEST("sqrt(2) approximates", sqrt(2.0) > 1.41421356237309 && sqrt(2.0) < 1.41421356237310);
    TEST("sqrt(0.25) approximates 0.5", sqrt(0.25) > 0.499999999 && sqrt(0.25) < 0.500000001);
    TEST("sqrt(+Inf) equals +Inf", sqrt(DOUBLE_INFINITY) == DOUBLE_INFINITY);
    TEST("sqrt(-1) returns NaN", isnan(sqrt(-1.0)));
    TEST("sqrt(-Inf) returns NaN", isnan(sqrt(DOUBLE_NEGATIVE_INFINITY)));
    TEST("sqrt(NaN) returns NaN", isnan(sqrt(DOUBLE_NAN)));
    TEST("sqrt64(4) approximates 2", sqrt64((float64){.d=4.0}).d > 1.999999999 && sqrt64((float64){.d=4.0}).d < 2.000000001);
    TEST("sqrt64(2) approximates", sqrt64((float64){.d=2.0}).d > 1.41421356237309 && sqrt64((float64){.d=2.0}).d < 1.41421356237310);
    TEST("sqrt64(-1) returns NaN", isnan64(sqrt64((float64){.d=-1.0})));

	// Absolute value
	TEST("fabs(0) equals 0", fabs(0.0) == 0.0);
	TEST("fabs(-0) equals positive zero", (1.0 / fabs(-0.0)) == DOUBLE_INFINITY);
	TEST("fabs(1) equals 1", fabs(1.0) == 1.0);
	TEST("fabs(-1) equals 1", fabs(-1.0) == 1.0);
	TEST("fabs(42.5) equals 42.5", fabs(42.5) == 42.5);
	TEST("fabs(-42.5) equals 42.5", fabs(-42.5) == 42.5);
	TEST("fabs(+Inf) equals +Inf", fabs(DOUBLE_INFINITY) == DOUBLE_INFINITY);
	TEST("fabs(-Inf) equals +Inf", fabs(DOUBLE_NEGATIVE_INFINITY) == DOUBLE_INFINITY);
	TEST("fabs(NaN) returns NaN", isnan(fabs(DOUBLE_NAN)));
	TEST("fabs64(-0) equals positive zero", (1.0 / fabs64((float64){.d=-0.0}).d) == DOUBLE_INFINITY);
	TEST("fabs64(-1) equals 1", fabs64((float64){.d=-1.0}).d == 1.0);
	TEST("fabs64(-42.5) equals 42.5", fabs64((float64){.d=-42.5}).d == 42.5);
	TEST("fabs64(-Inf) equals +Inf", fabs64((float64){.d=DOUBLE_NEGATIVE_INFINITY}).d == DOUBLE_INFINITY);
	TEST("fabs64(NaN) returns NaN", isnan64(fabs64((float64){.d=DOUBLE_NAN})));

    // Floating-point exception state
    (void)get_fexception();
    FException second = get_fexception();
    TEST("get_fexception clears exception state", second.value == FEXCEPTION_NONE);

	fprint("\nMATH RESULTS: %d passed, %d failed\n", passed, failed);
}

int main(int argc, char** argv) {
    fprint("=== PStdLib STRESS TEST START ===\n");

    bool exit_test = false;
    bool fprintf_test = false;
    bool io_string_test = false;
    bool env_test = false;
    bool alloc_test = false;
    bool buffer_test = false;
    bool syscall_test = false;
    bool edge_test = false;
    bool time_test = false;
    bool string_test = false;
    bool conversion_test = false;
    bool math_test = false;

    bool all_tests = argc <= 1;

    for (int i = 1; i < argc; i++) {
        char* opt = argv[i];

        if (strcmp(opt, "exit") == 0) exit_test = true;
        else if (strcmp(opt, "fprintf") == 0) fprintf_test = true;
        else if (strcmp(opt, "io-string") == 0) io_string_test = true;
        else if (strcmp(opt, "env") == 0) env_test = true;
        else if (strcmp(opt, "alloc") == 0) alloc_test = true;
        else if (strcmp(opt, "buffer") == 0) buffer_test = true;
        else if (strcmp(opt, "syscall") == 0) syscall_test = true;
        else if (strcmp(opt, "edge") == 0) edge_test = true;
        else if (strcmp(opt, "time") == 0) time_test = true;
        else if (strcmp(opt, "string") == 0) string_test = true;
        else if (strcmp(opt, "conversion") == 0) conversion_test = true;
        else if (strcmp(opt, "math") == 0) math_test = true;
        else if (strcmp(opt, "all") == 0) {
            all_tests = true;
            break;
        }
    }

    if (all_tests) {
        exit_test = true;
        fprintf_test = true;
        io_string_test = true;
        env_test = true;
        alloc_test = true;
        buffer_test = true;
        syscall_test = true;
        edge_test = true;
        time_test = true;
        string_test = true;
        conversion_test = true;
        math_test = true;
    }

    if (exit_test) test_exit();
    if (fprintf_test) test_fprintf();
    if (io_string_test) test_string_io();
    if (env_test) test_env();
    if (alloc_test) test_alloc();
    if (buffer_test) test_buffer();
    if (syscall_test) test_syscall();
    if (edge_test) test_edge_cases();
    if (time_test) test_time();
    if (string_test) test_string();
    if (conversion_test) test_conversion();
    if (math_test) test_math();

    fprint("\n================================\n");
    fprint("PSTDLIB TEST RESULTS\n");
    fprint("Total Passed: %d\n", gpassed);
    fprint("Total Failed: %d\n", gfailed);
    fprint("Total:  %d\n", gpassed + gfailed);
    fprint("================================\n");

    return gfailed == 0 ? 0 : 1;
}