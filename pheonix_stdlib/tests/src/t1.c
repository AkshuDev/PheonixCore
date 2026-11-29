#include <pstdlib.h>
#include <pio.h>

#define ITERATIONS 200
#define BLOCKS 50

#define TEST(name, condition) do { \
    if (condition) { \
        fprint("[PASS] %s\n", name); \
        passed++; \
    } else { \
        fprint("[FAIL] %s\n", name); \
        failed++; \
    } \
} while (0)

static void exit_hook_1(void) {
    fprint("[exit] hook 1\n");
}

static void exit_hook_2(void) {
    fprint("[exit] hook 2\n");
}

static void test_exit(void) {
    fprint("\n=== EXIT TEST ===\n");

    // Register exit handlers (tests LIFO + cleanup correctness)
    aexitf(exit_hook_1);
    aexitf(exit_hook_2);
}

static void test_fprintf(void) {
    fprint("\n=== FPRINTF TEST ===\n");

    fprints(
        s_stdout,
        "String test: %s\n"
        "String test (width test): %2s (Ans: Wo)\n"
        "NULL String test: %s\n"
        "Character test: %c (Ans: h)\n"
        "Int Test (with percentage test): (%%d) %d (%%i) %i (Ans: 42)\n"
        "Int Test (with width): %1i (Ans: 4)\n"
        "Int Test (with prefix test): %+d (Ans: +42)\n"
        "Int Test (with prefix test + l test): *%*!+ld (Ans: +-42)\n"
        "Int Test (with prefix test + l test): % ld (Ans:  42)\n"
        "Int Test (with prefix test): *%*! d (Ans:  -42)\n"
        "UInt Test (with prefix test): %+u (Ans: +72)\n"
        "UInt Test (l test): %lu (Ans: 1099511627775)\n"
        "Hex Test (with prefix test): %#x (Ans: 0xff)\n"
        "Hex Test (l test + caps): %lX (Ans: FFFFFFFFFF)\n"
        "Pointer Test (with caps): *%*P (Ans: 0xFFFFFFFFFF)\n"
        "Bin Test (with prefix test): *%*#b (Ans: 0b100)\n"
        "Octal Test (with prefix test): %#o (Ans: 0o144)\n"
        "Float Test: %.3f (Ans: 0.537)\n"
        "Double Test: *%*l.9f (Ans: 0.123456789)\n",
        "Works",
        "Works",
        PNULL,
        'h',
        42, 42,
        42,
        42,
        -42,
        42,
        -42,
        72,
        0xFFFFFFFFFF,
        0xFF,
        0xFFFFFFFFFF,
        0xFFFFFFFFFF,
        4,
        100,
        0.537,
        0.123456789
    );
}

static void test_string_io(void) {
    fprint("\n=== PIO STRING STREAM TEST ===\n");

    int passed = 0;
    int failed = 0;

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
    fprint("\n=== ENV TEST ===\n");

    // Environment test
    char* env = retenv("PATH");
    if (env) {
        fprint("Environment (PATH): %s\n", env);
    } else {
        fprint("No environment PATH\n");
    }
}

static void test_alloc(void) {
    fprint("\n=== ALLOC TEST ===\n");

    int passed = 0;
    int failed = 0;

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
            fillbuf(ptrs[i], (byte_t)i, sizes[i]);
        }
    }

    // Verify allocated memory
    for (int i = 0; i < BLOCKS; i++) {
        if (!ptrs[i]) continue;

        byte_t* p = (byte_t*)ptrs[i];
        bool valid = true;

        for (usize_t j = 0; j < sizes[i]; j++) {
            if (p[j] != (byte_t)i) {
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
    byte_t* zero = (byte_t*)zalloc(128);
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
    byte_t* r = (byte_t*)alloc(64);

    TEST("Initial realloc allocation", r != PNULL);

    if (r) {
        for (int i = 0; i < 64; i++) {
            r[i] = (byte_t)(i + 1);
        }

        // Grow
        byte_t* next = (byte_t*)ralloc(r, 256);
        TEST("Reallocation grow", next != PNULL);

        if (next) {
            r = next;
            bool preserved = true;

            for (int i = 0; i < 64; i++) {
                if (r[i] != (byte_t)(i + 1)) {
                    preserved = false;
                    break;
                }
            }
            TEST("Data preserved after grow", preserved);

            // Shrink
            next = (byte_t*)ralloc(r, 32);
            TEST("Reallocation shrink", next != PNULL);

            if (next) {
                r = next;

                preserved = true;

                for (int i = 0; i < 32; i++) {
                    if (r[i] != (byte_t)(i + 1)) {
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
    r = (byte_t*)zalloc(32);
    TEST("Initial zeroed realloc allocation", r != PNULL);

    if (r) {
        fillbuf(r, 0x55, 32);

        byte_t* next = (byte_t*)rzalloc(r, 64);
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
    r = (byte_t*)alloc(16);
    TEST("Stress realloc initial allocation", r != PNULL);

    if (r) {
        bool stress_ok = true;

        for (int i = 0; i < ITERATIONS; i++) {
            usize_t size = (i % 64) + 1;
            byte_t* next = (byte_t*)ralloc(r, size);

            if (!next) {
                stress_ok = false;
                break;
            }

            r = next;
            fillbuf(r, (byte_t)i, size);
        }

        TEST("Reallocation stress", stress_ok);
        dealloc(r);
    }
    fprint("\nALLOC RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_buffer(void) {
    fprint("\n=== BUFFER TEST ===\n");

    // Buffer edge cases
    char a[16];
    char b[16];

    fillbuf(a, 0xAA, sizeof(a));
    movebuf(b, a, sizeof(a));

    if (cmpbuf(a, b, sizeof(a)) == 0) {
        fprint("movebuf/cmpbuf OK\n");
    }

    // Alignment stress
    void* p = alloc(64);
    if (!p) {
        fprint("[FAIL] Alignment allocation\n");
        return;
    }

    void* ap = alignptr(p, 16);
    if (isaligned(ap, 16)) {
        fprint("alignment OK\n");
    }

    dealloc(p);
}

static void test_syscall(void) {
    fprint("\n=== SYSCALL TEST ===\n");

    // Recursive syscall pressure
    for (int i = 0; i < 1000; i++) {
        #if defined(__linux__)
            __plib_syscall(39, 0, 0, 0, 0, 0, 0); // getpid
        #endif
    }
}

static void test_edge_cases(void) {
    fprint("\n=== EDGE CASE TEST ===\n");

    // Intentional allocation edge cases
    char* bad = alloc(1);
    if (bad) {
        fillbuf(bad, 0xFF, 1);
        dealloc(bad);
    }

    bad = alloc(0);
    dealloc(bad);
}

static void test_time(void) {
	fprint("\n=== TIME TEST ===\n");

	fprint("Unix Timestamp: %llu\n", time_unix());
	fprint("Uptime (ns): %llu\n", time_ns());
	fprint("Uptime (us): %llu\n", time_us());
	fprint("Uptime (ms): %llu\n", time_ms());
	fprint("Uptime (s): %llu\n", time_s());
}

static void test_string(void) {
    fprint("\n=== STRING TEST ===\n");

    int passed = 0;
    int failed = 0;

    // Length
    TEST("String length", strlen("Phoenix") == 7);
    TEST("Empty string length", strlen("") == 0);

    // Copy
    char buffer[128];
	buffer[127] = '\0';

    TEST("String copy", strcopy(buffer, "Phoenix"));
    TEST("String copy contents", strcmp(buffer, "Phoenix") == 0);

    // Bounded copy
    buffer[127] = '\0';

    TEST("Bounded string copy", strscopy(buffer, "Hello World", 5));
    TEST("Bounded copy contents", strcmp(buffer, "Hello") == 0);

    // Comparison
    TEST("Equal strings", strcmp("Hello", "Hello") == 0);
    TEST("Different strings", strcmp("Hello", "World") != 0);
    TEST("String prefix comparison", strscmp("Phoenix", "Phoe", 4) == 0);
    TEST("String mismatch comparison", strscmp("Hello", "Hallo", 5) != 0);

    // Character search
    const char* found = strfindc("Hello World", 'W', 0);
    TEST("Find character", found && strcmp(found, "World") == 0);
    found = strfindc("Hello World", 'l', -1);
    TEST("Find last character occurrence", found && strcmp(found, "ld") == 0);

    // Substring search
    found = strfindstr("Phoenix Standard Library", "Standard", 0);
    TEST("Find substring", found && strcmp(found, "Standard Library") == 0);

    // Split
    char* split = strsplit("Hello-World", '-', 0, true);

    TEST("Split first part", split && strcmp(split, "Hello") == 0);
    if (split) dealloc(split);

    split = strsplit("Hello-World", '-', 0, false);
    TEST("Split second part", split && strcmp(split, "World") == 0);

    if (split) dealloc(split);

    // Concatenation
    buffer[127] = '\0';
    strcopy(buffer, "Phoenix ");

    TEST("String concatenate", strcat(buffer, "Library"));
    TEST("Concatenation contents", strcmp(buffer, "Phoenix Library") == 0);
    TEST("Bounded concatenation", strscat(buffer, " Test", 5));
    TEST("Bounded concatenation contents", strcmp(buffer, "Phoenix Library Test") == 0);

    // Character classification
    TEST("Whitespace character", c_is_space(' '));
    TEST("Alphabetic character", c_is_alpha('A'));
    TEST("Numeric character", c_is_digit('9'));
    TEST("Alphanumeric character", c_is_alphanum('Z'));
    TEST("Reject non-alphanumeric", !c_is_alphanum('@'));

    // String classification
    TEST("Whitespace string", is_space("   \t\n"));
    TEST("Alphabetic string", is_alpha("Phoenix"));
    TEST("Numeric string", is_digit("123456"));
    TEST("Alphanumeric string", is_alphanum("Phoenix123"));
    TEST("Float string", is_float("123.456"));
    TEST("Reject alphabetic numeric string", !is_digit("123ABC"));

    // Character case conversion
    TEST("Character lowercase", c_to_lower('A') == 'a');
    TEST("Character uppercase", c_to_upper('z') == 'Z');

    // String case conversion
    strcopy(buffer, "pHeOnIx");

    TEST("String uppercase", to_upper(buffer));
    TEST("Uppercase contents", strcmp(buffer, "PHOENIX") == 0);
    TEST("String lowercase", to_lower(buffer));
    TEST("Lowercase contents", strcmp(buffer, "phoenix") == 0);

    fprint("\nSTRING RESULTS: %d passed, %d failed\n", passed, failed);
}

static void test_conversion(void) {
    fprint("\n=== CONVERSION TEST ===\n");

    int passed = 0;
    int failed = 0;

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
    bool all_tests = argc <= 1;

    // Parse test arguments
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

    fprint("\n=== STRESS TEST COMPLETE ===\n");
    return 0;
}
