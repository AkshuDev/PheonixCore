// PString C Source file (Universal)

#define __IPSTDLIB_BUILD
#include <pstdlib.h>

__IFN bool copybuf(void* restrict dest, const void* restrict source, usize_t size) {
    if (size == 0) return true;
    else if (!source || !dest) return false;

    byte_t* dst = (byte_t*)dest;
	uptr_t dst_uptr = (uptr_t)dest;
	uptr_t src_uptr = (uptr_t)source;
	const byte_t* src = (const byte_t*)source;

    if (size < 32) {
        for (usize_t i = 0; i < size; i++) dst[i] = src[i];
        return true;
    }

	uptr_t mask = (sizeof(u64) - 1);
	usize_t remain = size;
    usize_t i = 0;

    if (((dst_uptr ^ src_uptr) & mask) == 0) {
        usize_t to_align = (usize_t)((-dst_uptr) & mask);

        if (to_align > size) to_align = size;
        for (; i < to_align; i++) dst[i] = src[i];

		remain -= to_align;
		if (remain >= sizeof(u64)) {
			u64* wd = (u64*)(dst + i);
			const u64* ws = (const u64*)(src + i);

			usize_t words = remain / sizeof(u64);
			while (words >= 4) {
				wd[0] = ws[0];
				wd[1] = ws[1];
				wd[2] = ws[2];
				wd[3] = ws[3];
				ws += 4;
				wd += 4;
				words -= 4;
			}

			while (words--) *wd++ = *ws++;
        	i += (remain / sizeof(u64)) * sizeof(u64);
		}
	}

    for (; i < size; i++) dst[i] = src[i];
    return true;
}

__IFN bool fillbuf(void* buf, byte_t value, usize_t size) {
    if (size == 0) return true;
    else if (!buf) return false;

    byte_t* dest = (byte_t*)buf;

    if (size < 32) {
        for (usize_t i = 0; i < size; i++)
            dest[i] = value;
        return true;
    }

    uptr_t p = ((uptr_t)dest) & (sizeof(u64) - 1);
    usize_t i = 0;
    if (p) {
        uptr_t to_align = (sizeof(u64) - p) & (sizeof(u64) - 1);
        if (to_align > size) to_align = size;
        for (; i < to_align; i++) dest[i] = value;
    }

    usize_t remain = size - i;
    if (remain >= sizeof(u64)) {
        u64 pat = (u64)value * (u64)0x0101010101010101ULL;
        u64* wd = (u64*)(dest + i);
        usize_t words = remain / sizeof(u64);
        while (words >= 4) {
            wd[0] = pat;
            wd[1] = pat;
            wd[2] = pat;
            wd[3] = pat;
            wd += 4;
            words -= 4;
        }
        while (words--) {
            *wd++ = pat;
        }
        i += ((size - i) / sizeof(u64)) * sizeof(u64);
    }

    for (; i < size; i++) dest[i] = value;
    return true;
}

__IFN bool movebuf(void* dest, const void* source, usize_t size) {
    if (size == 0) return true;
    if (!dest || !source) return false;

    byte_t* dst = (byte_t*)dest;
    const byte_t* src = (const byte_t*)source;
    if (dst == src) return true;

    uptr_t d = (uptr_t)dst;
    uptr_t s = (uptr_t)src;

    if (d < s || d - s >= size) return copybuf(dest, source, size);
    for (usize_t i = size; i > 0; i--) dst[i - 1] = src[i - 1];

    return true;
}

__IFN int cmpbuf(const void* a, const void* b, usize_t size) {
	if (!a || !b) return INT_MIN;
	if (size == 0) return 0;

    const byte_t* x = (const byte_t*)a;
    const byte_t* y = (const byte_t*)b;

    for (usize_t i = 0; i < size; i++) if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}

__IFN usize_t strlen(const char* str) {
	if (!str) return 0;
	
    const char* s = str;
    while (*s) s++;
    return s - str;
}
