// PMaths (`float64`/`double`) C Source file (for x86_64)
#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pmaths.h>

__IFN bool isnan(double x) {
	u64 bits = 0;
	copybuf(&bits, &x, sizeof(double));

	// Check exponent bits
	u16 exp = (u16)((bits >> DOUBLE_FRACTION_BITS) & 0x7FF); // 0x7FF = 11 bits with value '1'
	const u16 nan_exp = 0b11111111111;
	if (exp != nan_exp) return false;

	if (bits & 0x10000000000000 || bits & 0x1) return true; // 0x10000000000000 = 0b1<52 zeroes>
	return false;
}

__IFN double ceil(double x) {


	__asm__ volatile(
		"roundsd xmm0, xmm0, 0x0A"
	)
}