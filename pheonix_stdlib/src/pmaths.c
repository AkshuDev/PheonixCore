// PMaths C Source file
#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pmaths.h>

const u16 EXP_MASK16 = 0x7C00U;
const u16 FRAC_MASK16 = 0x3FFU;
const u32 EXP_MASK32 = 0x7F800000U;
const u32 FRAC_MASK32 = 0x7FFFFFU;
const u64 EXP_MASK64 = 0x7FF0000000000000ULL;
const u64 FRAC_MASK64 = 0xFFFFFFFFFFFFFULL;
const u64 EXP_MASK128 = 0x7FFF000000000000ULL;
const u64 FRAC_INEXP_MASK128 = 0xFFFFFFFFFFFFULL;
const u64 EXP_MASK256 = 0x7FFFF80000000000ULL;
const u64 FRAC_INEXP_MASK256 = 0x7FFFFFFFFFFULL;

static FException last_fexception = (FException){0};

// Library only functions
bool __raise_fexception(FException fexception) {
	switch (fexception.value) {
		case FEXCEPTION_INVALID: break;
		case FEXCEPTION_DIVZERO: break;
		case FEXCEPTION_OVERFLOW: break;
		case FEXCEPTION_UNDERFLOW: break;
		case FEXCEPTION_INEXACT: break;
		default: return false;
	}

	last_fexception = fexception;
	if (!fexception.msg) last_fexception.msg = "<no message>";
	if (!fexception.function) last_fexception.function = "<unknown function>";

	return true;
}

__IFN FException get_fexception(void) {
	FException exception = last_fexception;
	last_fexception = (FException){0};

	return exception;
}

__IFN bool isnan16(float16 x) {
	u16 bits;
	copybuf(&bits, &x, sizeof(float16));
	return ((bits & EXP_MASK16) == EXP_MASK16) && ((bits & FRAC_MASK16) != 0);
}
__IFN bool isnan32(float32 x) {
	u32 bits;
	copybuf(&bits, &x, sizeof(float32));
	return ((bits & EXP_MASK32) == EXP_MASK32) && ((bits & FRAC_MASK32) != 0);
}
__IFN bool isnan64(float64 x) {
	u64 bits;
	copybuf(&bits, &x, sizeof(float64));
	return ((bits & EXP_MASK64) == EXP_MASK64) && ((bits & FRAC_MASK64) != 0);
}
__IFN bool isnan128(float128 x) {
	return ((x.bits[0] & EXP_MASK128) == EXP_MASK128) && ((x.bits[0] & FRAC_INEXP_MASK128) != 0 || x.bits[1] > 0);
}
__IFN bool isnan256(float256 x) {
	return ((x.bits[0] & EXP_MASK256) == EXP_MASK256) && ((x.bits[0] & FRAC_INEXP_MASK256) != 0 || x.bits[1] > 0 || x.bits[2] > 0 || x.bits[3] > 0);
}
__IFN bool isnan(double x) {return isnan64((float64)x); }
__IFN bool isnanf(float x) {return isnan32((float32)x); }

__IFN bool isinf16(float16 x) {
	u16 bits;
	copybuf(&bits, &x, sizeof(float16));
	return ((bits & EXP_MASK16) == EXP_MASK16) && ((bits & FRAC_MASK16) == 0);
}
__IFN bool isinf32(float32 x) {
	u32 bits;
	copybuf(&bits, &x, sizeof(float32));
	return ((bits & EXP_MASK32) == EXP_MASK32) && ((bits & FRAC_MASK32) == 0);
}
__IFN bool isinf64(float64 x) {
	u64 bits;
	copybuf(&bits, &x, sizeof(float64));
	return ((bits & EXP_MASK64) == EXP_MASK64) && ((bits & FRAC_MASK64) == 0);
}
__IFN bool isinf128(float128 x) {
	return ((x.bits[0] & EXP_MASK128) == EXP_MASK128) && ((x.bits[0] & FRAC_INEXP_MASK128) == 0 && x.bits[1] == 0);
}
__IFN bool isinf256(float256 x) {
	return ((x.bits[0] & EXP_MASK256) == EXP_MASK256) && ((x.bits[0] & FRAC_INEXP_MASK256) == 0 && x.bits[1] == 0 && x.bits[2] == 0 && x.bits[3] == 0);
}
__IFN bool isinf(double x) {return isinf64((float64)x); }
__IFN bool isinff(float x) {return isinf32((float32)x); }

__IFN bool isfinite16(float16 x) {
	u16 bits;
	copybuf(&bits, &x, sizeof(float16));
	return ((bits & EXP_MASK16) != EXP_MASK16);
}
__IFN bool isfinite32(float32 x) {
	u32 bits;
	copybuf(&bits, &x, sizeof(float32));
	return ((bits & EXP_MASK32) != EXP_MASK32);
}
__IFN bool isfinite64(float64 x) {
	u64 bits;
	copybuf(&bits, &x, sizeof(float64));
	return ((bits & EXP_MASK64) != EXP_MASK64);
}
__IFN bool isfinite128(float128 x) {
	return ((x.bits[0] & EXP_MASK128) != EXP_MASK128);
}
__IFN bool isfinite256(float256 x) {
	return ((x.bits[0] & EXP_MASK256) != EXP_MASK256);
}
__IFN bool isfinite(double x) {return isfinite64((float64)x); }
__IFN bool isfinitef(float x) {return isfinite32((float32)x); }
