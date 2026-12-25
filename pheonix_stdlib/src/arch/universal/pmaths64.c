// PMaths (`float64`/`double`) C Source file (for x86_64)
#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pmaths.h>

const u64 EXP_MASK64 = 0x7FF0000000000000ULL;
const u64 FRAC_MASK64 = 0xFFFFFFFFFFFFFULL;

static bool _isfinite_wraise(float64 x, bool* raise_exception) {
	if (raise_exception) *raise_exception = false;
	if (isfinite64(x)) return true;

	u64 bits;
	copybuf(&bits, &x, sizeof(float64));

	const u64 QUIET_MASK = 0x0008000000000000ULL;
	if (bits & QUIET_MASK) return false;

	if (raise_exception) *raise_exception = true;
	return false;
}

__IFN float64 ceil64(float64 x) {
	bool raise_exception = false;
	if (!_isfinite_wraise(x, &raise_exception)) {
		if (raise_exception)
			__raise_fexception((FException){.function="ceil64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		return x;
	}

	const u64 bits;
    copybuf((void*)&bits, &x, sizeof(bits));

	const u8 sign = (u8)((bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((bits & EXP_MASK64) >> (FLOAT64_FRACTION_BITS + 1));
	const u64 frac = (bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

    if (e >= FLOAT64_FRACTION_BITS) return x;
    else if (e < 0) {
        if (exp == 0 && frac == 0) return x;
        return sign ? (float64)0.0 : (float64)1.0;
    }

    const u64 mask = (1ULL << (FLOAT64_FRACTION_BITS - e)) - 1;
    if ((bits & mask) == 0) return x;

    u64 trunc = bits & ~mask;
    if (!sign) trunc += mask + 1;

    copybuf(&x, &trunc, sizeof(x));
    return x;
}
__IFN double ceil(double x) {return (double)ceil64((float64)x);}

__IFN float64 floor64(float64 x) {
	bool raise_exception = false;
	if (!_isfinite_wraise(x, &raise_exception)) {
		if (raise_exception)
			__raise_fexception((FException){.function="floor64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		return x;
	}

	const u64 bits;
    copybuf((void*)&bits, &x, sizeof(bits));

	const u8 sign = (u8)((bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((bits & EXP_MASK64) >> (FLOAT64_FRACTION_BITS + 1));
	const u64 frac = (bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

    if (e >= FLOAT64_FRACTION_BITS) return x;
    else if (e < 0) {
        if (exp == 0 && frac == 0) return x;
        return sign ? (float64)-1.0 : (float64)0.0;
    }

    const u64 mask = (1ULL << (FLOAT64_FRACTION_BITS - e)) - 1;
    if ((bits & mask) == 0) return x;

    u64 trunc = bits & ~mask;
    if (sign) trunc += mask + 1;

    copybuf(&x, &trunc, sizeof(x));
    return x;
}
__IFN double floor(double x) {return (double)floor64((float64)x);}

__IFN float64 exp(float64 x) {
	const u64 bits;
    copybuf((void*)&bits, &x, sizeof(bits));

	const u8 sign = (u8)((bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((bits & EXP_MASK64) >> (FLOAT64_FRACTION_BITS + 1));
	const u64 frac = (bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

	if (exp == 0b11111111111) {
		if (frac == 0) {
			// Inf
			if (sign) return (float64)0.0;
			return x;
		}

		const u64 QUIET_MASK = 0x0008000000000000ULL;
		if (bits & QUIET_MASK) return x;
	
		__raise_fexception((FException){.function="exp", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		return x;
	}

	if ((bits & ~((u64)1 << (sizeof(float64)-1))) == 0) return (float64)1.0;
	if (x > (float64)709.782712893384) return FLOAT64_INFINITY;
    if (x < (float64)-745.133219101941) return 0.0;

	const float64 INV_LN2 = 1.44269504088896340736;
    const float64 LN2_HI = 0.69314718036912381649;
    const float64 LN2_LO = 1.90821492927058770002e-10;

	float64 z = x * INV_LN2;

    i32 k = (i32)(z + (z >= 0.0 ? 0.5 : -0.5));
	
    float64 r = x - (float64)k * LN2_HI;
    r -= (float64)k * LN2_LO;

    // Polynomial approximation of exp(r)
    // Taylor polynomial, degree 12
    float64 p = 1.0 / 479001600.0; // 1 / 12!
    p = 1.0 / 39916800.0 + r * p; // 1 / 11!
    p = 1.0 / 3628800.0 + r * p; // 1 / 10!
    p = 1.0 / 362880.0 + r * p; // 1 / 9!
    p = 1.0 / 40320.0 + r * p; // 1 / 8!
    p = 1.0 / 5040.0 + r * p; // 1 / 7!
    p = 1.0 / 720.0 + r * p; // 1 / 6!
    p = 1.0 / 120.0 + r * p; // 1 / 5!
    p = 1.0 / 24.0 + r * p; // 1 / 4!
    p = 1.0 / 6.0 + r * p; // 1 / 3!
    p = 1.0 / 2.0 + r * p; // 1 / 2!
    p = 1.0 + r * p; // 1 / 1!

    float64 result = 1.0 + r * p;

    // result * 2^k
    return result * scalbn(1.0, k);
}