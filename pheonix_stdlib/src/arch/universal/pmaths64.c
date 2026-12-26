// PMaths (`float64`/`double`) C Source file (Universal)
#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pmaths.h>

static const u64 EXP_MASK64 = 0x7FF0000000000000ULL;
static const u64 FRAC_MASK64 = 0xFFFFFFFFFFFFFULL;
static const u16 LARGEST_EXP64 = 0b11111111110;
// static const u64 LARGEST_FRAC64 = 0xFFFFFFFFFFFFFULL;

static const double EXP64_OVERFLOW_THRESHOLD = (double)709.782712893384;
static const double EXP64_UNDERFLOW_THRESHOLD = (double)-745.133219101941;

static bool _isfinite_wraise(float64 x, bool* raise_exception) {
	if (raise_exception) *raise_exception = false;

	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	if (exp <= LARGEST_EXP64) return true;
    const u64 frac = x.bits & FRAC_MASK64;
	if (frac == 0) return false; // Infinity

	const u64 QUIET_MASK = 0x0008000000000000ULL;
	if (x.bits & QUIET_MASK) return false; // qNaN

	if (raise_exception) *raise_exception = true; // sNaN
	return false;
}

static u64 _round_shift_right(u64 value, i64 shift, bool* inexact) {
	if (inexact) *inexact = false;

    if (shift < 1) return value;
    if (shift > (i64)((sizeof(u64)*8)-1)) {
		if (inexact && value != 0) *inexact = true;
		return 0;
	}

    u64 result = value >> shift;
    u64 remainder = value & ((1ULL << shift) - 1);
    u64 halfway = 1ULL << (shift - 1);

	if (inexact && remainder != 0) *inexact = true;
    if (remainder > halfway || (remainder == halfway && (result & 1))) result++;
    return result;
}

__IFN float64 ceil64(float64 x) {
	bool raise_exception = false;
	if (!_isfinite_wraise(x, &raise_exception)) {
		if (raise_exception) {
			__raise_fexception((FException){.function="ceil64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
			return FLOAT64_QUIET_NAN;
		}
		return x;
	}

	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

    if (e >= FLOAT64_FRACTION_BITS) return x;
    else if (e < 0) {
        if (exp == 0 && frac == 0) return x;

		__raise_fexception((FException){.function="ceil64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
		return sign ? (float64){.d=-0.0} : (float64){.d=1.0};
    }

    const u64 mask = (1ULL << (FLOAT64_FRACTION_BITS - e)) - 1;
    if ((x.bits & mask) == 0) return x;
	else __raise_fexception((FException){.function="ceil64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

    u64 trunc = x.bits & ~mask;
    if (!sign) trunc += mask + 1;

    x.bits = trunc;
    return x;
}
__IFN double ceil(double x) {return (ceil64((float64){.d=x})).d;}

__IFN float64 floor64(float64 x) {
	bool raise_exception = false;
	if (!_isfinite_wraise(x, &raise_exception)) {
		if (raise_exception) {
			__raise_fexception((FException){.function="floor64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
			return FLOAT64_QUIET_NAN;
		}
		return x;
	}

	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

    if (e >= FLOAT64_FRACTION_BITS) return x;
    else if (e < 0) {
        if (exp == 0 && frac == 0) return x;

		__raise_fexception((FException){.function="floor64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
        return sign ? (float64){.d=-1.0} : (float64){.d=0.0};
    }

    const u64 mask = (1ULL << (FLOAT64_FRACTION_BITS - e)) - 1;
    if ((x.bits & mask) == 0) return x;
	else __raise_fexception((FException){.function="floor64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

    u64 trunc = x.bits & ~mask;
    if (sign) trunc += mask + 1;

    x.bits = trunc;
    return x;
}
__IFN double floor(double x) {return (floor64((float64){.d=x})).d;}

__IFN float64 scalbn64(float64 x, i32 n) {
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) {
		if (frac == 0) return x; // Inf

		const u64 QUIET_MASK = 0x0008000000000000ULL;
		if (x.bits & QUIET_MASK) return x;
	
		__raise_fexception((FException){.function="scalbn64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		return FLOAT64_QUIET_NAN;
	} 
	
	if (n == 0) return x;
	else if ((exp < 1)) {
		if (frac < 1) return x; // x == +/-0.0

		// Subnormal input
		if (n > -1) {
			u32 top = 0;
			for (u64 t = frac; t > 1; t >>= 1) top++;

			i64 new_exp = (i64)top + n - (FLOAT64_FRACTION_BITS-1);
			if (new_exp > LARGEST_EXP64) {
				__raise_fexception((FException){.function="scalbn64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
				__raise_fexception((FException){.function="scalbn64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
				return sign ? FLOAT64_NEGATIVE_INFINITY : FLOAT64_INFINITY;
			} else if (new_exp >= 1) {
				u64 normalized = frac << (FLOAT64_FRACTION_BITS - top);
				x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | ((u64)new_exp << FLOAT64_FRACTION_BITS) | (normalized & FRAC_MASK64);
				return x;
			}

			u64 new_frac = frac << n;
			x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | new_frac;
			return x;
		}

		bool inexact = false;
		u64 new_frac = _round_shift_right(frac, -(i64)n, &inexact);
		
		if (inexact) {
			__raise_fexception((FException){.function="scalbn64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
			__raise_fexception((FException){.function="scalbn64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
		}

		x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | new_frac;
		return x;
	}

	i64 new_exp = (i64)exp + n;
	if (new_exp > LARGEST_EXP64) {
		__raise_fexception((FException){.function="scalbn64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
		__raise_fexception((FException){.function="scalbn64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
		return sign ? FLOAT64_NEGATIVE_INFINITY : FLOAT64_INFINITY;
	} else if (new_exp < 1) {
		// Subnormal
		i64 rshift = 1 - new_exp;
		u64 significand = (1ULL << FLOAT64_FRACTION_BITS) | frac;

		bool inexact = false;
		u64 new_frac = _round_shift_right(significand, rshift, &inexact);

		if (new_frac >= (1ULL << FLOAT64_FRACTION_BITS)) {
			if (inexact) __raise_fexception((FException){.function="scalbn64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

			x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | (1ULL << FLOAT64_FRACTION_BITS);
			return x;
		}

		if (inexact) {
			__raise_fexception((FException){.function="scalbn64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
			__raise_fexception((FException){.function="scalbn64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
		}

		x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | new_frac;
		return x;
	}

	x.bits = (x.bits & ~EXP_MASK64) | ((u64)new_exp << FLOAT64_FRACTION_BITS);
	return x;
}
__IFN double scalbn(double x, i32 n) {return (scalbn64((float64){.d=x}, n)).d;}

__IFN float64 exp64(float64 x) {
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) {
		if (frac == 0) {
			// Inf
			if (sign) return (float64)0.0;
			return x;
		}

		const u64 QUIET_MASK = 0x0008000000000000ULL;
		if (x.bits & QUIET_MASK) return x;
	
		__raise_fexception((FException){.function="exp64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		return FLOAT64_QUIET_NAN;
	}

	if ((x.bits & ~((u64)1 << ((sizeof(float64)*8)-1))) == 0) return (float64)1.0;
	if (x.d > EXP64_OVERFLOW_THRESHOLD) {
		__raise_fexception((FException){.function="exp64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
		__raise_fexception((FException){.function="exp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

		return FLOAT64_INFINITY;
	} else if (x.d < EXP64_UNDERFLOW_THRESHOLD)  {
		__raise_fexception((FException){.function="exp64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
		__raise_fexception((FException){.function="exp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

		return (float64)0.0;
	}

	const double INV_LN2 = 1.44269504088896340736;
    const double LN2_HI = 0.69314718036912381649;
    const double LN2_LO = 1.90821492927058770002e-10;

	double z = x.d * INV_LN2;
    i32 k = (i32)(z + (z >= 0.0 ? 0.5 : -0.5));
	
    double r = x.d - (double)k * LN2_HI;
    r -= (double)k * LN2_LO;

    // Polynomial approximation of exp(r)
    // Taylor polynomial, degree 12
    double p = 1.0 / 479001600.0; // 1 / 12!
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

    double result = 1.0 + r * p;

	float64 output = scalbn64((float64){.d=result}, k); // result * 2^k
	__raise_fexception((FException){.function="exp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
	return output;
}
__IFN double exp(double x) {return (exp64((float64){.d=x})).d;}
