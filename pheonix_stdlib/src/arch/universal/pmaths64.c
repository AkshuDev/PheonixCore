// PMaths (`float64`/`double`) C Source file (Universal)
#define __IPSTDLIB_BUILD
#include <pstdlib.h>
#include <pmaths.h>

static const u64 SIGN_MASK64 = 0x8000000000000000ULL;
static const u64 QUIET_MASK64 = 0x0008000000000000ULL;
static const u64 EXP_MASK64 = 0x7FF0000000000000ULL;
static const u64 FRAC_MASK64 = 0xFFFFFFFFFFFFFULL;
static const u16 LARGEST_EXP64 = 0b11111111110;
// static const u64 LARGEST_FRAC64 = 0xFFFFFFFFFFFFFULL;

static const double EXP64_OVERFLOW_THRESHOLD = (double)709.782712893384;
static const double EXP64_UNDERFLOW_THRESHOLD = (double)-745.133219101941;

static const double INV_LN2 = 1.44269504088896340736;
static const double LN2_HI = 0.69314718036912381649;
static const double LN2_LO = 1.90821492927058770002e-10;

static const double _2_POW_52 = 4503599627370496.0;

static const double SQRT2 = 1.41421356237309504880;
static const double SQRT1_2 = 0.70710678118654752440;
static const double SQRT3_2 = 0.86602540378443864676;

static const double PI = 3.14159265358979323846;

static const double INV_PI_OVER_2 = 0.63661977236758134308;
static const double PI_OVER_2_HI = 1.57079632679489655800;
static const double PI_OVER_2_LO = 6.12323399573676603587e-17;
static const double PI_OVER_2_MI = 6.07710050650619224932e-11;

static const double PI_OVER_6 = 0.52359877559829887308;
static const double PI_OVER_4 = 0.78539816339744830962;
static const double PI_OVER_3 = 1.04719755119659774615;
static const double PI_OVER_2 = 1.57079632679489661923;

static const double ATAN_3PI_OVER_4 = 2.35619449019234492885;

static const double S1 = -1.66666666666666324348e-01;
static const double S2 = 8.33333333332248946124e-03;
static const double S3 = -1.98412698298579493134e-04;
static const double S4 = 2.75573137070700676789e-06;
static const double S5 = -2.50507602534068634195e-08;
static const double S6 = 1.58969099521155010221e-10;
static const double C1 = 4.16666666666666019037e-02;
static const double C2 = -1.38888888888741095749e-03;
static const double C3 = 2.48015872894767294178e-05;
static const double C4 = -2.75573143513906633035e-07;
static const double C5 = 2.08757232129817482790e-09;
static const double C6 = -1.13596475577881948265e-11;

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

static i32 _round_nearest_even_i32(double x) {
    i32 n = (i32)x;
    double fraction = x - (double)n;

    if (fraction > 0.5 || (fraction == 0.5 && n % 2 != 0)) n++;
	else if (fraction < -0.5 || (fraction == -0.5 && n % 2 != 0)) n--;
    return n;
}

__IFN float64 ceil64(float64 x) {
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

	if (exp == 0b11111111111) {
		if (frac == 0) return x; // Inf
		if (x.bits & QUIET_MASK64) return x;
	
		__raise_fexception((FException){.function="ceil64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	}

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
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);
    const i32 e = (i32)exp - FLOAT64_EXP_BIAS;

	if (exp == 0b11111111111) {
		if (frac == 0) return x; // Inf
		if (x.bits & QUIET_MASK64) return x;
	
		__raise_fexception((FException){.function="floor64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	}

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
		if (x.bits & QUIET_MASK64) return x;
	
		__raise_fexception((FException){.function="scalbn64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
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
			if (sign) return (float64){.d=0.0};
			return x;
		}
		if (x.bits & QUIET_MASK64) return x;
	
		__raise_fexception((FException){.function="exp64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	}

	if ((x.bits & ~((u64)1 << ((sizeof(float64)*8)-1))) == 0) return (float64)1.0;
	if (x.d > EXP64_OVERFLOW_THRESHOLD) {
		__raise_fexception((FException){.function="exp64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
		__raise_fexception((FException){.function="exp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

		return FLOAT64_INFINITY;
	} else if (x.d < EXP64_UNDERFLOW_THRESHOLD)  {
		__raise_fexception((FException){.function="exp64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
		__raise_fexception((FException){.function="exp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});

		return (float64){.d=0.0};
	}

	double z = x.d * INV_LN2;
    i32 k = _round_nearest_even_i32(z);
	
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

__IFN float64 log64(float64 x) {
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0) {
			if (sign) { // -Inf
				__raise_fexception((FException){.function="log64", .msg="Argument 'x' is invalid", .value=FEXCEPTION_INVALID});
				return FLOAT64_QUIET_NAN;
			}
			return x; // +Inf
		}
		if (x.bits & QUIET_MASK64) return x; // qNaN
	
		// sNaN
		__raise_fexception((FException){.function="log64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	} else if (exp == 0x0 && frac == 0x0) { // (+/-)0.0
		__raise_fexception((FException){.function="log64", .msg="Attempted log with argument 'x' as +/-0.0", .value=FEXCEPTION_DIVZERO});
		return FLOAT64_NEGATIVE_INFINITY;
	} else if (sign) { // -finite
		__raise_fexception((FException){.function="log64", .msg="Argument 'x' is invalid", .value=FEXCEPTION_INVALID});
		return FLOAT64_QUIET_NAN;
	} else if (x.d == 1.0) return (float64){.d=0.0};
	
	i64 e = 0;
	double m = 0.0;
	if (exp == 0x0) { // frac != 0x0 since we already test it with 0x0 above : (+/-)0.0
		u32 top = 0;
		for (u64 t = frac; t > 1; t >>= 1) top++;

		e = (i64)top - 1074;
		
		u64 normalized = frac << (FLOAT64_FRACTION_BITS - top);
		m = 1.0 + (double)(normalized & FRAC_MASK64) / _2_POW_52;
	} else {
		e = (i64)exp - FLOAT64_EXP_BIAS;
		m = 1.0 + (double)frac / _2_POW_52;
	}

	if (m > SQRT2) {
    	m *= 0.5;
    	e++;
	}

	double t = (m - 1.0) / (m + 1.0);
	double t2 = t * t;

	double p = 1.0 / 39.0;
	for (i32 i = 18; i >= 1; i -= 1) p = (1.0 / (double)(2*i + 1)) + t2 * p;
	p = 1.0 + t2 * p;

	double log_m = 2.0 * t * p;
	double result = (double)e * LN2_HI;
	result += log_m;
	result += (double)e * LN2_LO;

	__raise_fexception((FException){.function="log64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
    return (float64){.d=result};
}
__IFN double log(double x) {return (log64((float64){.d=x})).d;}

__IFN float64 pow64(float64 x, float64 e) {
    const u8 xsign = (u8)((x.bits & SIGN_MASK64) != 0);
    const u16 xexp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 xfrac = x.bits & FRAC_MASK64;

    const u8 ysign = (u8)((e.bits & SIGN_MASK64) != 0);
    const u16 yexp = (u16)((e.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 yfrac = e.bits & FRAC_MASK64;

    const u8 xnan = (xexp == 0b11111111111 && xfrac != 0);
    const u8 ynan = (yexp == 0b11111111111 && yfrac != 0);

    const u8 xsnan = xnan && !(x.bits & QUIET_MASK64);
    const u8 ysnan = ynan && !(e.bits & QUIET_MASK64);

    const u8 xinf = (xexp == 0b11111111111 && xfrac == 0);
    const u8 yinf = (yexp == 0b11111111111 && yfrac == 0);

    const u8 xzero = (xexp == 0 && xfrac == 0);
    const u8 yzero = (yexp == 0 && yfrac == 0);

    const u8 xone = (x.bits == 0x3FF0000000000000ULL);
    const u8 xmone = (x.bits == 0xBFF0000000000000ULL);

	if (xsnan || ysnan) __raise_fexception((FException){.function="pow64", .msg="Argument 'x'/'e' is NaN", .value=FEXCEPTION_INVALID});
	
	if (yzero) return (float64){.d=1.0};
	if (xone) return (float64){.d=1.0};
	
	if (xnan) {x.bits |= QUIET_MASK64; return x;}
    if (ynan) {e.bits |= QUIET_MASK64; return e;}

	u8 y_integer = 0;
    u8 y_odd = 0;

    if (!yinf && yexp != 0) {
        const i64 e = (i64)yexp - FLOAT64_EXP_BIAS;

        if (e >= 0) {
            if (e > 52) { // Every representable integer above 2^53 is even
                y_integer = 1;
                y_odd = 0;
            } else {
                const u64 significand = (1ULL << FLOAT64_FRACTION_BITS) | yfrac;
                const u32 shift = (u32)(FLOAT64_FRACTION_BITS - e);
                const u64 fractional_mask = (1ULL << shift) - 1ULL;

                if ((significand & fractional_mask) == 0) {
                    y_integer = 1;
                    y_odd = (u8)((significand >> shift) & 1ULL);
                }
            }
        }
    }

	if (xmone) {
        if (yinf) return (float64){.d=1.0};
        return (float64){.d=(y_odd ? -1.0 : 1.0)};
    }

	if (yinf) {
        const u64 abs_x_bits = x.bits & ~SIGN_MASK64;
        const double abs_x = ((float64){.bits=abs_x_bits}).d;

        if (abs_x == 1.0) return (float64){.d=1.0};
        if ((!ysign && abs_x > 1.0) || (ysign && abs_x < 1.0)) return FLOAT64_INFINITY;

        return (float64){.d=0.0};
    }
	
	if (xzero) {
        if (!ysign) return (float64){.bits=((xsign && y_odd) ? SIGN_MASK64 : 0ULL)};
        __raise_fexception((FException){.function="pow64", .msg="Zero raised to a negative power", .value=FEXCEPTION_DIVZERO});
        return (float64){.bits=(((xsign && y_odd) ? SIGN_MASK64 : 0ULL) | EXP_MASK64)};
    }

    if (xinf) {
        if (!ysign) return (float64){.bits=(((xsign && y_odd) ? SIGN_MASK64 : 0ULL) | EXP_MASK64)};
        return (float64){.bits=((xsign && y_odd) ? SIGN_MASK64 : 0ULL)};
    }

    if (xsign && !y_integer) {
        __raise_fexception((FException){.function="pow64", .msg="Argument 'x' is negative with non-integer exponent", .value=FEXCEPTION_INVALID});
        return FLOAT64_QUIET_NAN;
    }

	if (y_integer) {
		i64 exponent = (i64)e.d;
		if (exponent < 0) exponent = -exponent;
		
		u8 negative_result = xsign && y_odd;

		float64 base = x;
		base.bits &= ~SIGN_MASK64;

		float64 result = {.d=1.0};
		while (exponent > 0) {
			if (exponent & 1) result.d *= base.d;
			exponent >>= 1;
			if (exponent) base.d *= base.d;
		}

		if (ysign) result.d = 1.0 / result.d;
		if (negative_result) result.bits ^= SIGN_MASK64;
		return result;
	}

    float64 abs_x = x;
    abs_x.bits &= ~SIGN_MASK64;

    float64 result = exp64((float64){.d=(e.d * log64(abs_x).d)});
    if (xsign && y_odd) result.bits ^= SIGN_MASK64;
    return result;
}
__IFN double pow(double x, double e) {return (pow64((float64){.d=x}, (float64){.d=e})).d;}

__IFN float64 sin64(float64 x) {
	const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0) {
			__raise_fexception((FException){.function="sin64", .msg="Argument 'x' is invalid", .value=FEXCEPTION_INVALID});
			return FLOAT64_QUIET_NAN;
		}
		if (x.bits & QUIET_MASK64) return x; // qNaN
	
		// sNaN
		__raise_fexception((FException){.function="sin64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	} else if (exp == 0x0 && frac == 0x0) return x; // (+/-)0.0

	double a = ((float64){.bits=x.bits & ~SIGN_MASK64}).d;
	double result = 0.0;

    if (a == PI_OVER_6) {
    	result = 0.5;
		
		precomputed_return: {
			if (sign) result = -result;
			return (float64){.d=result};
		}
	} else if (a == PI_OVER_4) {
		result = SQRT1_2;
		goto precomputed_return;
	} else if (a == PI_OVER_3) {
		result = SQRT3_2;
		goto precomputed_return;
	} else if (a == PI_OVER_2) {
		result = 1.0;
		goto precomputed_return;
	}

	double z = a * INV_PI_OVER_2;
    i32 k = _round_nearest_even_i32(z);

    double kd = (double)k;
    double r = a - kd * PI_OVER_2_HI;
    r -= kd * PI_OVER_2_MI;
    r -= kd * PI_OVER_2_LO;

	double zz = r * r;
    double sp = S6;
    sp = S5 + zz * sp;
    sp = S4 + zz * sp;
    sp = S3 + zz * sp;
    sp = S2 + zz * sp;
    sp = S1 + zz * sp;
    double sin_r = r + (r * zz) * sp;

	double cp = C6;
    cp = C5 + zz * cp;
    cp = C4 + zz * cp;
    cp = C3 + zz * cp;
    cp = C2 + zz * cp;
    cp = C1 + zz * cp;
    double cos_r = 1.0 - (zz * 0.5 - zz * zz * cp);

	switch ((u32)k & 3U) {
        case 0: result = sin_r; break;
        case 1: result = cos_r; break;
        case 2: result = -sin_r; break;
        default: result = -cos_r; break;
    }

	if (sign) result = -result;

	__raise_fexception((FException){.function="sin64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
	return (float64){.d=result};
}
__IFN double sin(double x) {return (sin64((float64){.d=x})).d;}

__IFN float64 cos64(float64 x) {
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0) {
			__raise_fexception((FException){.function="cos64", .msg="Argument 'x' is invalid", .value=FEXCEPTION_INVALID});
			return FLOAT64_QUIET_NAN;
		}
		if (x.bits & QUIET_MASK64) return x; // qNaN
	
		// sNaN
		__raise_fexception((FException){.function="cos64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	}

	double a = ((float64){.bits=x.bits & ~SIGN_MASK64}).d;
	double result = 0.0;

    if (a == 0.0) {
        result = 1.0;
        return (float64){.d=result};
    } else if (a == PI_OVER_6) {
        result = SQRT3_2;
        return (float64){.d=result};
    } else if (a == PI_OVER_4) {
        result = SQRT1_2;
        return (float64){.d=result};
    } else if (a == PI_OVER_3) {
        result = 0.5;
        return (float64){.d=result};
    } else if (a == PI_OVER_2) {
        result = 0.0;
        return (float64){.d=result};
    }

	double z = a * INV_PI_OVER_2;
    i32 k = _round_nearest_even_i32(z);

    double kd = (double)k;
    double r = a - kd * PI_OVER_2_HI;
    r -= kd * PI_OVER_2_MI;
    r -= kd * PI_OVER_2_LO;

	double zz = r * r;
    double sp = S6;
    sp = S5 + zz * sp;
    sp = S4 + zz * sp;
    sp = S3 + zz * sp;
    sp = S2 + zz * sp;
    sp = S1 + zz * sp;
    double sin_r = r + (r * zz) * sp;

	double cp = C6;
    cp = C5 + zz * cp;
    cp = C4 + zz * cp;
    cp = C3 + zz * cp;
    cp = C2 + zz * cp;
    cp = C1 + zz * cp;
    double cos_r = 1.0 - (zz * 0.5 - zz * zz * cp);

	switch ((u32)k & 3U) {
        case 0: result = cos_r; break;
        case 1: result = -sin_r; break;
        case 2: result = -cos_r; break;
        default: result = sin_r; break;
    }

	__raise_fexception((FException){.function="cos64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
	return (float64){.d=result};
}
__IFN double cos(double x) {return (cos64((float64){.d=x})).d;}

__IFN float64 tan64(float64 x) {
    float64 s = sin64(x);
    float64 c = cos64(x);
    return (float64){.d=(s.d / c.d)};
}
__IFN double tan(double x) {return (tan64((float64){.d=x})).d;}

__IFN float64 cot64(float64 x) {
    float64 s = sin64(x);
    float64 c = cos64(x);
    return (float64){.d=(c.d / s.d)};
}
__IFN double cot(double x) {return (cot64((float64){.d=x})).d;}

__IFN float64 sec64(float64 x) {
    float64 c = cos64(x);
    return (float64){.d=(1.0 / c.d)};
}
__IFN double sec(double x) {return (sec64((float64){.d=x})).d;}

__IFN float64 cosec64(float64 x) {
    float64 s = sin64(x);
    return (float64){.d=(1.0 / s.d)};
}
__IFN double cosec(double x) {return (cosec64((float64){.d=x})).d;}

__IFN float64 atan64(float64 x) {
    const u8 sign = (u8)((x.bits >> ((sizeof(float64)*8)-1)) & 0x1);
	const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
	const u64 frac = (x.bits & FRAC_MASK64);

	if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0) return (float64){.d=(sign ? -PI_OVER_2 : PI_OVER_2)};
		if (x.bits & QUIET_MASK64) return x; // qNaN
	
		// sNaN
		__raise_fexception((FException){.function="atan64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	} else if (exp == 0x0 && frac == 0x0) return x; // (+/-)0.0

	static const double AT[] = {
        3.33333333333329318027e-01,
       	-1.99999999998764832476e-01,
    	1.42857142725034663711e-01,
       	-1.11111104054623557880e-01,
        9.09088713343650656196e-02,
       	-7.69187620504482999495e-02,
        6.66107313738753120669e-02,
       	-5.83357013379057348645e-02,
        4.97687799461593236017e-02,
       	-3.65315727442169155270e-02,
        1.62858201153657823623e-02
    };

    double a = x.d;
    double abs_a = sign ? -a : a;
    double result;

    if (abs_a <= 0.4375) {
		double z = abs_a * abs_a;
		double w = z * z;
		double s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
		double s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));
        result = abs_a - abs_a * (s1 + s2);
    } else if (abs_a <= 1.0) {
        double t = (abs_a - 1.0) / (abs_a + 1.0);

		double z = t * t;
		double w = z * z;
		double s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
		double s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));
        result = PI_OVER_4 + (t - t * (s1 + s2));
    } else {
		double t = 1.0 / abs_a;

		double z = t * t;
		double w = z * z;
		double s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
		double s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));
		result = PI_OVER_2 - (t - t * (s1 + s2));
    }

    if (sign) result = -result;

    __raise_fexception((FException){.function="atan64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
    return (float64){.d=result};
}
__IFN double atan(double x) {return (atan64((float64){.d=x})).d;}

__IFN float64 atan2_64(float64 y, float64 x) {
	const u8 xsign = (u8)((x.bits & SIGN_MASK64) != 0);
    const u16 xexp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 xfrac = x.bits & FRAC_MASK64;

    const u8 ysign = (u8)((y.bits & SIGN_MASK64) != 0);
    const u16 yexp = (u16)((y.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 yfrac = y.bits & FRAC_MASK64;

    const u8 xnan = (xexp == 0b11111111111 && xfrac != 0);
    const u8 ynan = (yexp == 0b11111111111 && yfrac != 0);

    const u8 xsnan = xnan && !(x.bits & QUIET_MASK64);
    const u8 ysnan = ynan && !(y.bits & QUIET_MASK64);

    const u8 xinf = (xexp == 0b11111111111 && xfrac == 0);
    const u8 yinf = (yexp == 0b11111111111 && yfrac == 0);

    const u8 xzero = (xexp == 0 && xfrac == 0);
    const u8 yzero = (yexp == 0 && yfrac == 0);

    // NaN handling
	if (xsnan || ysnan) __raise_fexception((FException){.function="atan2_64", .msg="Argument 'x'/'y' is NaN", .value=FEXCEPTION_INVALID});
	if (xnan) {x.bits |= QUIET_MASK64; return x;}
    if (ynan) {y.bits |= QUIET_MASK64; return y;}

    if (xzero && yzero) {
        if (!xsign) return y;
        return (float64){.d=(ysign ? -PI : PI)};
    }
    if (yzero) {
        if (!xsign) return y;
        return (float64){.d=(ysign ? -PI : PI)};
    }
    if (xzero) return (float64){.d=(ysign ? -PI_OVER_2 : PI_OVER_2)};

    if (xinf && yinf) {
        if (!xsign) return (float64){.d=(ysign ? -PI_OVER_4 : PI_OVER_4)};
        return (float64){.d=(ysign ? -ATAN_3PI_OVER_4 : ATAN_3PI_OVER_4)};
    }
    if (yinf) return (float64){.d=(ysign ? -PI_OVER_2 : PI_OVER_2)};
    if (xinf) {
        if (!xsign) return (float64){.d=(ysign ? -0.0 : 0.0)};
        return (float64){.d=(ysign ? -PI : PI)};
    }

    double ay = (y.d < 0.0) ? -y.d : y.d;
    double ax = (x.d < 0.0) ? -x.d : x.d;

    double angle;

    if (ay <= ax) {
        angle = atan64((float64){.d=(ay / ax)}).d;
    } else {
        angle = PI_OVER_2 - atan64((float64){.d=(ax / ay)}).d;
    }

    if (xsign) angle = PI - angle;
    if (ysign) angle = -angle;

    return (float64){.d = angle};
}
__IFN double atan2(double y, double x) {return atan2_64((float64){.d=y}, (float64){.d=x}).d;}

__IFN float64 ldexp64(float64 x, i32 e) {
	const u8 sign = (u8)((x.bits & SIGN_MASK64) >> ((sizeof(float64)*8)-1));
    const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 frac = x.bits & FRAC_MASK64;

    if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0 || (x.bits & QUIET_MASK64)) return x; // Inf/qNaN
	
		// sNaN
		__raise_fexception((FException){.function="ldexp64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	} else if (exp == 0x0 && frac == 0x0) return x; // (+/-)0.0
	
	if (e == 0) return x;
	
    if (exp < 1) {
		// Subnormal
        u32 top = 0;
        for (u64 t = frac; t > 1; t >>= 1) top++;

        i64 new_exp = (i64)top + e - (FLOAT64_FRACTION_BITS - 1);
        if (new_exp > LARGEST_EXP64) {
            __raise_fexception((FException){.function="ldexp64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
            __raise_fexception((FException){.function="ldexp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
            return sign ? FLOAT64_NEGATIVE_INFINITY : FLOAT64_INFINITY;
        } else if (new_exp > 0) {
			u64 normalized = frac << (FLOAT64_FRACTION_BITS - top);
			x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | ((u64)new_exp << FLOAT64_FRACTION_BITS) | (normalized & FRAC_MASK64);
			return x;
		} else if (e > 0) {
            u32 shift = (u32)e;
            x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | (frac << shift);
            return x;
        }

        bool inexact = false;
        u64 new_frac = _round_shift_right(frac, -(i64)e, &inexact);
        if (inexact) {
            __raise_fexception((FException){.function="ldexp64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
            __raise_fexception((FException){.function="ldexp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
        }

        x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | new_frac;
        return x;
    }

	i64 new_exp = (i64)exp + e;
    if (new_exp > LARGEST_EXP64) {
        __raise_fexception((FException){.function="ldexp64", .msg="Result overflowed", .value=FEXCEPTION_OVERFLOW});
        __raise_fexception((FException){.function="ldexp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
        return sign ? FLOAT64_NEGATIVE_INFINITY : FLOAT64_INFINITY;
    }

    if (new_exp < 1) {
        i64 rshift = 1 - new_exp;
        u64 significand = (1ULL << FLOAT64_FRACTION_BITS) | frac;

        bool inexact = false;
        u64 new_frac = _round_shift_right(significand, rshift, &inexact);

        if (new_frac >= (1ULL << FLOAT64_FRACTION_BITS)) {
            if (inexact) __raise_fexception((FException){.function="ldexp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
            x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | (1ULL << FLOAT64_FRACTION_BITS);
            return x;
        }

        if (inexact) {
            __raise_fexception((FException){.function="ldexp64", .msg="Result underflowed", .value=FEXCEPTION_UNDERFLOW});
            __raise_fexception((FException){.function="ldexp64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
        }

        x.bits = ((u64)sign << ((sizeof(float64)*8)-1)) | new_frac;
        return x;
    }

    x.bits = (x.bits & ~EXP_MASK64) | ((u64)new_exp << FLOAT64_FRACTION_BITS);
    return x;
}
__IFN double ldexp(double x, i32 e) {return (ldexp64((float64){.d=x}, e)).d;}

__IFN float64 round64(float64 x) {
    const u8 sign = (u8)((x.bits & SIGN_MASK64) >> ((sizeof(float64)*8)-1));
    const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 frac = x.bits & FRAC_MASK64;

    if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0 || (x.bits & QUIET_MASK64)) return x; // Inf/qNaN
	
		// sNaN
		__raise_fexception((FException){.function="round64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	}

    if (exp >= FLOAT64_EXP_BIAS + FLOAT64_FRACTION_BITS) return x;
    if (exp < FLOAT64_EXP_BIAS) {
        if (exp == FLOAT64_EXP_BIAS - 1) {
            // |x| >= 0.5, round away from zero
            return (float64){.d=(sign ? -1.0 : 1.0)};
        }
        return (float64){.bits=(x.bits & SIGN_MASK64)};
    }

    const u32 shift = FLOAT64_FRACTION_BITS - (exp - FLOAT64_EXP_BIAS);
    const u64 mask = (1ULL << shift) - 1;
    const u64 remainder = x.bits & mask;
    if (remainder == 0) return x;

    x.bits &= ~mask;
    if (remainder >= (1ULL << (shift - 1))) x.bits += 1ULL << shift;
    return x;
}
__IFN double round(double x) {return (round64((float64){.d=x})).d;}

__IFN float64 sqrt64(float64 x) {
    const u8 sign = (u8)((x.bits & SIGN_MASK64) >> ((sizeof(float64)*8)-1));
    const u16 exp = (u16)((x.bits & EXP_MASK64) >> FLOAT64_FRACTION_BITS);
    const u64 frac = x.bits & FRAC_MASK64;

    if (exp == 0b11111111111) { // NaN / Inf
		if (frac == 0x0) {
			// Inf
			if (sign) {
				__raise_fexception((FException){.function="sqrt64", .msg="Argument 'x' is invalid (-Infinite)", .value=FEXCEPTION_INVALID});
				return FLOAT64_QUIET_NAN;
			}
			return x;
		}
		if (x.bits & QUIET_MASK64) return x; // qNaN
	
		// sNaN
		__raise_fexception((FException){.function="round64", .msg="Argument 'x' is invalid (NaN)", .value=FEXCEPTION_INVALID});
		x.bits |= QUIET_MASK64;
		return x;
	} else if (exp == 0x0 && frac == 0x0) return x; // (+/-)0.0

    // Negative finite input
    if (sign) {
        __raise_fexception((FException){.function="sqrt64", .msg="Argument 'x' is invalid (Negative)", .value=FEXCEPTION_INVALID});
        return FLOAT64_QUIET_NAN;
    }

    double a = x.d;
    bool subnormal = (exp == 0x0);
    if (subnormal) a *= 0x1P54;

    u64 bits = ((float64){.d=a}).bits;
    bits = (bits >> 1) + 0x1FF8000000000000ULL;
    double g = ((float64){.bits=bits}).d;

    // Newton iterations (10)
    for (u32 i = 0; i < 10; i++) g = 0.5 * (g + a/g);
    if (subnormal) g *= 0x1P-27;

    __raise_fexception((FException){.function="sqrt64", .msg="Inexact result", .value=FEXCEPTION_INEXACT});
    return (float64){.d=g};
}
__IFN double sqrt(double x) {return (sqrt64((float64){.d=x})).d;}

__IFN float64 fabs64(float64 x) {
	x.bits &= ~SIGN_MASK64;
    return x;
}
__IFN double fabs(double x) {return (fabs64((float64){.d=x})).d;}

