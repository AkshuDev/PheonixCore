// Pheonix I/O
#pragma once

#include "pstdlib.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {u16 bits;} float16; // Floating Type with precision of 3-4 bits
typedef union {u32 bits; float f;} float32; // Floating Type with precision of 7-8 bits (Same as `float`)
typedef union {u64 bits; double d;} float64; // Floating Type with precision of 15-17 bits (Same as `double`)
typedef struct {u64 bits[2];} float128; // Floating Type with precision of 34-36 bits
typedef struct {u64 bits[4];} float256; // Floating Type with precision of 71-73 bits

#define FLOAT16_EXP_BITS 5 // The width of exponent field in bits, of `float16`
#define FLOAT16_FRACTION_BITS 10 // The width of fraction field in bits, of `float16`
#define FLOAT16_SIGN_BITS 1 // The width of sign field in bits, of `float16`
#define FLOAT16_EXP_BIAS 15 // The exponent bias, of `float16`

#define FLOAT32_EXP_BITS 8 // The width of exponent field in bits, of `float32`
#define FLOAT32_FRACTION_BITS 23 // The width of fraction field in bits, of `float32`
#define FLOAT32_SIGN_BITS 1 // The width of sign field in bits, of `float32`
#define FLOAT32_EXP_BIAS 127 // The exponent bias, of `float32`

#define FLOAT_EXP_BITS FLOAT32_EXP_BITS // The width of exponent field in bits, of `float` (`float32`)
#define FLOAT_FRACTION_BITS FLOAT32_FRACTION_BITS // The width of fraction field in bits, of `float` (`float32`)
#define FLOAT_SIGN_BITS FLOAT32_SIGN_BITS // The width of sign field in bits, of `float` (`float32`)
#define FLOAT_EXP_BIAS FLOAT32_EXP_BIAS // The exponent bias, of `float` (`float32`)

#define FLOAT64_EXP_BITS 11 // The width of exponent field in bits, of `float64`
#define FLOAT64_FRACTION_BITS 52 // The width of fraction field in bits, of `float64`
#define FLOAT64_SIGN_BITS 1 // The width of sign field in bits, of `float64`
#define FLOAT64_EXP_BIAS 1023 // The exponent bias, of `float64`

#define DOUBLE_EXP_BITS FLOAT64_EXP_BITS // The width of exponent field in bits, of `double` (`float64`)
#define DOUBLE_FRACTION_BITS FLOAT64_FRACTION_BITS // The width of fraction field in bits, of `double` (`float64`)
#define DOUBLE_SIGN_BITS FLOAT64_SIGN_BITS // The width of sign field in bits, of `double` (`float64`)
#define DOUBLE_EXP_BIAS FLOAT64_EXP_BIAS // The exponent bias, of `double` (`float64`)

#define FLOAT128_EXP_BITS 15 // The width of exponent field in bits, of `float128`
#define FLOAT128_FRACTION_BITS 112 // The width of fraction field in bits, of `float128`
#define FLOAT128_SIGN_BITS 1 // The width of sign field in bits, of `float128`
#define FLOAT128_EXP_BIAS 16383 // The exponent bias, of `float128`

#define FLOAT256_EXP_BITS 19 // The width of exponent field in bits, of `float256`
#define FLOAT256_FRACTION_BITS 236 // The width of fraction field in bits, of `float256`
#define FLOAT256_SIGN_BITS 1 // The width of sign field in bits, of `float256`
#define FLOAT256_EXP_BIAS 262143 // The exponent bias, of `float256`

#define FLOAT16_NAN ((float16){.bits=0b0111111000000000}) // Floating point NaN (Not a Number) for `float16` (doesn't raise exceptions)
#define FLOAT16_QUIET_NAN FLOAT16_NAN // Floating point Quiet NaN (Not a Number) for `float16` (doesn't raise exceptions)
#define FLOAT16_SIGNALING_NAN ((float16){.bits=0b0111110000000001}) // Floating point Signaling NaN (Not a Number) for `float16` (may raise exceptions)
#define FLOAT16_INFINITY ((float16){.bits=0b0111110000000000}) // Floating point positive infinity for `float16`
#define FLOAT16_NEGATIVE_INFINITY ((float16){.bits=0b1111110000000000}) // Floating point negative infinity for `float16`
#define FLOAT16_PI ((float16){.bits=0b0100001001001000}) // Floating point PI constant for `float16`

#define FLOAT32_NAN ((float32){.f=__builtin_nanf("")}) // Floating point NaN (Not a Number) for `float32` (doesn't raise exceptions)
#define FLOAT32_QUIET_NAN FLOAT32_NAN // Floating point Quiet NaN (Not a Number) for `float32` (doesn't raise exceptions)
#define FLOAT32_SIGNALING_NAN ((float32){.f=__builtin_nansf("")}) // Floating point Signaling NaN (Not a Number) for `float32` (may raise exceptions)
#define FLOAT32_INFINITY ((float32){.f=__builtin_inff()}) // Floating point positive infinity for `float32`
#define FLOAT32_NEGATIVE_INFINITY ((float32){.f=-(__builtin_inff())}) // Floating point negative infinity for `float32`
#define FLOAT32_PI ((float32){.f=3.1415927410125732421875f}) // Floating point PI constant for `float32`

#define FLOAT_NAN (__builtin_nanf("")) // Floating point NaN (Not a Number) for float (`float32`) (doesn't raise exceptions)
#define FLOAT_QUIET_NAN FLOAT_NAN // Floating point Quiet NaN (Not a Number) for float (`float32`) (doesn't raise exceptions)
#define FLOAT_SIGNALING_NAN (__builtin_nansf("")) // Floating point Signaling NaN (Not a Number) for float (`float32`) (may raise exceptions)
#define FLOAT_INFINITY (__builtin_inff()) // Floating point positive infinity for float (`float32`)
#define FLOAT_NEGATIVE_INFINITY (-__builtin_inff()) // Floating point negative infinity for float (`float32`)
#define FLOAT_PI (3.1415927410125732421875f) // Floating point PI constant for `float` (`float32`)

#define FLOAT64_NAN ((float64){.d=__builtin_nan("")}) // Floating point NaN (Not a Number) for `float64` (doesn't raise exceptions)
#define FLOAT64_QUIET_NAN FLOAT64_NAN // Floating point Quiet NaN (Not a Number) for `float64` (doesn't raise exceptions)
#define FLOAT64_SIGNALING_NAN ((float64){.d=__builtin_nans("")}) // Floating point Signaling NaN (Not a Number) for `float64` (may raise exceptions)
#define FLOAT64_INFINITY ((float64){.d=__builtin_inf()}) // Floating point positive infinity for `float64`
#define FLOAT64_NEGATIVE_INFINITY ((float64){.d=-(__builtin_inf())}) // Floating point negative infinity for `float64`
#define FLOAT64_PI ((float64){.d=3.14159265358979323846264338327950288}) // Floating point PI constant for `float64`

#define DOUBLE_NAN (__builtin_nan("")) // Floating point NaN (Not a Number) for double (`float64`) (doesn't raise exceptions)
#define DOUBLE_QUIET_NAN DOUBLE_NAN // Floating point Quiet NaN (Not a Number) for double (`float64`) (doesn't raise exceptions)
#define DOUBLE_SIGNALING_NAN (__builtin_nans("")) // Floating point Signaling NaN (Not a Number) for double (`float64`) (may raise exceptions)
#define DOUBLE_INFINITY (__builtin_inf()) // Floating point positive infinity for double (`float64`)
#define DOUBLE_NEGATIVE_INFINITY (-__builtin_inf()) // Floating point negative infinity for double (`float64`)
#define DOUBLE_PI (3.14159265358979323846264338327950288) // Floating point PI constant for `double` (`float64`)

#define FLOAT128_NAN ((float128){.bits={((u64)0b01111111111111111 << 47), 0x0}}) // Floating point NaN (Not a Number) for `float128` (doesn't raise exceptions)
#define FLOAT128_QUIET_NAN FLOAT128_NAN // Floating point Quiet NaN (Not a Number) for `float128` (doesn't raise exceptions)
#define FLOAT128_SIGNALING_NAN ((float128){.bits={((u64)0b0111111111111111 << 48), 0x1}}) // Floating point Signaling NaN (Not a Number) for `float128` (may raise exceptions)
#define FLOAT128_INFINITY ((float128){.bits={((u64)0b0111111111111111 << 48), 0x0}}) // Floating point positive infinity for `float128`
#define FLOAT128_NEGATIVE_INFINITY ((float128){.bits={((u64)0b1111111111111111 << 48), 0x0}}) // Floating point negative infinity for `float128`
#define FLOAT128_PI ((float128){.bits={0x4000921FB54442D1ULL, 0x8469898CC51701B8ULL}}) // Floating point PI constant for `float128`

#define FLOAT256_NAN ((float256){.bits={((u64)0b011111111111111111111 << 43), 0x0, 0x0, 0x0}}) // Floating point NaN (Not a Number) for `float256` (doesn't raise exceptions)
#define FLOAT256_QUIET_NAN FLOAT256_NAN // Floating point Quiet NaN (Not a Number) for `float256` (doesn't raise exceptions)
#define FLOAT256_SIGNALING_NAN ((float256){.bits={((u64)0b01111111111111111111 << 44, 0x0, 0x1), 0x1}}) // Floating point Signaling NaN (Not a Number) for `float256` (may raise exceptions)
#define FLOAT256_INFINITY ((float256){.bits={((u64)0b01111111111111111111 << 44), 0x0, 0x0, 0x0}}) // Floating point positive infinity for `float256`
#define FLOAT256_NEGATIVE_INFINITY ((float256){.bits={((u64)0b11111111111111111111 << 44), 0x0, 0x0, 0x0}}) // Floating point negative infinity for `float256`
#define FLOAT256_PI ((float256){.bits={0x40000921FB54442DULL, 0x18469898CC51701BULL, 0x839A252049C1114CULL, 0xF98E804177D4C762ULL}}) // Floating point PI constant for `float256`

/*
Floating Point Exception values
*/
typedef enum {
	FEXCEPTION_NONE = 0, // No exception
    FEXCEPTION_INVALID = (1 << 0), // A floating point operand was invalid
    FEXCEPTION_DIVZERO = (1 << 1), // A finite floating point operand was divided by zero
    FEXCEPTION_OVERFLOW = (1 << 2), // The result was too large to fit in the required floating point type
    FEXCEPTION_UNDERFLOW = (1 << 3), // A non-zero value was too small to be encoded properly in the required floating point type
    FEXCEPTION_INEXACT = (1 << 4), // Rounded floating point result doesn't match mathematical exact value
} FloatingPointExceptions;

/*
Floating Point Exception structure
*/
typedef struct {
	FloatingPointExceptions value;

	const char* function;
	const char* msg;
} FException;

// Internal functions
#if defined(__IPSTDLIB_BUILD)
	/*
	__raise_fexception - Raise Floating Point Exception
	Raises a floating point exception. Returns true if raised, else false
	*/
	bool __raise_fexception(FException fexception);
#endif

/*
get_fexception - Get Floating Point Exception
Returns the last raised floating point exception and clears it
*/
__IFN FException get_fexception(void);

/*
isnan16 - Is Not a Number (`float16`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan16(float16 x);

/*
isnan32 - Is Not a Number (`float32`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan32(float32 x);

/*
isnan64 - Is Not a Number (`float64`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan64(float64 x);

/*
isnan128 - Is Not a Number (`float128`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan128(float128 x);

/*
isnan256 - Is Not a Number (`float256`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan256(float256 x);

/*
isnan - Is Not a Number (`double`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnan(double x);

/*
isnanf - Is Not a Number (`float`)
Returns true if `x` is NaN (Not a Number)
*/
__IFN bool isnanf(float x);

/*
isinf16 - Is Infinity (`float16`)
Returns true if `x` is infinity
*/
__IFN bool isinf16(float16 x);

/*
isinf32 - Is Infinity (`float32`)
Returns true if `x` is infinity
*/
__IFN bool isinf32(float32 x);

/*
isinf64 - Is Infinity (`float64`)
Returns true if `x` is infinity
*/
__IFN bool isinf64(float64 x);

/*
isinf128 - Is Infinity (`float128`)
Returns true if `x` is infinity
*/
__IFN bool isinf128(float128 x);

/*
isinf256 - Is Infinity (`float256`)
Returns true if `x` is infinity
*/
__IFN bool isinf256(float256 x);

/*
isinf - Is Infinity (`double`)
Returns true if `x` is infinity
*/
__IFN bool isinf(double x);

/*
isinff - Is Infinity (`float`)
Returns true if `x` is infinity
*/
__IFN bool isinff(float x);

/*
isfinite16 - Is Finite (`float16`)
Returns true if `x` is finite
*/
__IFN bool isfinite16(float16 x);

/*
isfinite32 - Is Finite (`float32`)
Returns true if `x` is finite
*/
__IFN bool isfinite32(float32 x);

/*
isfinite64 - Is Finite (`float64`)
Returns true if `x` is finite
*/
__IFN bool isfinite64(float64 x);

/*
isfinite128 - Is Finite (`float128`)
Returns true if `x` is finite
*/
__IFN bool isfinite128(float128 x);

/*
isfinite256 - Is Finite (`float256`)
Returns true if `x` is finite
*/
__IFN bool isfinite256(float256 x);

/*
isfinite - Is Finite (`double`)
Returns true if `x` is finite
*/
__IFN bool isfinite(double x);

/*
isfinitef - Is Finite (`float`)
Returns true if `x` is finite
*/
__IFN bool isfinitef(float x);

/*
ceil - Ceiling (`double`)
Returns the smallest number that is greater than or equal to `x`
*/
__IFN double ceil(double x);

/*
ceil64 - Ceiling (`float64`)
Returns the smallest number that is greater than or equal to `x`
*/
__IFN float64 ceil64(float64 x);

/*
floor - Floor (`double`)
Returns the greatest number that is less than or equal to `x`
*/
__IFN double floor(double x);

/*
floor64 - Floor (`float64`)
Returns the greatest number that is less than or equal to `x`
*/
__IFN float64 floor64(float64 x);

/*
scalbn - Scale By N (`double`)
Multiplies `x` by an `n` power of the floating-point radix (2 on almost all modern systems) and returns it
*/
__IFN double scalbn(double x, i32 n);

/*
scalbn64 - Scale By N (`float64`)
Multiplies `x` by an `n` power of the floating-point radix (2 on almost all modern systems) and returns it
*/
__IFN float64 scalbn64(float64 x, i32 n);

/*
exp - Exponential (`double`)
Returns the mathematical constant `e` (Euler's number) raised to power `x`
*/
__IFN double exp(double x);

/*
exp64 - Exponential (`float64`)
Returns the mathematical constant `e` (Euler's number) raised to power `x`
*/
__IFN float64 exp64(float64 x);

/*
log - Logarithm (`double`)
Returns the logarithm of `x`
*/
__IFN double log(double x);

/*
log64 - Exponential (`float64`)
Returns the logarithm of `x`
*/
__IFN float64 log64(float64 x);

/*
pow - Power (`double`)
Returns `x` raised to `e` (`x^e`)
*/
__IFN double pow(double x, double e);

/*
pow64 - Power (`float64`)
Returns `x` raised to `e` (`x^e`)
*/
__IFN float64 pow64(float64 x, float64 e);

/*
sin - Sine (`double`)
Returns the sine of `x` (in radians)
*/
__IFN double sin(double x);

/*
sin64 - Sine (`float64`)
Returns the sine of `x` (in radians)
*/
__IFN float64 sin64(float64 x);

/*
cos - Cosine (`double`)
Returns the cosine of `x` (in radians)
*/
__IFN double cos(double x);

/*
cos64 - Cosine (`float64`)
Returns the cosine of `x` (in radians)
*/
__IFN float64 cos64(float64 x);

/*
tan - Tangent (`double`)
Returns the tangent of `x` (in radians)
*/
__IFN double tan(double x);

/*
tan64 - Tangent (`float64`)
Returns the tangent of `x` (in radians)
*/
__IFN float64 tan64(float64 x);

/*
cot - Cotangent (`double`)
Returns the cotangent of `x` (in radians)
*/
__IFN double cot(double x);

/*
cot64 - Cotangent (`float64`)
Returns the cotangent of `x` (in radians)
*/
__IFN float64 cot64(float64 x);

/*
sec - Secant (`double`)
Returns the secant of `x` (in radians)
*/
__IFN double sec(double x);

/*
sec64 - Secant (`float64`)
Returns the secant of `x` (in radians)
*/
__IFN float64 sec64(float64 x);

/*
cosec - Cosecant (`double`)
Returns the cosecant of `x` (in radians)
*/
__IFN double cosec(double x);

/*
cosec64 - Cosecant (`float64`)
Returns the cosecant of `x` (in radians)
*/
__IFN float64 cosec64(float64 x);

/*
atan - Arc Tangent (`double`)
Returns the principal value of the arc tangent of `x`, in radians
*/
__IFN double atan(double x);

/*
atan64 - Arc Tangent (`float64`)
Returns the principal value of the arc tangent of `x`, in radians
*/
__IFN float64 atan64(float64 x);

/*
atan2 - Two-Argument Arc Tangent (`double`)
Returns the angle in radians between the positive x-axis and the point (x, y)
*/
__IFN double atan2(double y, double x);

/*
atan2_64 - Two-Argument Arc Tangent (`float64`)
Returns the angle in radians between the positive x-axis and the point (x, y)
*/
__IFN float64 atan2_64(float64 y, float64 x);

/*
ldexp - Load Exponent (`double`)
Multiplies `x` by `e` power of 2 (`x*(2^e)`) and returns it
*/
__IFN double ldexp(double x, i32 e);

/*
ldexp64 - Load Exponent (`float64`)
Multiplies `x` by `e` power of 2 (`x*(2^e)`) and returns it
*/
__IFN float64 ldexp64(float64 x, i32 e);

/*
round - Round (`double`)
Rounds `x` to the nearest integer value, with halfway cases rounded away from zero
*/
__IFN double round(double x);

/*
round64 - Round (`float64`)
Rounds `x` to the nearest integer value, with halfway cases rounded away from zero
*/
__IFN float64 round64(float64 x);

/*
sqrt - Square Root (`double`)
Returns the non-negative square root of `x`
*/
__IFN double sqrt(double x);

/*
sqrt64 - Square Root (`float64`)
Returns the non-negative square root of `x`
*/
__IFN float64 sqrt64(float64 x);

/*
fabs - Floating Point Absolute (`double`)
Returns the absolute floating point value of `x` (only converts negative to positive)
*/
__IFN double fabs(double x);

/*
fabs64 - Floating Point Absolute (`float64`)
Returns the absolute floating point value of `x` (only converts negative to positive)
*/
__IFN float64 fabs64(float64 x);

#ifdef __cplusplus
}
#endif
