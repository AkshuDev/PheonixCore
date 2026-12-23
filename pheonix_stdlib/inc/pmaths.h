// Pheonix I/O
#pragma once

#include "pstdlib.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {u16 bits} float16; // Floating Type with precision of 3-4 bits
typedef float float32; // Floating Type with precision of 7-8 bits (Same as `float`)
typedef double float64; // Floating Type with precision of 15-17 bits (Same as `double`)
typedef struct {u64 bits[2]} float128; // Floating Type with precision of 34-36 bits
typedef struct {u64 bits[4]} float256; // Floating Type with precision of 71-73 bits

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

#define FLOAT32_NAN (__builtin_nanf("")) // Floating point NaN (Not a Number) for `float32` (doesn't raise exceptions)
#define FLOAT32_QUIET_NAN FLOAT32_NAN // Floating point Quiet NaN (Not a Number) for `float32` (doesn't raise exceptions)
#define FLOAT32_SIGNALING_NAN (__builtin_nansf("")) // Floating point Signaling NaN (Not a Number) for `float32` (may raise exceptions)
#define FLOAT32_INFINITY (__builtin_inff("")) // Floating point positive infinity for `float32`
#define FLOAT32_NEGATIVE_INFINITY (-(__builtin_inff(""))) // Floating point negative infinity for `float32`

#define FLOAT_NAN FLOAT32_NAN // Floating point NaN (Not a Number) for float (`float32`) (doesn't raise exceptions)
#define FLOAT_QUIET_NAN FLOAT32_QUIET_NAN // Floating point Quiet NaN (Not a Number) for float (`float32`) (doesn't raise exceptions)
#define FLOAT_SIGNALING_NAN FLOAT32_SIGNALING_NAN // Floating point Signaling NaN (Not a Number) for float (`float32`) (may raise exceptions)
#define FLOAT_INFINITY FLOAT32_INFINITY // Floating point positive infinity for float (`float32`)
#define FLOAT_NEGATIVE_INFINITY FLOAT32_NEGATIVE_INFINITY // Floating point negative infinity for float (`float32`)

#define FLOAT64_NAN (__builtin_nan("")) // Floating point NaN (Not a Number) for `float64` (doesn't raise exceptions)
#define FLOAT64_QUIET_NAN FLOAT64_NAN // Floating point Quiet NaN (Not a Number) for `float64` (doesn't raise exceptions)
#define FLOAT64_SIGNALING_NAN (__builtin_nans("")) // Floating point Signaling NaN (Not a Number) for `float64` (may raise exceptions)
#define FLOAT64_INFINITY (__builtin_inf("")) // Floating point positive infinity for `float64`
#define FLOAT64_NEGATIVE_INFINITY (-(__builtin_inf(""))) // Floating point negative infinity for `float64`

#define DOUBLE_NAN FLOAT64_NAN // Floating point NaN (Not a Number) for double (`float64`) (doesn't raise exceptions)
#define DOUBLE_QUIET_NAN FLOAT64_QUIET_NAN // Floating point Quiet NaN (Not a Number) for double (`float64`) (doesn't raise exceptions)
#define DOUBLE_SIGNALING_NAN FLOAT64_SIGNALING_NAN // Floating point Signaling NaN (Not a Number) for double (`float64`) (may raise exceptions)
#define DOUBLE_INFINITY FLOAT64_INFINITY // Floating point positive infinity for double (`float64`)
#define DOUBLE_NEGATIVE_INFINITY FLOAT64_NEGATIVE_INFINITY // Floating point negative infinity for double (`float64`)

#define FLOAT128_NAN ((float128){.bits={((u64)0b01111111111111111 << 47), 0x0}}) // Floating point NaN (Not a Number) for `float128` (doesn't raise exceptions)
#define FLOAT128_QUIET_NAN FLOAT128_NAN // Floating point Quiet NaN (Not a Number) for `float128` (doesn't raise exceptions)
#define FLOAT128_SIGNALING_NAN ((float128){.bits={((u64)0b0111111111111111 << 48), 0x1}}) // Floating point Signaling NaN (Not a Number) for `float128` (may raise exceptions)
#define FLOAT128_INFINITY ((float128){.bits={((u64)0b0111111111111111 << 48), 0x0}}) // Floating point positive infinity for `float128`
#define FLOAT128_NEGATIVE_INFINITY ((float128){.bits={((u64)0b1111111111111111 << 48), 0x0}}) // Floating point negative infinity for `float128`

#define FLOAT256_NAN ((float256){.bits={((u64)0b011111111111111111111 << 43), 0x0, 0x0, 0x0}}) // Floating point NaN (Not a Number) for `float256` (doesn't raise exceptions)
#define FLOAT256_QUIET_NAN FLOAT256_NAN // Floating point Quiet NaN (Not a Number) for `float256` (doesn't raise exceptions)
#define FLOAT256_SIGNALING_NAN ((float256){.bits={((u64)0b01111111111111111111 << 44, 0x0, 0x1), 0x1}}) // Floating point Signaling NaN (Not a Number) for `float256` (may raise exceptions)
#define FLOAT256_INFINITY ((float256){.bits={((u64)0b01111111111111111111 << 44), 0x0, 0x0, 0x0}}) // Floating point positive infinity for `float256`
#define FLOAT256_NEGATIVE_INFINITY ((float256){.bits={((u64)0b11111111111111111111 << 44), 0x0, 0x0, 0x0}}) // Floating point negative infinity for `float256`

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

#ifdef __cplusplus
}
#endif
