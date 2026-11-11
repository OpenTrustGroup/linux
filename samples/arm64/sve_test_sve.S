/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/linkage.h>
#include <asm/assembler.h>
#include <asm/fpsimdmacros.h>

.arch_extension sve

/*
 * x0: destination buffer
 * w1: per-run seed mixed into active bytes
 * x0 return: current vector length in bytes
 */
SYM_FUNC_START(sve_test_fill)
	mov		w3, w1
	_sve_rdvl	1, 1
	mov		x4, x0
	ptrue		p0.b

	index		z0.b, #0, #1
	dup		z1.b, w3
	add		z0.b, z0.b, z1.b
	mov		w2, #0x5a
	dup		z1.b, w2
	eor		z0.d, z0.d, z1.d
	st1b		{ z0.b }, p0, [x4]
	add		x4, x4, x1

	index		z1.b, #1, #1
	dup		z2.b, w3
	add		z1.b, z1.b, z2.b
	mov		w2, #0x5a
	dup		z2.b, w2
	eor		z1.d, z1.d, z2.d
	st1b		{ z1.b }, p0, [x4]
	add		x4, x4, x1

	index		z2.b, #2, #1
	dup		z3.b, w3
	add		z2.b, z2.b, z3.b
	mov		w2, #0x5a
	dup		z3.b, w2
	eor		z2.d, z2.d, z3.d
	st1b		{ z2.b }, p0, [x4]
	add		x4, x4, x1

	index		z3.b, #3, #1
	dup		z4.b, w3
	add		z3.b, z3.b, z4.b
	mov		w2, #0x5a
	dup		z4.b, w2
	eor		z3.d, z3.d, z4.d
	st1b		{ z3.b }, p0, [x4]
	add		x4, x4, x1

	index		z4.b, #4, #1
	dup		z5.b, w3
	add		z4.b, z4.b, z5.b
	mov		w2, #0x5a
	dup		z5.b, w2
	eor		z4.d, z4.d, z5.d
	st1b		{ z4.b }, p0, [x4]
	add		x4, x4, x1

	index		z5.b, #5, #1
	dup		z6.b, w3
	add		z5.b, z5.b, z6.b
	mov		w2, #0x5a
	dup		z6.b, w2
	eor		z5.d, z5.d, z6.d
	st1b		{ z5.b }, p0, [x4]
	add		x4, x4, x1

	index		z6.b, #6, #1
	dup		z7.b, w3
	add		z6.b, z6.b, z7.b
	mov		w2, #0x5a
	dup		z7.b, w2
	eor		z6.d, z6.d, z7.d
	st1b		{ z6.b }, p0, [x4]
	add		x4, x4, x1

	index		z7.b, #7, #1
	dup		z8.b, w3
	add		z7.b, z7.b, z8.b
	mov		w2, #0x5a
	dup		z8.b, w2
	eor		z7.d, z7.d, z8.d
	st1b		{ z7.b }, p0, [x4]
	add		x4, x4, x1

	index		z8.b, #8, #1
	dup		z9.b, w3
	add		z8.b, z8.b, z9.b
	mov		w2, #0x5a
	dup		z9.b, w2
	eor		z8.d, z8.d, z9.d
	st1b		{ z8.b }, p0, [x4]
	add		x4, x4, x1

	index		z9.b, #9, #1
	dup		z10.b, w3
	add		z9.b, z9.b, z10.b
	mov		w2, #0x5a
	dup		z10.b, w2
	eor		z9.d, z9.d, z10.d
	st1b		{ z9.b }, p0, [x4]
	add		x4, x4, x1

	index		z10.b, #10, #1
	dup		z11.b, w3
	add		z10.b, z10.b, z11.b
	mov		w2, #0x5a
	dup		z11.b, w2
	eor		z10.d, z10.d, z11.d
	st1b		{ z10.b }, p0, [x4]
	add		x4, x4, x1

	index		z11.b, #11, #1
	dup		z12.b, w3
	add		z11.b, z11.b, z12.b
	mov		w2, #0x5a
	dup		z12.b, w2
	eor		z11.d, z11.d, z12.d
	st1b		{ z11.b }, p0, [x4]
	add		x4, x4, x1

	index		z12.b, #12, #1
	dup		z13.b, w3
	add		z12.b, z12.b, z13.b
	mov		w2, #0x5a
	dup		z13.b, w2
	eor		z12.d, z12.d, z13.d
	st1b		{ z12.b }, p0, [x4]
	add		x4, x4, x1

	index		z13.b, #13, #1
	dup		z14.b, w3
	add		z13.b, z13.b, z14.b
	mov		w2, #0x5a
	dup		z14.b, w2
	eor		z13.d, z13.d, z14.d
	st1b		{ z13.b }, p0, [x4]
	add		x4, x4, x1

	index		z14.b, #14, #1
	dup		z15.b, w3
	add		z14.b, z14.b, z15.b
	mov		w2, #0x5a
	dup		z15.b, w2
	eor		z14.d, z14.d, z15.d
	st1b		{ z14.b }, p0, [x4]
	add		x4, x4, x1

	index		z15.b, #15, #1
	dup		z16.b, w3
	add		z15.b, z15.b, z16.b
	mov		w2, #0x5a
	dup		z16.b, w2
	eor		z15.d, z15.d, z16.d
	st1b		{ z15.b }, p0, [x4]
	add		x4, x4, x1

	index		z16.b, #15, #1
	mov		w2, #1
	dup		z17.b, w2
	add		z16.b, z16.b, z17.b
	dup		z17.b, w3
	add		z16.b, z16.b, z17.b
	mov		w2, #0x5a
	dup		z17.b, w2
	eor		z16.d, z16.d, z17.d
	st1b		{ z16.b }, p0, [x4]
	add		x4, x4, x1

	index		z17.b, #15, #1
	mov		w2, #2
	dup		z18.b, w2
	add		z17.b, z17.b, z18.b
	dup		z18.b, w3
	add		z17.b, z17.b, z18.b
	mov		w2, #0x5a
	dup		z18.b, w2
	eor		z17.d, z17.d, z18.d
	st1b		{ z17.b }, p0, [x4]
	add		x4, x4, x1

	index		z18.b, #15, #1
	mov		w2, #3
	dup		z19.b, w2
	add		z18.b, z18.b, z19.b
	dup		z19.b, w3
	add		z18.b, z18.b, z19.b
	mov		w2, #0x5a
	dup		z19.b, w2
	eor		z18.d, z18.d, z19.d
	st1b		{ z18.b }, p0, [x4]
	add		x4, x4, x1

	index		z19.b, #15, #1
	mov		w2, #4
	dup		z20.b, w2
	add		z19.b, z19.b, z20.b
	dup		z20.b, w3
	add		z19.b, z19.b, z20.b
	mov		w2, #0x5a
	dup		z20.b, w2
	eor		z19.d, z19.d, z20.d
	st1b		{ z19.b }, p0, [x4]
	add		x4, x4, x1

	index		z20.b, #15, #1
	mov		w2, #5
	dup		z21.b, w2
	add		z20.b, z20.b, z21.b
	dup		z21.b, w3
	add		z20.b, z20.b, z21.b
	mov		w2, #0x5a
	dup		z21.b, w2
	eor		z20.d, z20.d, z21.d
	st1b		{ z20.b }, p0, [x4]
	add		x4, x4, x1

	index		z21.b, #15, #1
	mov		w2, #6
	dup		z22.b, w2
	add		z21.b, z21.b, z22.b
	dup		z22.b, w3
	add		z21.b, z21.b, z22.b
	mov		w2, #0x5a
	dup		z22.b, w2
	eor		z21.d, z21.d, z22.d
	st1b		{ z21.b }, p0, [x4]
	add		x4, x4, x1

	index		z22.b, #15, #1
	mov		w2, #7
	dup		z23.b, w2
	add		z22.b, z22.b, z23.b
	dup		z23.b, w3
	add		z22.b, z22.b, z23.b
	mov		w2, #0x5a
	dup		z23.b, w2
	eor		z22.d, z22.d, z23.d
	st1b		{ z22.b }, p0, [x4]
	add		x4, x4, x1

	index		z23.b, #15, #1
	mov		w2, #8
	dup		z24.b, w2
	add		z23.b, z23.b, z24.b
	dup		z24.b, w3
	add		z23.b, z23.b, z24.b
	mov		w2, #0x5a
	dup		z24.b, w2
	eor		z23.d, z23.d, z24.d
	st1b		{ z23.b }, p0, [x4]
	add		x4, x4, x1

	index		z24.b, #15, #1
	mov		w2, #9
	dup		z25.b, w2
	add		z24.b, z24.b, z25.b
	dup		z25.b, w3
	add		z24.b, z24.b, z25.b
	mov		w2, #0x5a
	dup		z25.b, w2
	eor		z24.d, z24.d, z25.d
	st1b		{ z24.b }, p0, [x4]
	add		x4, x4, x1

	index		z25.b, #15, #1
	mov		w2, #10
	dup		z26.b, w2
	add		z25.b, z25.b, z26.b
	dup		z26.b, w3
	add		z25.b, z25.b, z26.b
	mov		w2, #0x5a
	dup		z26.b, w2
	eor		z25.d, z25.d, z26.d
	st1b		{ z25.b }, p0, [x4]
	add		x4, x4, x1

	index		z26.b, #15, #1
	mov		w2, #11
	dup		z27.b, w2
	add		z26.b, z26.b, z27.b
	dup		z27.b, w3
	add		z26.b, z26.b, z27.b
	mov		w2, #0x5a
	dup		z27.b, w2
	eor		z26.d, z26.d, z27.d
	st1b		{ z26.b }, p0, [x4]
	add		x4, x4, x1

	index		z27.b, #15, #1
	mov		w2, #12
	dup		z28.b, w2
	add		z27.b, z27.b, z28.b
	dup		z28.b, w3
	add		z27.b, z27.b, z28.b
	mov		w2, #0x5a
	dup		z28.b, w2
	eor		z27.d, z27.d, z28.d
	st1b		{ z27.b }, p0, [x4]
	add		x4, x4, x1

	index		z28.b, #15, #1
	mov		w2, #13
	dup		z29.b, w2
	add		z28.b, z28.b, z29.b
	dup		z29.b, w3
	add		z28.b, z28.b, z29.b
	mov		w2, #0x5a
	dup		z29.b, w2
	eor		z28.d, z28.d, z29.d
	st1b		{ z28.b }, p0, [x4]
	add		x4, x4, x1

	index		z29.b, #15, #1
	mov		w2, #14
	dup		z30.b, w2
	add		z29.b, z29.b, z30.b
	dup		z30.b, w3
	add		z29.b, z29.b, z30.b
	mov		w2, #0x5a
	dup		z30.b, w2
	eor		z29.d, z29.d, z30.d
	st1b		{ z29.b }, p0, [x4]
	add		x4, x4, x1

	index		z30.b, #15, #1
	mov		w2, #15
	dup		z31.b, w2
	add		z30.b, z30.b, z31.b
	dup		z31.b, w3
	add		z30.b, z30.b, z31.b
	mov		w2, #0x5a
	dup		z31.b, w2
	eor		z30.d, z30.d, z31.d
	st1b		{ z30.b }, p0, [x4]
	add		x4, x4, x1

	index		z31.b, #15, #1
	mov		w2, #16
	dup		z0.b, w2
	add		z31.b, z31.b, z0.b
	dup		z0.b, w3
	add		z31.b, z31.b, z0.b
	mov		w2, #0x5a
	dup		z0.b, w2
	eor		z31.d, z31.d, z0.d
	st1b		{ z31.b }, p0, [x4]
	mov		x0, x1
	ret
SYM_FUNC_END(sve_test_fill)
