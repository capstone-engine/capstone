/* Capstone Disassembly Engine */
/* M68K Backend by Daniel Collin <daniel@collin.com> 2015-2016 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "M68KInstPrinter.h"

#include "M68KDisassembler.h"

#include "../../Mapping.h"
#include "../../cs_priv.h"
#include "../../utils.h"

#include "../../MCInst.h"
#include "../../MCInstrDesc.h"
#include "../../MCRegisterInfo.h"
#include "../../MathExtras.h"

#include "M68KGenPrintTables.inc"

#ifndef CAPSTONE_DIET
static inline uint32_t uabs32(int32_t v)
{
	return v < 0 ? (0u - (uint32_t)v) : (uint32_t)v;
}

static const char *getRegName(m68k_reg reg)
{
	return s_reg_names[(int)reg];
}

static void printRegbits(SStream *O, bool *need_sep, uint32_t data,
			 const char *prefix)
{
	unsigned int first;
	int i;

	for (i = 0; i < 8; ++i) {
		if (!(data & (1u << i)))
			continue;

		first = (unsigned int)i;
		while (i < 7 && (data & (1u << (i + 1))))
			i++;

		if (*need_sep)
			SStream_concat1(O, '/');
		*need_sep = true;

		SStream_concat(O, "%s%" PRIu32, prefix, first);

		if ((unsigned int)i > first)
			SStream_concat(O, "-%s%" PRIu32, prefix,
				       (unsigned int)i);
	}
}

static void registerBits(SStream *O, const cs_m68k_op *op)
{
	unsigned int data = op->register_bits;
	bool need_sep = false;

	if (!data) {
		SStream_concat(O, "%s", "#$0");
		return;
	}

	printRegbits(O, &need_sep, (uint8_t)data, "d");
	printRegbits(O, &need_sep, (uint8_t)(data >> 8), "a");
	printRegbits(O, &need_sep, (uint8_t)(data >> 16), "fp");
}

static void registerPair(SStream *O, const cs_m68k_op *op)
{
	SStream_concat(O, "%s:%s", s_reg_names[op->reg_pair.reg_0],
		       s_reg_names[op->reg_pair.reg_1]);
}

static void printRegisterName(SStream *O, const cs_m68k_op *op)
{
	SStream_concat(O, "%s", getRegName(op->reg));
	if (op->flags & M68K_OP_FLAG_REG_LOWER)
		SStream_concat0(O, "l");
	else if (op->flags & M68K_OP_FLAG_REG_UPPER)
		SStream_concat0(O, "u");
}

static void printScaleFactor(SStream *O, uint8_t scale, int threshold)
{
	if (scale > threshold)
		SStream_concat(O, " * %" PRId8, scale);
}

static void printIndexReg(SStream *O, const cs_m68k_op *op)
{
	SStream_concat(O, "%s.%c", getRegName(op->mem.index_reg),
		       op->mem.index_size ? 'l' : 'w');
}

static void printBitfield(SStream *O, const cs_m68k_op *op)
{
	if (!op->mem.bitfield)
		return;
	SStream_concat0(O, "{");
	if (M68K_BF_IS_REG(op->mem.offset))
		SStream_concat(O, "d%" PRId8, M68K_BF_REG_NUM(op->mem.offset));
	else
		SStream_concat(O, "%" PRId8, op->mem.offset);
	SStream_concat0(O, ":");
	if (M68K_BF_IS_REG(op->mem.width))
		SStream_concat(O, "d%" PRId8, M68K_BF_REG_NUM(op->mem.width));
	else
		SStream_concat(O, "%" PRId8, op->mem.width);
	SStream_concat0(O, "}");
}

static bool packed_bcd_to_string(uint64_t packed, char digits[17])
{
	unsigned int i;

	for (i = 0; i < 16; ++i) {
		unsigned int digit =
			(unsigned int)((packed >> ((15 - i) * 4)) & 15u);
		if (digit > 9)
			return false;
		digits[i] = (char)('0' + digit);
	}
	digits[16] = '\0';
	return true;
}

static bool packed_exponent_to_string(uint16_t packed, char digits[4])
{
	unsigned int i;

	for (i = 0; i < 3; ++i) {
		unsigned int digit =
			(unsigned int)((packed >> ((2 - i) * 4)) & 15u);
		if (digit > 9)
			return false;
		digits[i] = (char)('0' + digit);
	}
	digits[3] = '\0';
	return true;
}

static void printPackedImmediate(SStream *O, const m68k_op_fp_packed *value)
{
	const uint32_t header = value->header;
	const bool negative = (header & 0x80000000U) != 0;
	const bool negative_exponent = (header & 0x40000000U) != 0;
	const uint16_t exponent = (uint16_t)((header >> 16) & 0x0fff);
	const unsigned int integer_digit = header & 0xf;
	char exponent_digits[4];
	char fraction_digits[17];

	/* SE=1, y=3, and exponent=FFF encode infinity or NaN. */
	if (((header >> 16) & 0x7fff) == 0x7fff) {
		SStream_concat(O, "#0e%s%s", negative ? "-" : "",
			       value->fraction == 0 ? "inf" : "nan");
		return;
	}

	if (integer_digit == 0 && value->fraction == 0) {
		SStream_concat(O, "#0e%s0", negative ? "-" : "");
		return;
	}

	if (integer_digit > 9 ||
	    !packed_exponent_to_string(exponent, exponent_digits) ||
	    !packed_bcd_to_string(value->fraction, fraction_digits)) {
		SStream_concat(O, "#:%08" PRIx32 "%016" PRIx64, header,
			       value->fraction);
		return;
	}

	SStream_concat(O, "#0e%s%u.%se%c%s", negative ? "-" : "", integer_digit,
		       fraction_digits, negative_exponent ? '-' : '+',
		       exponent_digits);
}

/* Issue #681: Windows kernel printf-style functions do not support
 * floating-point format specifiers, so the text conversion is unused there. */
#if !defined(_KERNEL_MODE)
/* Round `value >> shift` to nearest, ties to even.  Requires 1 <= shift <= 64. */
static uint64_t round_right_to_even(uint64_t value, unsigned int shift)
{
	if (shift < 64) {
		uint64_t quotient = value >> shift;
		uint64_t remainder = value & ((1ULL << shift) - 1);
		uint64_t halfway = 1ULL << (shift - 1);
		if (remainder > halfway ||
		    (remainder == halfway && (quotient & 1)))
			return quotient + 1;
		return quotient;
	}
	if (value > 0x8000000000000000ULL)
		return 1;
	return 0;
}

/* Convert only for assembly-text rendering.  The detail operand retains the
 * complete external representation in fp_extended. */
static double extended_to_double(const m68k_op_fp_extended *value)
{
	const uint16_t sign_exp = value->sign_exp;
	const uint64_t significand = value->significand;
	const uint64_t sign = ((uint64_t)(sign_exp & 0x8000)) << 48;
	const unsigned int E = sign_exp & 0x7fff;

	if (E == 0x7fff) {
		uint64_t fraction = significand & 0x7fffffffffffffffULL;
		if (fraction == 0)
			return BitsToDouble(sign | 0x7ff0000000000000ULL);
		return BitsToDouble(sign | 0x7ff0000000000000ULL |
				    ((fraction >> 11) | 0x0008000000000000ULL));
	}

	if (E == 0 || significand == 0)
		return BitsToDouble(sign);

	{
		unsigned int leading = CountLeadingZeros_64(significand);
		uint64_t normalized = significand << leading;
		int64_t e = (int64_t)E - 16383 - (int64_t)leading;

		if (e > 1023)
			return BitsToDouble(sign | 0x7ff0000000000000ULL);

		if (e >= -1022) {
			uint64_t rounded = round_right_to_even(normalized, 11);
			if (rounded == (1ULL << 53)) {
				rounded >>= 1;
				++e;
				if (e > 1023)
					return BitsToDouble(
						sign | 0x7ff0000000000000ULL);
			}
			return BitsToDouble(sign |
					    ((uint64_t)(e + 1023) << 52) |
					    (rounded & 0x000fffffffffffffULL));
		}

		{
			uint64_t shift = (uint64_t)(-e - 1011);
			uint64_t fraction =
				shift > 64 ? 0 :
					     round_right_to_even(
						     normalized,
						     (unsigned int)shift);
			return BitsToDouble(sign | fraction);
		}
	}
}
#endif

static void printImmediate(SStream *O, const cs_m68k *inst,
			   const cs_m68k_op *op)
{
	if (inst->op_size.type == M68K_SIZE_TYPE_FPU) {
		if (op->type == M68K_OP_FP_PACKED) {
			printPackedImmediate(O, &op->fp_packed);
			return;
		}
#if defined(_KERNEL_MODE)
		SStream_concat(O, "#<float_point_unsupported>");
		return;
#else
		/* Dispatch on the operand storage type.  Extended immediates
		 * are converted only for GNU-compatible assembly text. */
		if (op->type == M68K_OP_FP_SINGLE)
			SStream_concat(O, "#%f", op->simm);
		else if (op->type == M68K_OP_FP_DOUBLE)
			SStream_concat(O, "#%f", op->dimm);
		else if (op->type == M68K_OP_FP_EXTENDED)
			SStream_concat(O, "#0e%g",
				       extended_to_double(&op->fp_extended));
		else
			SStream_concat(O, "#<unsupported>");
		return;
#endif
	}
	SStream_concat(O, "#$%" PRIx64, op->imm);
}

/* The detail holds encoded displacements. PC-relative EAs are printed as
 * absolute targets: their PC is the address of the first extension word, and
 * a suppressed PC (ZPC) is zero (M68000PM/AD Rev. 1, 2.2.11-2.2.15). */
static uint32_t pcRelativeBase(const MCInst *MI, const cs_m68k_op *op)
{
	return op->mem.pc_offset ? (uint32_t)MI->address + op->mem.pc_offset :
				   0;
}

static void printIndex8BitDisp(SStream *O, uint32_t pc_base,
			       const cs_m68k_op *op)
{
	if (op->address_mode == M68K_AM_PCI_INDEX_8_BIT_DISP) {
		SStream_concat(O, "$%" PRIx32 "(pc, ", pc_base + op->mem.disp);
	} else {
		SStream_concat(O, "%s$%" PRIx32 "(%s, ",
			       op->mem.disp < 0 ? "-" : "",
			       uabs32(op->mem.disp),
			       getRegName(op->mem.base_reg));
	}
	printIndexReg(O, op);
	printScaleFactor(O, op->mem.scale, 1);
	SStream_concat0(O, ")");
}

static void printRegAddrMode(SStream *O, uint32_t pc_base, const cs_m68k_op *op)
{
	m68k_reg base_reg = op->type == M68K_OP_MEM ? op->mem.base_reg :
						      op->reg;

	switch (op->address_mode) {
	case M68K_AM_REG_DIRECT_DATA:
	case M68K_AM_REG_DIRECT_ADDR:
		printRegisterName(O, op);
		break;
	case M68K_AM_REGI_ADDR:
		SStream_concat(O, "(%s)", getRegName(base_reg));
		break;
	case M68K_AM_REGI_ADDR_POST_INC:
		SStream_concat(O, "(%s)+", getRegName(base_reg));
		break;
	case M68K_AM_REGI_ADDR_PRE_DEC:
		SStream_concat(O, "-(%s)", getRegName(base_reg));
		break;
	case M68K_AM_REGI_ADDR_DISP:
		SStream_concat(O, "%s$%" PRIx32 "(%s)",
			       op->mem.disp < 0 ? "-" : "",
			       uabs32(op->mem.disp), getRegName(base_reg));
		break;
	case M68K_AM_PCI_DISP:
		SStream_concat(O, "$%" PRIx32 "(pc)", pc_base + op->mem.disp);
		break;
	default:
		break;
	}
}

static void printBaseDisp(SStream *O, uint32_t pc_base, const cs_m68k_op *op)
{
	int is_pc = (op->address_mode == M68K_AM_PCI_INDEX_BASE_DISP);

	if (is_pc) {
		SStream_concat(O, "$%" PRIx32, pc_base + op->mem.in_disp);
	} else if (op->mem.in_disp != 0) {
		SStream_concat(O, "%s$%" PRIx32,
			       op->mem.in_disp >= 0 ? "" : "-",
			       uabs32(op->mem.in_disp));
	}

	SStream_concat0(O, "(");

	/* pc or an; zpc for a suppressed PC, nothing for a suppressed an */
	if (op->mem.base_reg != M68K_REG_INVALID)
		SStream_concat0(O, getRegName(op->mem.base_reg));
	else if (is_pc)
		SStream_concat0(O, "zpc");

	if ((is_pc || op->mem.base_reg != M68K_REG_INVALID) &&
	    op->mem.index_reg != M68K_REG_INVALID)
		SStream_concat0(O, ", ");

	if (op->mem.index_reg != M68K_REG_INVALID) {
		printIndexReg(O, op);
		printScaleFactor(O, op->mem.scale, 0);
	}

	SStream_concat0(O, ")");
}

static void printMemIndirect(SStream *O, uint32_t pc_base, const cs_m68k_op *op)
{
	int is_pc = (op->address_mode == M68K_AM_PC_MEMI_POST_INDEX ||
		     op->address_mode == M68K_AM_PC_MEMI_PRE_INDEX);
	int is_post = (op->address_mode == M68K_AM_MEMI_POST_INDEX ||
		       op->address_mode == M68K_AM_PC_MEMI_POST_INDEX);
	int is_pre = (op->address_mode == M68K_AM_MEMI_PRE_INDEX ||
		      op->address_mode == M68K_AM_PC_MEMI_PRE_INDEX);

	SStream_concat0(O, "([");

	if (is_pc) {
		SStream_concat(O, "$%" PRIx32, pc_base + op->mem.in_disp);
	} else if (op->mem.in_disp != 0) {
		SStream_concat(O, "%s$%" PRIx32,
			       op->mem.in_disp >= 0 ? "" : "-",
			       uabs32(op->mem.in_disp));
	}

	if (op->mem.base_reg != M68K_REG_INVALID) {
		if (is_pc || op->mem.in_disp != 0)
			SStream_concat(O, ", %s", getRegName(op->mem.base_reg));
		else
			SStream_concat0(O, getRegName(op->mem.base_reg));
	} else if (is_pc) {
		SStream_concat0(O, ", zpc");
	}

	if (is_post)
		SStream_concat0(O, "]");

	if (op->mem.index_reg != M68K_REG_INVALID) {
		/* bd and the base register can both be suppressed */
		if (is_post || is_pc || op->mem.in_disp != 0 ||
		    op->mem.base_reg != M68K_REG_INVALID)
			SStream_concat0(O, ", ");
		printIndexReg(O, op);
	}

	printScaleFactor(O, op->mem.scale, 0);

	if (is_pre)
		SStream_concat0(O, "]");

	if (op->mem.out_disp != 0) {
		SStream_concat(O, ", %s$%" PRIx32,
			       op->mem.out_disp >= 0 ? "" : "-",
			       uabs32(op->mem.out_disp));
	}

	SStream_concat0(O, ")");
}

static void printAddressingMode(SStream *O, const MCInst *MI,
				const cs_m68k *inst, const cs_m68k_op *op)
{
	switch (op->address_mode) {
	case M68K_AM_NONE:
		switch (op->type) {
		case M68K_OP_REG_BITS:
			registerBits(O, op);
			break;
		case M68K_OP_REG_PAIR:
			registerPair(O, op);
			break;
		case M68K_OP_REG:
			printRegisterName(O, op);
			break;
		case M68K_OP_SHIFT:
			if (op->flags & M68K_OP_FLAG_SHIFT_LEFT)
				SStream_concat0(O, "<<");
			else if (op->flags & M68K_OP_FLAG_SHIFT_RIGHT)
				SStream_concat0(O, ">>");
			break;
		default:
			break;
		}
		break;

	case M68K_AM_REG_DIRECT_DATA:
	case M68K_AM_REG_DIRECT_ADDR:
	case M68K_AM_REGI_ADDR:
	case M68K_AM_REGI_ADDR_POST_INC:
	case M68K_AM_REGI_ADDR_PRE_DEC:
	case M68K_AM_REGI_ADDR_DISP:
	case M68K_AM_PCI_DISP:
		printRegAddrMode(O, pcRelativeBase(MI, op), op);
		break;
	case M68K_AM_ABSOLUTE_DATA_SHORT:
		SStream_concat(O, "$%" PRIx32 ".w", (uint32_t)op->mem.address);
		break;
	case M68K_AM_ABSOLUTE_DATA_LONG:
		SStream_concat(O, "$%" PRIx64 ".l", (uint64_t)op->mem.address);
		break;
	case M68K_AM_IMMEDIATE:
		printImmediate(O, inst, op);
		break;
	case M68K_AM_PCI_INDEX_8_BIT_DISP:
	case M68K_AM_AREGI_INDEX_8_BIT_DISP:
		printIndex8BitDisp(O, pcRelativeBase(MI, op), op);
		break;
	case M68K_AM_PCI_INDEX_BASE_DISP:
	case M68K_AM_AREGI_INDEX_BASE_DISP:
		printBaseDisp(O, pcRelativeBase(MI, op), op);
		break;
	case M68K_AM_PC_MEMI_POST_INDEX:
	case M68K_AM_PC_MEMI_PRE_INDEX:
	case M68K_AM_MEMI_PRE_INDEX:
	case M68K_AM_MEMI_POST_INDEX:
		printMemIndirect(O, pcRelativeBase(MI, op), op);
		break;
	case M68K_AM_BRANCH_DISPLACEMENT:
		SStream_concat(O, "$%" PRIx32,
			       (uint32_t)MI->address + 2u +
				       (uint32_t)op->br_disp.disp);
		break;
	default:
		break;
	}

	printBitfield(O, op);
	if (op->flags & M68K_OP_FLAG_MEM_UPDATE)
		SStream_concat0(O, "&");
}

static void printCas2Pair(SStream *O, const MCInst *MI, const cs_m68k *ext,
			  const cs_m68k_op *op)
{
	(void)MI;
	(void)ext;
	SStream_concat(O, "(%s):(%s)", s_reg_names[op->reg_pair.reg_0],
		       s_reg_names[op->reg_pair.reg_1]);
}

static void printCacheName(SStream *O, const MCInst *MI, const cs_m68k *ext,
			   const cs_m68k_op *op)
{
	unsigned int sel = (unsigned int)op->imm;

	(void)MI;
	(void)ext;
	if (sel < ARR_SIZE(s_cache_names))
		SStream_concat0(O, s_cache_names[sel]);
	else
		SStream_concat(O, "#$%" PRIx64, op->imm);
}

static void printKFactor(SStream *O, const MCInst *MI, const cs_m68k *ext,
			 const cs_m68k_op *op)
{
	if (op->type == M68K_OP_IMM)
		SStream_concat(O, "#%" PRId64, (int64_t)op->imm);
	else
		printAddressingMode(O, MI, ext, op);
}

static void printOpSize(SStream *O, const cs_m68k *ext)
{
	switch (ext->op_size.type) {
	case M68K_SIZE_TYPE_INVALID:
		break;
	case M68K_SIZE_TYPE_CPU:
		switch (ext->op_size.cpu_size) {
		case M68K_CPU_SIZE_BYTE:
			SStream_concat0(O, ".b");
			break;
		case M68K_CPU_SIZE_WORD:
			SStream_concat0(O, ".w");
			break;
		case M68K_CPU_SIZE_LONG:
			SStream_concat0(O, ".l");
			break;
		case M68K_CPU_SIZE_NONE:
			break;
		}
		break;
	case M68K_SIZE_TYPE_FPU:
		switch (ext->op_size.fpu_size) {
		case M68K_FPU_SIZE_SINGLE:
			SStream_concat0(O, ".s");
			break;
		case M68K_FPU_SIZE_DOUBLE:
			SStream_concat0(O, ".d");
			break;
		case M68K_FPU_SIZE_EXTENDED:
			SStream_concat0(O, ".x");
			break;
		case M68K_FPU_SIZE_PACKED:
			SStream_concat0(O, ".p");
			break;
		case M68K_FPU_SIZE_NONE:
			break;
		}
		break;
	}
}
#endif

#define M68K_GEN_PRINT_OPS
#include "M68KGenPrintTables.inc"
#undef M68K_GEN_PRINT_OPS

void M68K_printInst(MCInst *MI, SStream *O, void *PrinterInfo)
{
#ifndef CAPSTONE_DIET
	const cs_m68k *ext = detail_is_set(MI) ? &get_detail(MI)->m68k :
						 (const cs_m68k *)PrinterInfo;

	SStream_concat0(O, (char *)s_instruction_names[MI->Opcode]);
	printOpSize(O, ext);
	SStream_concat0(O, " ");
	m68k_gen_print_operands(O, MI, ext);
#else
	(void)MI;
	(void)O;
	(void)PrinterInfo;
#endif
}

const char *M68K_reg_name(csh handle, unsigned int reg)
{
	(void)handle;
#ifdef CAPSTONE_DIET
	(void)reg;
	return NULL;
#else
	if (reg >= ARR_SIZE(s_reg_names)) {
		return NULL;
	}
	return s_reg_names[(int)reg];
#endif
}

void M68K_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id)
{
	(void)h;
	insn->id = id; // These id's matches for 68k
}

const char *M68K_insn_name(csh handle, unsigned int id)
{
	(void)handle;
#ifdef CAPSTONE_DIET
	(void)id;
	return NULL;
#else
	if (id >= ARR_SIZE(s_instruction_names)) {
		return NULL;
	}
	return s_instruction_names[id];
#endif
}

const char *M68K_group_name(csh handle, unsigned int id)
{
	(void)handle;
#ifndef CAPSTONE_DIET
	return id2name(group_name_maps, ARR_SIZE(group_name_maps), id);
#else
	(void)id;
	return NULL;
#endif
}

#ifndef CAPSTONE_DIET
void M68K_reg_access(const cs_insn *insn, cs_regs regs_read,
		     uint8_t *regs_read_count, cs_regs regs_write,
		     uint8_t *regs_write_count)
{
	uint8_t read_count, write_count;

	read_count = insn->detail->regs_read_count;
	write_count = insn->detail->regs_write_count;

	// implicit registers
	memcpy(regs_read, insn->detail->regs_read,
	       read_count * sizeof(insn->detail->regs_read[0]));
	memcpy(regs_write, insn->detail->regs_write,
	       write_count * sizeof(insn->detail->regs_write[0]));

	*regs_read_count = read_count;
	*regs_write_count = write_count;
}
#endif
