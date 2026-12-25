/* ======================================================================== */
/* ========================= LICENSING & COPYRIGHT ======================== */
/* ======================================================================== */
/*
 *                                  MUSASHI
 *                                Version 3.4
 *
 * A portable Motorola M680x0 processor emulation engine.
 * Copyright 1998-2001 Karl Stenerud.  All rights reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.

 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/* The code below is based on MUSASHI but has been heavily modified for Capstone by
 * Daniel Collin <daniel@collin.com> 2015-2019 */

/* ======================================================================== */
/* ================================ INCLUDES ============================== */
/* ======================================================================== */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../cs_priv.h"
#include "../../utils.h"

#include "../../MCInst.h"
#include "../../MCInstrDesc.h"
#include "../../MCRegisterInfo.h"
#include "../../MathExtras.h"
#include "M68KDisassembler.h"
#include "M68KInstPrinter.h"

///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

static unsigned int m68k_read_disassembler_16(const m68k_info *info,
					      const uint64_t addr)
{
	const uint16_t v0 = info->code[addr + 0];
	const uint16_t v1 = info->code[addr + 1];
	return (v0 << 8) | v1;
}

static unsigned int m68k_read_disassembler_32(const m68k_info *info,
					      const uint64_t addr)
{
	const uint32_t v0 = info->code[addr + 0];
	const uint32_t v1 = info->code[addr + 1];
	const uint32_t v2 = info->code[addr + 2];
	const uint32_t v3 = info->code[addr + 3];
	return (v0 << 24) | (v1 << 16) | (v2 << 8) | v3;
}

static uint64_t m68k_read_disassembler_64(const m68k_info *info,
					  const uint64_t addr)
{
	const uint64_t v0 = info->code[addr + 0];
	const uint64_t v1 = info->code[addr + 1];
	const uint64_t v2 = info->code[addr + 2];
	const uint64_t v3 = info->code[addr + 3];
	const uint64_t v4 = info->code[addr + 4];
	const uint64_t v5 = info->code[addr + 5];
	const uint64_t v6 = info->code[addr + 6];
	const uint64_t v7 = info->code[addr + 7];
	return (v0 << 56) | (v1 << 48) | (v2 << 40) | (v3 << 32) | (v4 << 24) |
	       (v5 << 16) | (v6 << 8) | v7;
}

static unsigned int m68k_read_safe_16(const m68k_info *info,
				      const uint64_t address)
{
	const uint64_t addr = (address - info->baseAddress) &
			      info->address_mask;
	if (info->code_len < addr + 2) {
		return 0xaaaa;
	}
	return m68k_read_disassembler_16(info, addr);
}

static unsigned int m68k_read_safe_32(const m68k_info *info,
				      const uint64_t address)
{
	const uint64_t addr = (address - info->baseAddress) &
			      info->address_mask;
	if (info->code_len < addr + 4) {
		return 0xaaaaaaaa;
	}
	return m68k_read_disassembler_32(info, addr);
}

static uint64_t m68k_read_safe_64(const m68k_info *info, const uint64_t address)
{
	const uint64_t addr = (address - info->baseAddress) &
			      info->address_mask;
	if (info->code_len < addr + 8) {
		return 0xaaaaaaaaaaaaaaaaLL;
	}
	return m68k_read_disassembler_64(info, addr);
}

/* ======================================================================== */
/* =============================== PROTOTYPES ============================= */
/* ======================================================================== */

/* make signed integers 100% portably */
static int make_int_8(int value);
static int make_int_16(int value);

/* Stuff to build the opcode handler jump table */
static void d68000_invalid(m68k_info *info);
static void d68030_pmmu(m68k_info *info);
static void d68040_pflush(m68k_info *info);
static void d68040_ptest(m68k_info *info);
static void d68040_cpush(m68k_info *info);
static int instruction_is_valid(m68k_info *info, uint32_t word_check);

typedef struct {
	void (*instruction)(m68k_info *info); /* handler function */
	uint16_t word2_mask; /* mask the 2nd word */
	uint16_t word2_match; /* what to match after masking */
} instruction_struct;

static inline void invalid_insn(m68k_info *info)
{
	info->inst->Opcode = M68K_INS_INVALID;
	info->pc = (uint32_t)info->baseAddress;
}

/* ======================================================================== */
/* ================================= DATA ================================= */
/* ======================================================================== */

static const instruction_struct g_instruction_table[0x10000];

/* used by ops like asr, ror, addq, etc */
static const uint32_t g_3bit_qdata_table[8] = { 8, 1, 2, 3, 4, 5, 6, 7 };

static const uint32_t g_5bit_data_table[32] = {
	32, 1,	2,  3,	4,  5,	6,  7,	8,  9,	10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
};

static const m68k_insn s_branch_lut[] = {
	M68K_INS_INVALID, M68K_INS_INVALID, M68K_INS_BHI, M68K_INS_BLS,
	M68K_INS_BCC,	  M68K_INS_BCS,	    M68K_INS_BNE, M68K_INS_BEQ,
	M68K_INS_BVC,	  M68K_INS_BVS,	    M68K_INS_BPL, M68K_INS_BMI,
	M68K_INS_BGE,	  M68K_INS_BLT,	    M68K_INS_BGT, M68K_INS_BLE,
};

/* MC68851 PBcc condition field, M68000PRM section 6 (PBcc). */
static const m68k_insn s_pbcc_lut[] = {
	M68K_INS_PBBS, M68K_INS_PBBC, M68K_INS_PBLS, M68K_INS_PBLC,
	M68K_INS_PBSS, M68K_INS_PBSC, M68K_INS_PBAS, M68K_INS_PBAC,
	M68K_INS_PBWS, M68K_INS_PBWC, M68K_INS_PBIS, M68K_INS_PBIC,
	M68K_INS_PBGS, M68K_INS_PBGC, M68K_INS_PBCS, M68K_INS_PBCC,
};

static const m68k_insn s_dbcc_lut[] = {
	M68K_INS_DBT,  M68K_INS_DBF,  M68K_INS_DBHI, M68K_INS_DBLS,
	M68K_INS_DBCC, M68K_INS_DBCS, M68K_INS_DBNE, M68K_INS_DBEQ,
	M68K_INS_DBVC, M68K_INS_DBVS, M68K_INS_DBPL, M68K_INS_DBMI,
	M68K_INS_DBGE, M68K_INS_DBLT, M68K_INS_DBGT, M68K_INS_DBLE,
};

static const m68k_insn s_scc_lut[] = {
	M68K_INS_ST,  M68K_INS_SF,  M68K_INS_SHI, M68K_INS_SLS,
	M68K_INS_SCC, M68K_INS_SCS, M68K_INS_SNE, M68K_INS_SEQ,
	M68K_INS_SVC, M68K_INS_SVS, M68K_INS_SPL, M68K_INS_SMI,
	M68K_INS_SGE, M68K_INS_SLT, M68K_INS_SGT, M68K_INS_SLE,
};

static const m68k_insn s_trap_lut[] = {
	M68K_INS_TRAPT,	 M68K_INS_TRAPF,  M68K_INS_TRAPHI, M68K_INS_TRAPLS,
	M68K_INS_TRAPCC, M68K_INS_TRAPCS, M68K_INS_TRAPNE, M68K_INS_TRAPEQ,
	M68K_INS_TRAPVC, M68K_INS_TRAPVS, M68K_INS_TRAPPL, M68K_INS_TRAPMI,
	M68K_INS_TRAPGE, M68K_INS_TRAPLT, M68K_INS_TRAPGT, M68K_INS_TRAPLE,
};

/* ======================================================================== */
/* =========================== UTILITY FUNCTIONS ========================== */
/* ======================================================================== */

static unsigned int peek_imm_8(const m68k_info *info)
{
	return (m68k_read_safe_16((info), (info)->pc) & 0xff);
}
static unsigned int peek_imm_16(const m68k_info *info)
{
	return m68k_read_safe_16((info), (info)->pc);
}
static unsigned int peek_imm_32(const m68k_info *info)
{
	return m68k_read_safe_32((info), (info)->pc);
}
static unsigned long long peek_imm_64(const m68k_info *info)
{
	return m68k_read_safe_64((info), (info)->pc);
}

static unsigned int read_imm_8(m68k_info *info)
{
	const unsigned int value = peek_imm_8(info);
	(info)->pc += 2;
	return value & 0xff;
}
static unsigned int read_imm_16(m68k_info *info)
{
	const unsigned int value = peek_imm_16(info);
	(info)->pc += 2;
	return value & 0xffff;
}
static unsigned int read_imm_32(m68k_info *info)
{
	const unsigned int value = peek_imm_32(info);
	(info)->pc += 4;
	return value & 0xffffffff;
}
static unsigned long long read_imm_64(m68k_info *info)
{
	const unsigned long long value = peek_imm_64(info);
	(info)->pc += 8;
	return value & 0xffffffffffffffff;
}

/* Read a 12-byte Motorola extended-precision immediate: sign+exponent word,
 * reserved word, and 64-bit significand. */
static bool imm_bytes_available(const m68k_info *info, size_t size)
{
	const uint64_t addr = (info->pc - info->baseAddress) &
			      info->address_mask;
	return addr <= info->code_len && info->code_len - addr >= size;
}

static bool read_imm_extended(m68k_info *info, m68k_op_fp_extended *value)
{
	if (!imm_bytes_available(info, 12))
		return false;

	memset(value, 0, sizeof(*value));
	value->sign_exp = (uint16_t)read_imm_16(info);
	value->reserved = (uint16_t)read_imm_16(info);
	value->significand = read_imm_64(info);
	return true;
}

/* Read a 12-byte Motorola packed-decimal immediate. */
static bool read_imm_packed(m68k_info *info, m68k_op_fp_packed *value)
{
	if (!imm_bytes_available(info, 12))
		return false;

	memset(value, 0, sizeof(*value));
	value->header = read_imm_32(info);
	value->fraction = read_imm_64(info);
	return true;
}

/* 100% portable signed int generators */
static int make_int_8(int value)
{
	return (value & 0x80) ? value | ~0xff : value & 0xff;
}

static int make_int_16(int value)
{
	return (value & 0x8000) ? value | ~0xffff : value & 0xffff;
}

/* M68000PM/AD Rev. 1, 2.2.11-2.2.15: the PC of a PC-relative EA is the
 * address of its first extension word. Call before reading that word. */
static uint8_t pc_ext_offset(const m68k_info *info)
{
	return (uint8_t)(info->pc - (uint32_t)info->baseAddress);
}

/* M68000PM/AD Rev. 1, Fig. 2-2 and Tables 2-1/2-2: bit 3, BD SIZE 00,
 * I/IS 100, and I/IS 1xx with the index suppressed are reserved. */
static bool full_ext_is_reserved(uint32_t extension)
{
	uint32_t iis = extension & 0x7;

	return (extension & 0x8) || (extension & 0x30) == 0x0 || iis == 0x4 ||
	       (!EXT_INDEX_REGISTER_PRESENT(extension) && iis > 0x4);
}

static bool get_with_index_address_mode(m68k_info *info, cs_m68k_op *op,
					uint32_t instruction, uint32_t size,
					bool is_pc)
{
	uint8_t pc_offset = pc_ext_offset(info);
	uint32_t extension = read_imm_16(info);

	op->address_mode = M68K_AM_AREGI_INDEX_BASE_DISP;

	if (EXT_FULL(extension)) {
		uint32_t preindex;
		uint32_t postindex;

		if (full_ext_is_reserved(extension))
			return false;

		op->mem.base_reg = M68K_REG_INVALID;
		op->mem.index_reg = M68K_REG_INVALID;

		op->mem.in_disp =
			EXT_BASE_DISPLACEMENT_PRESENT(extension) ?
				(EXT_BASE_DISPLACEMENT_LONG(extension) ?
					 read_imm_32(info) :
					 (int16_t)read_imm_16(info)) :
				0;

		op->mem.in_disp_size =
			EXT_BASE_DISPLACEMENT_PRESENT(extension) &&
					EXT_BASE_DISPLACEMENT_LONG(extension) ?
				1 :
				0;

		op->mem.out_disp =
			EXT_OUTER_DISPLACEMENT_PRESENT(extension) ?
				(EXT_OUTER_DISPLACEMENT_LONG(extension) ?
					 read_imm_32(info) :
					 (int16_t)read_imm_16(info)) :
				0;

		op->mem.out_disp_size =
			EXT_OUTER_DISPLACEMENT_PRESENT(extension) &&
					EXT_OUTER_DISPLACEMENT_LONG(extension) ?
				1 :
				0;

		/* A suppressed PC (ZPC) is zero and leaves pc_offset 0. */
		if (EXT_BASE_REGISTER_PRESENT(extension)) {
			if (is_pc) {
				op->mem.base_reg = M68K_REG_PC;
				op->mem.pc_offset = pc_offset;
			} else {
				op->mem.base_reg =
					M68K_REG_A0 + (instruction & 7);
			}
		}

		if (EXT_INDEX_REGISTER_PRESENT(extension)) {
			if (EXT_INDEX_AR(extension)) {
				op->mem.index_reg =
					M68K_REG_A0 +
					EXT_INDEX_REGISTER(extension);
			} else {
				op->mem.index_reg =
					M68K_REG_D0 +
					EXT_INDEX_REGISTER(extension);
			}

			op->mem.index_size = EXT_INDEX_LONG(extension) ? 1 : 0;

			if (EXT_INDEX_SCALE(extension)) {
				op->mem.scale = 1 << EXT_INDEX_SCALE(extension);
			}
		}

		preindex = (extension & 7) > 0 && (extension & 7) < 4;
		postindex = (extension & 7) > 4;

		if (preindex) {
			op->address_mode = is_pc ? M68K_AM_PC_MEMI_PRE_INDEX :
						   M68K_AM_MEMI_PRE_INDEX;
		} else if (postindex) {
			op->address_mode = is_pc ? M68K_AM_PC_MEMI_POST_INDEX :
						   M68K_AM_MEMI_POST_INDEX;
		} else {
			op->address_mode =
				is_pc ? M68K_AM_PCI_INDEX_BASE_DISP :
					M68K_AM_AREGI_INDEX_BASE_DISP;
		}

		return true;
	}

	op->mem.index_reg =
		(EXT_INDEX_AR(extension) ? M68K_REG_A0 : M68K_REG_D0) +
		EXT_INDEX_REGISTER(extension);
	op->mem.index_size = EXT_INDEX_LONG(extension) ? 1 : 0;

	if (is_pc) {
		op->mem.base_reg = M68K_REG_PC;
		op->mem.pc_offset = pc_offset;
		op->address_mode = M68K_AM_PCI_INDEX_8_BIT_DISP;
	} else {
		op->mem.base_reg = M68K_REG_A0 + (instruction & 7);
		op->address_mode = M68K_AM_AREGI_INDEX_8_BIT_DISP;
	}

	op->mem.disp = (int8_t)(extension & 0xff);
	op->mem.disp_size = 0;

	if (EXT_INDEX_SCALE(extension)) {
		op->mem.scale = 1 << EXT_INDEX_SCALE(extension);
	}

	return true;
}

/* Raw effective-address encoding bits, used before get_ea_mode_op() consumes
 * any extension words and fills cs_m68k_op.address_mode. The control and
 * alterable-control classifications follow Table 4-21 on page 4-133 of the
 * Motorola MC68881/MC68882 Floating-Point Coprocessor User's Manual, first
 * edition (1987):
 * https://www.bitsavers.org/components/motorola/68000/68020/MC68881_MC68882_Floating-Point_Coprocessor_Users_Manual_1ed_1987.pdf
 */
enum {
	M68K_EA_REGISTER_MASK = 0x07,
	M68K_EA_MODE_SHIFT = 3,
	M68K_EA_FIELD_MASK = 0x3f,
	M68K_EA_DATA_DIRECT_D0 = 0x00,
	M68K_EA_ADDR_DIRECT_A7 = 0x0f,
	M68K_EA_ADDR_INDIRECT_DISP_A7 = 0x2f,
	M68K_EA_IMMEDIATE_FIELD = 0x3c,
};

enum {
	M68K_EA_MODE_DATA_DIRECT = 0,
	M68K_EA_MODE_ADDR_DIRECT = 1,
	M68K_EA_MODE_ADDR_INDIRECT = 2,
	M68K_EA_MODE_ADDR_INDIRECT_POST_INC = 3,
	M68K_EA_MODE_ADDR_INDIRECT_PRE_DEC = 4,
	M68K_EA_MODE_ADDR_INDIRECT_DISP = 5,
	M68K_EA_MODE_ADDR_INDIRECT_INDEX = 6,
	M68K_EA_MODE_EXTENDED = 7,
};

enum {
	M68K_EA_EXT_ABSOLUTE_SHORT = 0,
	M68K_EA_EXT_ABSOLUTE_LONG = 1,
	M68K_EA_EXT_PC_DISPLACEMENT = 2,
	M68K_EA_EXT_PC_INDEX = 3,
};

static uint32_t m68k_ea_field(uint32_t ir)
{
	return ir & M68K_EA_FIELD_MASK;
}

static uint32_t m68k_ea_mode(uint32_t ir)
{
	return m68k_ea_field(ir) >> M68K_EA_MODE_SHIFT;
}

static uint32_t m68k_ea_register(uint32_t ir)
{
	return ir & M68K_EA_REGISTER_MASK;
}

static bool m68k_ea_is_data_register_direct(uint32_t ir)
{
	return m68k_ea_mode(ir) == M68K_EA_MODE_DATA_DIRECT;
}

static bool m68k_ea_is_register_direct(uint32_t ir)
{
	return m68k_ea_field(ir) <= M68K_EA_ADDR_DIRECT_A7;
}

static bool m68k_ea_is_immediate(uint32_t ir)
{
	return m68k_ea_field(ir) == M68K_EA_IMMEDIATE_FIELD;
}

static bool m68k_ea_is_control(uint32_t ir)
{
	uint32_t mode = m68k_ea_mode(ir);
	return mode == M68K_EA_MODE_ADDR_INDIRECT ||
	       mode == M68K_EA_MODE_ADDR_INDIRECT_DISP ||
	       mode == M68K_EA_MODE_ADDR_INDIRECT_INDEX ||
	       (mode == M68K_EA_MODE_EXTENDED &&
		m68k_ea_register(ir) <= M68K_EA_EXT_PC_INDEX);
}

static bool m68k_ea_is_alterable_control(uint32_t ir)
{
	uint32_t mode = m68k_ea_mode(ir);
	return mode == M68K_EA_MODE_ADDR_INDIRECT ||
	       mode == M68K_EA_MODE_ADDR_INDIRECT_DISP ||
	       mode == M68K_EA_MODE_ADDR_INDIRECT_INDEX ||
	       (mode == M68K_EA_MODE_EXTENDED &&
		m68k_ea_register(ir) <= M68K_EA_EXT_ABSOLUTE_LONG);
}

static bool m68k_ea_is_data_alterable(uint32_t ir)
{
	uint32_t mode = m68k_ea_mode(ir);
	return mode != M68K_EA_MODE_ADDR_DIRECT &&
	       (mode != M68K_EA_MODE_EXTENDED ||
		m68k_ea_register(ir) <= M68K_EA_EXT_ABSOLUTE_LONG);
}

static bool m68k_ea_is_data_register_direct_or_immediate(uint32_t ir)
{
	return m68k_ea_is_data_register_direct(ir) || m68k_ea_is_immediate(ir);
}

/* Make string of effective address mode */
static bool get_ea_mode_op(m68k_info *info, cs_m68k_op *op,
			   uint32_t instruction, uint32_t size)
{
	// default to memory

	op->type = M68K_OP_MEM;

	switch (m68k_ea_field(instruction)) {
	case 0x00:
	case 0x01:
	case 0x02:
	case 0x03:
	case 0x04:
	case 0x05:
	case 0x06:
	case 0x07:
		/* data register direct */
		op->address_mode = M68K_AM_REG_DIRECT_DATA;
		op->reg = M68K_REG_D0 + (instruction & 7);
		op->type = M68K_OP_REG;
		break;

	case 0x08:
	case 0x09:
	case 0x0a:
	case 0x0b:
	case 0x0c:
	case 0x0d:
	case 0x0e:
	case 0x0f:
		/* address register direct */
		op->address_mode = M68K_AM_REG_DIRECT_ADDR;
		op->reg = M68K_REG_A0 + (instruction & 7);
		op->type = M68K_OP_REG;
		break;

	case 0x10:
	case 0x11:
	case 0x12:
	case 0x13:
	case 0x14:
	case 0x15:
	case 0x16:
	case 0x17:
		/* address register indirect */
		op->address_mode = M68K_AM_REGI_ADDR;
		op->mem.base_reg = M68K_REG_A0 + (instruction & 7);
		break;

	case 0x18:
	case 0x19:
	case 0x1a:
	case 0x1b:
	case 0x1c:
	case 0x1d:
	case 0x1e:
	case 0x1f:
		/* address register indirect with postincrement */
		op->address_mode = M68K_AM_REGI_ADDR_POST_INC;
		op->mem.base_reg = M68K_REG_A0 + (instruction & 7);
		break;

	case 0x20:
	case 0x21:
	case 0x22:
	case 0x23:
	case 0x24:
	case 0x25:
	case 0x26:
	case 0x27:
		/* address register indirect with predecrement */
		op->address_mode = M68K_AM_REGI_ADDR_PRE_DEC;
		op->mem.base_reg = M68K_REG_A0 + (instruction & 7);
		break;

	case 0x28:
	case 0x29:
	case 0x2a:
	case 0x2b:
	case 0x2c:
	case 0x2d:
	case 0x2e:
	case 0x2f:
		/* address register indirect with displacement*/
		op->address_mode = M68K_AM_REGI_ADDR_DISP;
		op->mem.base_reg = M68K_REG_A0 + (instruction & 7);
		op->mem.disp = (int16_t)read_imm_16(info);
		op->mem.disp_size = 1;
		break;

	case 0x30:
	case 0x31:
	case 0x32:
	case 0x33:
	case 0x34:
	case 0x35:
	case 0x36:
	case 0x37:
		/* address register indirect with index */
		if (!get_with_index_address_mode(info, op, instruction, size,
						 false))
			return false;
		break;

	case 0x38:
		/* absolute short address */
		op->address_mode = M68K_AM_ABSOLUTE_DATA_SHORT;
		op->mem.address = read_imm_16(info);
		break;

	case 0x39:
		/* absolute long address */
		op->address_mode = M68K_AM_ABSOLUTE_DATA_LONG;
		op->mem.address = read_imm_32(info);
		break;

	case 0x3a:
		/* program counter with displacement */
		op->address_mode = M68K_AM_PCI_DISP;
		op->mem.pc_offset = pc_ext_offset(info);
		op->mem.disp = (int16_t)read_imm_16(info);
		op->mem.disp_size = 1;
		break;

	case 0x3b:
		/* program counter with index */
		if (!get_with_index_address_mode(info, op, instruction, size,
						 true))
			return false;
		break;

	case 0x3c:
		op->address_mode = M68K_AM_IMMEDIATE;
		op->type = M68K_OP_IMM;

		if (size == 1)
			op->imm = read_imm_8(info);
		else if (size == 2)
			op->imm = read_imm_16(info);
		else if (size == 4)
			op->imm = read_imm_32(info);
		else
			op->imm = read_imm_64(info);

		break;

	default:
		return false;
	}

	return true;
}

static void set_insn_group(m68k_info *info, m68k_group_type group)
{
	info->groups[info->groups_count++] = (uint8_t)group;
}

static cs_m68k *build_init_op(m68k_info *info, int opcode, int count, int size)
{
	cs_m68k *ext;

	MCInst_setOpcode(info->inst, opcode);

	ext = &info->extension;

	ext->op_count = (uint8_t)count;
	ext->op_size.type = M68K_SIZE_TYPE_CPU;
	ext->op_size.cpu_size = size;

	return ext;
}

static cs_m68k *build_init_fpu_condition_op(m68k_info *info, int base_opcode,
					    uint32_t condition_word, int count,
					    int size)
{
	cs_m68k *ext = build_init_op(info, base_opcode, count, size);
	MCInst_setOpcode(info->inst, base_opcode + m68k_fpu_condition_index(
							   condition_word));
	return ext;
}

static void build_re_gen_1(m68k_info *info, bool isDreg, int opcode,
			   uint8_t size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (isDreg) {
		op0->address_mode = M68K_AM_REG_DIRECT_DATA;
		op0->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);
	} else {
		op0->address_mode = M68K_AM_REG_DIRECT_ADDR;
		op0->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);
	}

	if (!get_ea_mode_op(info, op1, info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_re_1(m68k_info *info, int opcode, uint8_t size)
{
	build_re_gen_1(info, true, opcode, size);
}

static void build_er_gen_1(m68k_info *info, bool isDreg, int opcode,
			   uint8_t size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, size)) {
		invalid_insn(info);
		return;
	}

	if (isDreg) {
		op1->address_mode = M68K_AM_REG_DIRECT_DATA;
		op1->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);
	} else {
		op1->address_mode = M68K_AM_REG_DIRECT_ADDR;
		op1->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);
	}
}

static void append_imm_operand(m68k_info *info, uint32_t value)
{
	cs_m68k *ext = &info->extension;
	cs_m68k_op *op = &ext->operands[ext->op_count];
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = value;
	ext->op_count++;
}

static void build_rr(m68k_info *info, int opcode, uint8_t size, int imm)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REG_DIRECT_DATA;
	op0->reg = M68K_REG_D0 + (info->ir & 7);

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);

	if (imm > 0)
		append_imm_operand(info, imm);
}

static void build_r(m68k_info *info, int opcode, uint8_t size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REG_DIRECT_DATA;
	op0->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + (info->ir & 7);
}

static void build_imm_ea(m68k_info *info, int opcode, uint8_t size,
			 uint32_t imm)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_IMM;
	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->imm = imm;

	if (!get_ea_mode_op(info, op1, info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_3bit_d(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_IMM;
	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->imm = g_3bit_qdata_table[(info->ir >> 9) & 7];

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + (info->ir & 7);
}

static void build_3bit_ea(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_IMM;
	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->imm = g_3bit_qdata_table[(info->ir >> 9) & 7];

	if (!get_ea_mode_op(info, op1, info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_mm(m68k_info *info, int opcode, uint8_t size, int imm)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REGI_ADDR_PRE_DEC;
	op0->reg = M68K_REG_A0 + (info->ir & 7);

	op1->address_mode = M68K_AM_REGI_ADDR_PRE_DEC;
	op1->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);

	if (imm > 0)
		append_imm_operand(info, imm);
}

static void build_ea(m68k_info *info, int opcode, uint8_t size)
{
	cs_m68k *ext = build_init_op(info, opcode, 1, size);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_ea_a(m68k_info *info, int opcode, uint8_t size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, size)) {
		invalid_insn(info);
		return;
	}

	op1->address_mode = M68K_AM_REG_DIRECT_ADDR;
	op1->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);
}

static void build_ea_ea(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, size)) {
		invalid_insn(info);
		return;
	}
	if (!get_ea_mode_op(info, op1,
			    (((info->ir >> 9) & 7) | ((info->ir >> 3) & 0x38)),
			    size)) {
		invalid_insn(info);
		return;
	}
}

static void build_pi_pi(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REGI_ADDR_POST_INC;
	op0->reg = M68K_REG_A0 + (info->ir & 7);

	op1->address_mode = M68K_AM_REGI_ADDR_POST_INC;
	op1->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);
}

static void build_imm_special_reg(m68k_info *info, int opcode, uint32_t imm,
				  int size, m68k_reg reg)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_IMM;
	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->imm = imm;

	op1->address_mode = M68K_AM_NONE;
	op1->reg = reg;
}

static void build_relative_branch(m68k_info *info, int opcode, int size,
				  int displacement)
{
	cs_m68k_op *op;
	cs_m68k *ext = build_init_op(info, opcode, 1, size);

	op = &ext->operands[0];

	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = displacement;
	op->br_disp.disp_size = size;

	set_insn_group(info, M68K_GRP_JUMP);
	set_insn_group(info, M68K_GRP_BRANCH_RELATIVE);
}

static void build_absolute_jump_with_immediate(m68k_info *info, int opcode,
					       int size, int immediate)
{
	cs_m68k_op *op;
	cs_m68k *ext = build_init_op(info, opcode, 1, size);

	op = &ext->operands[0];

	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = immediate;

	set_insn_group(info, M68K_GRP_JUMP);
}

static void build_bcc(m68k_info *info, int size, int displacement)
{
	build_relative_branch(info,
			      s_branch_lut[M68K_IR_CONDITION_NIBBLE(info)],
			      size, displacement);
}

static void build_trap(m68k_info *info, int size, int immediate)
{
	build_absolute_jump_with_immediate(
		info, s_trap_lut[M68K_IR_CONDITION_NIBBLE(info)], size,
		immediate);
}

static void build_dbxx(m68k_info *info, int opcode, int size, int displacement)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REG_DIRECT_DATA;
	op0->reg = M68K_REG_D0 + (info->ir & 7);

	op1->type = M68K_OP_BR_DISP;
	op1->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op1->br_disp.disp = displacement;
	op1->br_disp.disp_size = M68K_OP_BR_DISP_SIZE_LONG;

	set_insn_group(info, M68K_GRP_JUMP);
	set_insn_group(info, M68K_GRP_BRANCH_RELATIVE);
}

static void build_dbcc(m68k_info *info, int size, int displacement)
{
	build_dbxx(info, s_dbcc_lut[M68K_IR_CONDITION_NIBBLE(info)], size,
		   displacement);
}

static void build_d_d_ea(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k_op *op2;
	uint32_t extension = read_imm_16(info);
	cs_m68k *ext = build_init_op(info, opcode, 3, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];
	op2 = &ext->operands[2];

	op0->address_mode = M68K_AM_REG_DIRECT_DATA;
	op0->reg = M68K_REG_D0 + (extension & 7);

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + ((extension >> 6) & 7);

	if (!get_ea_mode_op(info, op2, info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_bitfield_ins(m68k_info *info, int opcode, int has_d_arg)
{
	uint8_t offset;
	uint8_t width;
	cs_m68k_op *op_ea;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 1, 0);
	uint32_t extension = read_imm_16(info);

	op_ea = &ext->operands[0];
	op1 = &ext->operands[1];

	if (BIT_B(extension))
		offset = M68K_BITFIELD_ENCODE_REG((extension >> 6) & 7);
	else
		offset = (extension >> 6) & 31;

	if (BIT_5(extension))
		width = M68K_BITFIELD_ENCODE_REG(extension & 7);
	else
		width = (uint8_t)g_5bit_data_table[extension & 31];

	if (has_d_arg) {
		ext->op_count = 2;
		op1->address_mode = M68K_AM_REG_DIRECT_DATA;
		op1->reg = M68K_REG_D0 + ((extension >> 12) & 7);
	}

	if (!get_ea_mode_op(info, op_ea, info->ir, 1)) {
		invalid_insn(info);
		return;
	}

	op_ea->mem.bitfield = 1;
	op_ea->mem.width = width;
	op_ea->mem.offset = offset;
}

static void build_d(m68k_info *info, int opcode, int size)
{
	cs_m68k *ext = build_init_op(info, opcode, 1, size);
	cs_m68k_op *op;

	op = &ext->operands[0];

	op->address_mode = M68K_AM_REG_DIRECT_DATA;
	op->reg = M68K_REG_D0 + (info->ir & 7);
}

static m68k_reg cf_reg_from_nibble(unsigned int reg)
{
	return (reg & 8) ? (m68k_reg)(M68K_REG_A0 + (reg & 7)) :
			   (m68k_reg)(M68K_REG_D0 + (reg & 7));
}

static m68k_reg cf_acc_reg(unsigned int acc)
{
	switch (acc & 3) {
	case 0:
		return M68K_REG_ACC0;
	case 1:
		return M68K_REG_ACC1;
	case 2:
		return M68K_REG_ACC2;
	default:
		return M68K_REG_ACC3;
	}
}

static void cf_build_reg_op(cs_m68k_op *op, m68k_reg reg)
{
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = reg;
}

static void cf_build_direct_reg_op(cs_m68k_op *op, m68k_reg reg)
{
	op->type = M68K_OP_REG;
	op->reg = reg;
	op->address_mode = (reg >= M68K_REG_A0 && reg <= M68K_REG_A7) ?
				   M68K_AM_REG_DIRECT_ADDR :
				   M68K_AM_REG_DIRECT_DATA;
}

static void cf_build_imm_op(cs_m68k_op *op, uint32_t imm)
{
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = imm;
}

static void cf_build_shift_op(cs_m68k_op *op, uint32_t shift)
{
	op->type = M68K_OP_SHIFT;
	op->address_mode = M68K_AM_NONE;
	op->flags = shift == 0x0200 ? M68K_OP_FLAG_SHIFT_LEFT :
				      M68K_OP_FLAG_SHIFT_RIGHT;
}

static void cf_build_mac_reg_op(cs_m68k_op *op, uint32_t reg, bool long_size)
{
	cf_build_direct_reg_op(op, cf_reg_from_nibble(reg));
	if (!long_size)
		op->flags = (reg & 0x10) ? M68K_OP_FLAG_REG_UPPER :
					   M68K_OP_FLAG_REG_LOWER;
}

static bool cf_mac_ea_is_valid(uint32_t ir)
{
	uint32_t mode = m68k_ea_mode(ir);

	/* ColdFire MAC/EMAC load forms accept (An), (An)+, -(An), and d16(An). */
	return mode >= M68K_EA_MODE_ADDR_INDIRECT &&
	       mode <= M68K_EA_MODE_ADDR_INDIRECT_DISP;
}

static bool cf_coproc_ea_is_valid(uint32_t ir)
{
	return m68k_ea_field(ir) <= M68K_EA_ADDR_INDIRECT_DISP_A7;
}

static bool cf_alterable_memory_ea_is_valid(uint32_t ir)
{
	uint32_t mode = m68k_ea_mode(ir);
	uint32_t reg = m68k_ea_register(ir);

	return (mode >= M68K_EA_MODE_ADDR_INDIRECT &&
		mode <= M68K_EA_MODE_ADDR_INDIRECT_INDEX) ||
	       (mode == M68K_EA_MODE_EXTENDED &&
		reg <= M68K_EA_EXT_ABSOLUTE_LONG);
}

static bool cf_sr_ccr_source_ea_is_valid(uint32_t ir)
{
	return m68k_ea_is_data_register_direct_or_immediate(ir);
}

static bool cf_sr_ccr_destination_ea_is_valid(uint32_t ir)
{
	return m68k_ea_is_data_register_direct(ir);
}

static uint16_t reverse_bits(uint32_t v)
{
	uint32_t r = v; // r will be reversed bits of v; first get LSB of v
	uint32_t s = 16 - 1; // extra shift needed at end

	for (v >>= 1; v; v >>= 1) {
		r <<= 1;
		r |= v & 1;
		s--;
	}

	r <<= s; // shift when v's highest bits are zero
	return r;
}

static uint8_t reverse_bits_8(uint32_t v)
{
	uint32_t r = v; // r will be reversed bits of v; first get LSB of v
	uint32_t s = 8 - 1; // extra shift needed at end

	for (v >>= 1; v; v >>= 1) {
		r <<= 1;
		r |= v & 1;
		s--;
	}

	r <<= s; // shift when v's highest bits are zero
	return r;
}

static void build_movem_re(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_REG_BITS;
	op0->register_bits = read_imm_16(info);

	if (!get_ea_mode_op(info, op1, info->ir, size)) {
		invalid_insn(info);
		return;
	}

	if (op1->address_mode == M68K_AM_REGI_ADDR_PRE_DEC)
		op0->register_bits = reverse_bits(op0->register_bits);
}

static void build_movem_er(m68k_info *info, int opcode, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, opcode, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op1->type = M68K_OP_REG_BITS;
	op1->register_bits = read_imm_16(info);

	if (!get_ea_mode_op(info, op0, info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void build_imm(m68k_info *info, int opcode, uint32_t data)
{
	cs_m68k_op *op;
	cs_m68k *ext = build_init_op(info, opcode, 1, 0);

	MCInst_setOpcode(info->inst, opcode);

	op = &ext->operands[0];

	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = data;
}

static void build_illegal(m68k_info *info, uint32_t data)
{
	build_imm(info, M68K_INS_ILLEGAL, data);
}

static void build_invalid(m68k_info *info, uint32_t data)
{
	build_imm(info, M68K_INS_INVALID, data);
}

static void build_cas2(m68k_info *info, int size)
{
	uint32_t word3;
	uint32_t extension;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k_op *op2;
	cs_m68k *ext = build_init_op(info, M68K_INS_CAS2, 3, size);
	uint32_t reg_0, reg_1;

	/* cas2 is the only 3 words instruction, word2 and word3 have the same motif bits to check */
	word3 = peek_imm_32(info) & 0xffff;
	if (!instruction_is_valid(info, word3))
		return;

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];
	op2 = &ext->operands[2];

	extension = read_imm_32(info);

	op0->address_mode = M68K_AM_NONE;
	op0->type = M68K_OP_REG_PAIR;
	op0->reg_pair.reg_0 = ((extension >> 16) & 7) + M68K_REG_D0;
	op0->reg_pair.reg_1 = (extension & 7) + M68K_REG_D0;

	op1->address_mode = M68K_AM_NONE;
	op1->type = M68K_OP_REG_PAIR;
	op1->reg_pair.reg_0 = ((extension >> 22) & 7) + M68K_REG_D0;
	op1->reg_pair.reg_1 = ((extension >> 6) & 7) + M68K_REG_D0;

	reg_0 = (extension >> 28) & 7;
	reg_1 = (extension >> 12) & 7;

	op2->address_mode = M68K_AM_NONE;
	op2->type = M68K_OP_REG_PAIR;
	op2->reg_pair.reg_0 = reg_0 + (BIT_1F(extension) ? 8 : 0) + M68K_REG_D0;
	op2->reg_pair.reg_1 = reg_1 + (BIT_F(extension) ? 8 : 0) + M68K_REG_D0;
}

static void build_chk2_cmp2(m68k_info *info, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_CHK2, 2, size);

	uint32_t extension = read_imm_16(info);

	if (BIT_B(extension))
		MCInst_setOpcode(info->inst, M68K_INS_CHK2);
	else
		MCInst_setOpcode(info->inst, M68K_INS_CMP2);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, size)) {
		invalid_insn(info);
		return;
	}

	op1->address_mode = M68K_AM_NONE;
	op1->type = M68K_OP_REG;
	op1->reg = (BIT_F(extension) ? M68K_REG_A0 : M68K_REG_D0) +
		   ((extension >> 12) & 7);
}

static void build_move16(m68k_info *info, const uint32_t data[2],
			 const uint32_t modes[2])
{
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE16, 2, 0);
	int i;

	for (i = 0; i < 2; ++i) {
		cs_m68k_op *op = &ext->operands[i];
		const uint32_t d = data[i];
		const uint32_t m = modes[i];

		op->type = M68K_OP_MEM;
		op->address_mode = m;

		if (m == M68K_AM_REGI_ADDR_POST_INC || m == M68K_AM_REGI_ADDR)
			op->mem.base_reg = M68K_REG_A0 + d;
		else
			op->mem.address = d;
	}
}

static void build_link(m68k_info *info, int disp, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_LINK, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_A0 + (info->ir & 7);

	op1->address_mode = M68K_AM_IMMEDIATE;
	op1->type = M68K_OP_IMM;
	op1->imm = disp;
}

static void build_cpush_cinv(m68k_info *info, int op_offset)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_INVALID, 2, 0);

	switch (M68K_IR_CACHE_SCOPE(info)) {
	case 0:
		d68000_invalid(info);
		return;
	case 1: // Line
		MCInst_setOpcode(info->inst, op_offset + 0);
		break;
	case 2: // Page
		MCInst_setOpcode(info->inst, op_offset + 1);
		break;
	case 3: // All
		ext->op_count = 1;
		MCInst_setOpcode(info->inst, op_offset + 2);
		break;
	default:
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->type = M68K_OP_IMM;
	op0->imm = M68K_IR_CACHE_SEL(info);

	op1->type = M68K_OP_MEM;
	op1->address_mode = M68K_AM_REGI_ADDR;
	op1->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
}

static void build_movep_re(m68k_info *info, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVEP, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);

	op1->address_mode = M68K_AM_REGI_ADDR_DISP;
	op1->type = M68K_OP_MEM;
	op1->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
	op1->mem.disp = (int16_t)read_imm_16(info);
}

static void build_movep_er(m68k_info *info, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVEP, 2, size);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_REGI_ADDR_DISP;
	op0->type = M68K_OP_MEM;
	op0->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
	op0->mem.disp = (int16_t)read_imm_16(info);

	op1->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);
}

static void build_moves(m68k_info *info, int size)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVES, 2, size);
	uint32_t extension = read_imm_16(info);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (BIT_B(extension)) {
		op0->reg = (BIT_F(extension) ? M68K_REG_A0 : M68K_REG_D0) +
			   ((extension >> 12) & 7);
		if (!get_ea_mode_op(info, op1, info->ir, size)) {
			invalid_insn(info);
			return;
		}
	} else {
		if (!get_ea_mode_op(info, op0, info->ir, size)) {
			invalid_insn(info);
			return;
		}
		op1->reg = (BIT_F(extension) ? M68K_REG_A0 : M68K_REG_D0) +
			   ((extension >> 12) & 7);
	}
}

static void build_er_1(m68k_info *info, int opcode, uint8_t size)
{
	build_er_gen_1(info, true, opcode, size);
}

/* ======================================================================== */
/* ========================= INSTRUCTION HANDLERS ========================= */
/* ======================================================================== */
/* Instruction handler function names follow this convention:
 *
 * d68000_NAME_EXTENSIONS(void)
 * where NAME is the name of the opcode it handles and EXTENSIONS are any
 * extensions for special instances of that opcode.
 *
 * Examples:
 *   d68000_add_er_8(): add opcode, from effective address to register,
 *                      size = byte
 *
 *   d68000_asr_s_8(): arithmetic shift right, static count, size = byte
 *
 *
 * Common extensions:
 * 8   : size = byte
 * 16  : size = word
 * 32  : size = long
 * rr  : register to register
 * mm  : memory to memory
 * r   : register
 * s   : static
 * er  : effective address -> register
 * re  : register -> effective address
 * ea  : using effective address mode of operation
 * d   : data register direct
 * a   : address register direct
 * ai  : address register indirect
 * pi  : address register indirect with postincrement
 * pd  : address register indirect with predecrement
 * di  : address register indirect with displacement
 * ix  : address register indirect with index
 * aw  : absolute word
 * al  : absolute long
 */

static void d68000_invalid(m68k_info *info)
{
	build_invalid(info, info->ir);
}

static void d68000_illegal(m68k_info *info)
{
	build_illegal(info, info->ir);
}

static void dcf_1111(m68k_info *info)
{
	d68000_invalid(info);
}

static void dcf_bitop_d(m68k_info *info, m68k_insn insn)
{
	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A_PLUS | CS_MODE_M68K_CF_ISA_C);
	build_d(info, insn, 0);
}

static void dcf_bitrev(m68k_info *info)
{
	dcf_bitop_d(info, M68K_INS_BITREV);
}

static void dcf_byterev(m68k_info *info)
{
	dcf_bitop_d(info, M68K_INS_BYTEREV);
}

static void dcf_ff1(m68k_info *info)
{
	dcf_bitop_d(info, M68K_INS_FF1);
}

static uint32_t cf_mov3q_imm(uint32_t ir)
{
	uint32_t imm = (ir >> 9) & 7;

	return imm == 0 ? UINT32_MAX : imm;
}

static void dcf_mov3q(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);

	ext = build_init_op(info, M68K_INS_MOV3Q, 2, 4);
	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	cf_build_imm_op(op0, cf_mov3q_imm(info->ir));
	if (!get_ea_mode_op(info, op1, info->ir, 4)) {
		invalid_insn(info);
		return;
	}
}

static void cf_init_two_op(m68k_info *info, m68k_insn insn, cs_m68k_op **op0,
			   cs_m68k_op **op1)
{
	cs_m68k *ext = build_init_op(info, insn, 2, 4);

	*op0 = &ext->operands[0];
	*op1 = &ext->operands[1];
}

static m68k_reg cf_primary_acc_reg(const m68k_info *info)
{
	return m68k_has_feature(info, CS_MODE_M68K_CF_EMAC) ? M68K_REG_ACC0 :
							      M68K_REG_ACC;
}

static m68k_insn cf_dual_acc_insn(uint16_t ext_word)
{
	if (ext_word & 0x0100)
		return (ext_word & 0x2) ? M68K_INS_MSSAC : M68K_INS_MSAAC;
	return (ext_word & 0x2) ? M68K_INS_MASAC : M68K_INS_MAAAC;
}

static m68k_reg cf_accext_reg(uint32_t ir)
{
	return (ir & 0x0400) ? M68K_REG_ACCEXT23 : M68K_REG_ACCEXT01;
}

static void dcf_movclr_accn_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVCLR, &op0, &op1);
	cf_build_reg_op(op0, cf_acc_reg((info->ir >> 9) & 3));
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_acc_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, cf_primary_acc_reg(info));
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_accn_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, cf_acc_reg((info->ir >> 9) & 3));
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_acc_acc(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, cf_acc_reg(info->ir & 3));
	cf_build_reg_op(op1, cf_acc_reg((info->ir >> 9) & 3));
}

static void dcf_move_reg_acc(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_direct_reg_op(op0, cf_reg_from_nibble(info->ir & 0xf));
	cf_build_reg_op(op1, cf_primary_acc_reg(info));
}

static void dcf_move_reg_accn(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_direct_reg_op(op0, cf_reg_from_nibble(info->ir & 0xf));
	cf_build_reg_op(op1, cf_acc_reg((info->ir >> 9) & 3));
}

static void dcf_move_imm_acc(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_imm_op(op0, read_imm_32(info));
	cf_build_reg_op(op1, cf_primary_acc_reg(info));
}

static void dcf_move_imm_accn(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_imm_op(op0, read_imm_32(info));
	cf_build_reg_op(op1, cf_acc_reg((info->ir >> 9) & 3));
}

static void dcf_move_accext_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, cf_accext_reg(info->ir));
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_reg_accext(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_direct_reg_op(op0, cf_reg_from_nibble(info->ir & 0xf));
	cf_build_reg_op(op1, cf_accext_reg(info->ir));
}

static void dcf_move_imm_accext(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_EMAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_imm_op(op0, read_imm_32(info));
	cf_build_reg_op(op1, cf_accext_reg(info->ir));
}

static void dcf_move_macsr_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, M68K_REG_MACSR);
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_reg_macsr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_direct_reg_op(op0, cf_reg_from_nibble(info->ir & 0xf));
	cf_build_reg_op(op1, M68K_REG_MACSR);
}

static void dcf_move_imm_macsr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_imm_op(op0, read_imm_32(info));
	cf_build_reg_op(op1, M68K_REG_MACSR);
}

static void dcf_move_mask_reg(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, M68K_REG_MASK);
	cf_build_direct_reg_op(op1, cf_reg_from_nibble(info->ir & 0xf));
}

static void dcf_move_reg_mask(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_direct_reg_op(op0, cf_reg_from_nibble(info->ir & 0xf));
	cf_build_reg_op(op1, M68K_REG_MASK);
}

static void dcf_move_imm_mask(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_imm_op(op0, read_imm_32(info));
	cf_build_reg_op(op1, M68K_REG_MASK);
}

static void dcf_move_macsr_ccr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);
	cf_init_two_op(info, M68K_INS_MOVE, &op0, &op1);
	cf_build_reg_op(op0, M68K_REG_MACSR);
	cf_build_reg_op(op1, M68K_REG_CCR);
}

static void dcf_mac_arith(m68k_info *info)
{
	uint16_t ext_word;
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k_op *op;
	uint32_t src0;
	uint32_t src1;
	uint32_t update;
	uint32_t acc;
	bool is_memory;
	bool is_emac;
	bool is_dual_acc;
	int size;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_MAC);

	is_memory = !m68k_ea_is_register_direct(info->ir);
	if (is_memory && !cf_mac_ea_is_valid(info->ir)) {
		d68000_invalid(info);
		return;
	}

	ext_word = (uint16_t)read_imm_16(info);
	if (!is_memory && (ext_word & 0xf000)) {
		d68000_invalid(info);
		return;
	}

	is_emac = m68k_has_feature(info, CS_MODE_M68K_CF_EMAC) != 0;
	is_dual_acc = !is_memory && (ext_word & 0x1) &&
		      m68k_has_feature(info, CS_MODE_M68K_CF_EMAC_B);
	size = (ext_word & 0x0800) ? 4 : 2;

	ext = build_init_op(info,
			    is_dual_acc		? cf_dual_acc_insn(ext_word) :
			    (ext_word & 0x0100) ? M68K_INS_MSAC :
						  M68K_INS_MAC,
			    is_memory ? 0 : 2, size);
	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (is_memory) {
		src0 = ext_word & 0xf;
		src1 = (ext_word >> 12) & 0xf;
		if (!(ext_word & 0x0800)) {
			if (ext_word & 0x40)
				src0 |= 0x10;
			if (ext_word & 0x80)
				src1 |= 0x10;
		}
	} else {
		src0 = info->ir & 0xf;
		src1 = ((info->ir >> 9) & 7) | ((info->ir & 0x40) ? 8 : 0);
		if (!(ext_word & 0x0800)) {
			if (ext_word & 0x40)
				src0 |= 0x10;
			if (ext_word & 0x80)
				src1 |= 0x10;
		}
	}

	cf_build_mac_reg_op(op0, src0, size == 4);
	cf_build_mac_reg_op(op1, src1, size == 4);
	ext->op_count = 2;

	if (ext_word & 0x0600) {
		op = &ext->operands[ext->op_count++];
		cf_build_shift_op(op, ext_word & 0x0600);
	}

	if (is_memory) {
		op = &ext->operands[ext->op_count++];
		if (!get_ea_mode_op(info, op, info->ir, size)) {
			invalid_insn(info);
			return;
		}
		if (ext_word & 0x20)
			op->flags |= M68K_OP_FLAG_MEM_UPDATE;

		update = ((info->ir >> 9) & 7) | ((info->ir & 0x40) ? 8 : 0);
		op = &ext->operands[ext->op_count++];
		cf_build_direct_reg_op(op, cf_reg_from_nibble(update));
	}

	if (is_dual_acc) {
		acc = ((info->ir & 0x80) ? 1 : 0) | ((ext_word & 0x10) ? 2 : 0);
		op = &ext->operands[ext->op_count++];
		cf_build_reg_op(op, cf_acc_reg(acc));
		op = &ext->operands[ext->op_count++];
		cf_build_reg_op(op, cf_acc_reg((ext_word >> 2) & 0x3));
	} else if (is_emac) {
		if (is_memory)
			acc = ((ext_word >> 3) & 0x2) |
			      ((~info->ir >> 7) & 0x1);
		else
			acc = ((info->ir & 0x80) ? 1 : 0) |
			      ((ext_word & 0x10) ? 2 : 0);
		op = &ext->operands[ext->op_count++];
		cf_build_reg_op(op, cf_acc_reg(acc));
	}
}

static void dcf_mvs_8(m68k_info *info)
{
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);
	ext = build_init_op(info, M68K_INS_MVS, 2, 1);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
	cf_build_direct_reg_op(&ext->operands[1],
			       (m68k_reg)(M68K_REG_D0 + ((info->ir >> 9) & 7)));
}

static void dcf_mvs_16(m68k_info *info)
{
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);
	ext = build_init_op(info, M68K_INS_MVS, 2, 2);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 2)) {
		invalid_insn(info);
		return;
	}
	cf_build_direct_reg_op(&ext->operands[1],
			       (m68k_reg)(M68K_REG_D0 + ((info->ir >> 9) & 7)));
}

static void dcf_mvz_8(m68k_info *info)
{
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);
	ext = build_init_op(info, M68K_INS_MVZ, 2, 1);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
	cf_build_direct_reg_op(&ext->operands[1],
			       (m68k_reg)(M68K_REG_D0 + ((info->ir >> 9) & 7)));
}

static void dcf_mvz_16(m68k_info *info)
{
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);
	ext = build_init_op(info, M68K_INS_MVZ, 2, 2);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 2)) {
		invalid_insn(info);
		return;
	}
	cf_build_direct_reg_op(&ext->operands[1],
			       (m68k_reg)(M68K_REG_D0 + ((info->ir >> 9) & 7)));
}

static void dcf_sats(m68k_info *info)
{
	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);
	build_d(info, M68K_INS_SATS, 4);
}

static void dcf_strldsr(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A_PLUS | CS_MODE_M68K_CF_ISA_C);

	(void)read_imm_16(info);
	ext = build_init_op(info, M68K_INS_STRLDSR, 1, 2);
	op = &ext->operands[0];
	cf_build_imm_op(op, read_imm_16(info));
}

static void dcf_wddata(m68k_info *info)
{
	int size_bits = (info->ir >> 6) & 3;
	int size;
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A);

	switch (size_bits) {
	case 0:
		size = 1;
		break;
	case 1:
		size = 2;
		break;
	case 2:
		size = 4;
		break;
	default:
		d68000_invalid(info);
		return;
	}

	if (!cf_alterable_memory_ea_is_valid(info->ir)) {
		d68000_invalid(info);
		return;
	}

	ext = build_init_op(info, M68K_INS_WDDATA, 1, size);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, size)) {
		invalid_insn(info);
		return;
	}
}

static void dcf_wdebug(m68k_info *info)
{
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A);

	if (read_imm_16(info) != 3) {
		d68000_invalid(info);
		return;
	}

	ext = build_init_op(info, M68K_INS_WDEBUG, 1, 4);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 4)) {
		invalid_insn(info);
		return;
	}
}

static void dcf_intouch(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_B | CS_MODE_M68K_CF_ISA_C);

	ext = build_init_op(info, M68K_INS_INTOUCH, 1, 0);
	op = &ext->operands[0];
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_REGI_ADDR;
	op->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
}

static void dcf_build_coproc_branch(m68k_info *info, int opcode,
				    int displacement)
{
	cs_m68k_op *op;
	cs_m68k *ext = build_init_op(info, opcode, 1, 0);

	op = &ext->operands[0];
	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = displacement;
	op->br_disp.disp_size = 2;

	set_insn_group(info, M68K_GRP_JUMP);
	set_insn_group(info, M68K_GRP_BRANCH_RELATIVE);
}

static int cf_coproc_size(uint16_t ir)
{
	switch (ir & 0x00c0) {
	case 0x0000:
		return 1;
	case 0x0040:
		return 2;
	case 0x0080:
		return 4;
	default:
		return 0;
	}
}

static void dcf_cp0bcbusy(m68k_info *info)
{
	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A);
	dcf_build_coproc_branch(info, M68K_INS_CP0BCBUSY,
				make_int_16(read_imm_16(info)));
}

static void dcf_cp1bcbusy(m68k_info *info)
{
	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A);
	dcf_build_coproc_branch(info, M68K_INS_CP1BCBUSY,
				make_int_16(read_imm_16(info)));
}

static void dcf_coproc_ldst(m68k_info *info)
{
	uint16_t ext_word;
	bool cp1;
	bool store;
	int size;
	int opcode;
	cs_m68k *ext;

	LIMIT_FEATURE(info, CS_MODE_M68K_CF_ISA_A);

	size = cf_coproc_size(info->ir);
	if (!size || !cf_coproc_ea_is_valid(info->ir)) {
		d68000_invalid(info);
		return;
	}

	cp1 = (info->ir & 0x0200) != 0;
	store = (info->ir & 0x0100) != 0;
	ext_word = (uint16_t)read_imm_16(info);

	if (!store && m68k_ea_field(info->ir) == M68K_EA_DATA_DIRECT_D0 &&
	    (ext_word & 0xf1ff) == 0) {
		opcode = cp1 ? M68K_INS_CP1NOP : M68K_INS_CP0NOP;
		ext = build_init_op(info, opcode, 1, 0);
		cf_build_imm_op(&ext->operands[0], ((ext_word >> 9) & 7) + 1);
		return;
	}

	opcode = cp1 ? (store ? M68K_INS_CP1ST : M68K_INS_CP1LD) :
		       (store ? M68K_INS_CP0ST : M68K_INS_CP0LD);
	ext = build_init_op(info, opcode, 4, size);

	if (store) {
		cf_build_direct_reg_op(&ext->operands[0],
				       cf_reg_from_nibble((ext_word >> 12) &
							  0xf));
		if (!get_ea_mode_op(info, &ext->operands[1], info->ir, size)) {
			invalid_insn(info);
			return;
		}
	} else {
		if (!get_ea_mode_op(info, &ext->operands[0], info->ir, size)) {
			invalid_insn(info);
			return;
		}
		cf_build_direct_reg_op(&ext->operands[1],
				       cf_reg_from_nibble((ext_word >> 12) &
							  0xf));
	}

	cf_build_imm_op(&ext->operands[2], ((ext_word >> 9) & 7) + 1);
	cf_build_imm_op(&ext->operands[3], ext_word & 0x1ff);
}

static void d68000_abcd_rr(m68k_info *info)
{
	build_rr(info, M68K_INS_ABCD, 1, 0);
}

static void d68000_abcd_mm(m68k_info *info)
{
	build_mm(info, M68K_INS_ABCD, 1, 0);
}

static void d68000_add_er_8(m68k_info *info)
{
	build_er_1(info, M68K_INS_ADD, 1);
}

static void d68000_add_er_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_ADD, 2);
}

static void d68000_add_er_32(m68k_info *info)
{
	build_er_1(info, M68K_INS_ADD, 4);
}

static void d68000_add_re_8(m68k_info *info)
{
	build_re_1(info, M68K_INS_ADD, 1);
}

static void d68000_add_re_16(m68k_info *info)
{
	build_re_1(info, M68K_INS_ADD, 2);
}

static void d68000_add_re_32(m68k_info *info)
{
	build_re_1(info, M68K_INS_ADD, 4);
}

static void d68000_adda_16(m68k_info *info)
{
	build_ea_a(info, M68K_INS_ADDA, 2);
}

static void d68000_adda_32(m68k_info *info)
{
	build_ea_a(info, M68K_INS_ADDA, 4);
}

static void d68000_addi_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ADDI, 1, read_imm_8(info));
}

static void d68000_addi_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ADDI, 2, read_imm_16(info));
}

static void d68000_addi_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ADDI, 4, read_imm_32(info));
}

static void d68000_addq_8(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_ADDQ, 1);
}

static void d68000_addq_16(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_ADDQ, 2);
}

static void d68000_addq_32(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_ADDQ, 4);
}

static void d68000_addx_rr_8(m68k_info *info)
{
	build_rr(info, M68K_INS_ADDX, 1, 0);
}

static void d68000_addx_rr_16(m68k_info *info)
{
	build_rr(info, M68K_INS_ADDX, 2, 0);
}

static void d68000_addx_rr_32(m68k_info *info)
{
	build_rr(info, M68K_INS_ADDX, 4, 0);
}

static void d68000_addx_mm_8(m68k_info *info)
{
	build_mm(info, M68K_INS_ADDX, 1, 0);
}

static void d68000_addx_mm_16(m68k_info *info)
{
	build_mm(info, M68K_INS_ADDX, 2, 0);
}

static void d68000_addx_mm_32(m68k_info *info)
{
	build_mm(info, M68K_INS_ADDX, 4, 0);
}

static void d68000_and_er_8(m68k_info *info)
{
	build_er_1(info, M68K_INS_AND, 1);
}

static void d68000_and_er_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_AND, 2);
}

static void d68000_and_er_32(m68k_info *info)
{
	build_er_1(info, M68K_INS_AND, 4);
}

static void d68000_and_re_8(m68k_info *info)
{
	build_re_1(info, M68K_INS_AND, 1);
}

static void d68000_and_re_16(m68k_info *info)
{
	build_re_1(info, M68K_INS_AND, 2);
}

static void d68000_and_re_32(m68k_info *info)
{
	build_re_1(info, M68K_INS_AND, 4);
}

static void d68000_andi_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ANDI, 1, read_imm_8(info));
}

static void d68000_andi_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ANDI, 2, read_imm_16(info));
}

static void d68000_andi_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ANDI, 4, read_imm_32(info));
}

static void d68000_andi_to_ccr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_ANDI, read_imm_8(info), 1,
			      M68K_REG_CCR);
}

static void d68000_andi_to_sr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_ANDI, read_imm_16(info), 2,
			      M68K_REG_SR);
}

static void d68000_asr_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASR, 1);
}

static void d68000_asr_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASR, 2);
}

static void d68000_asr_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASR, 4);
}

static void d68000_asr_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ASR, 1);
}

static void d68000_asr_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ASR, 2);
}

static void d68000_asr_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ASR, 4);
}

static void d68000_asr_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ASR, 2);
}

static void d68000_asl_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASL, 1);
}

static void d68000_asl_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASL, 2);
}

static void d68000_asl_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ASL, 4);
}

static void d68000_asl_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ASL, 1);
}

static void d68000_asl_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ASL, 2);
}

static void d68000_asl_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ASL, 4);
}

static void d68000_asl_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ASL, 2);
}

static void d68000_bcc_8(m68k_info *info)
{
	build_bcc(info, 1, make_int_8(info->ir));
}

static void d68000_bcc_16(m68k_info *info)
{
	build_bcc(info, 2, make_int_16(read_imm_16(info)));
}

static void d68020_bcc_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_B |
				    CS_MODE_M68K_CF_ISA_C);
	build_bcc(info, 4, read_imm_32(info));
}

#define CS_M68K_EA_MODE_FIELD_MASK 0x38

/* Bit operations are long on a data register and byte on memory. */
static uint8_t bit_op_size(const m68k_info *info)
{
	return (info->ir & CS_M68K_EA_MODE_FIELD_MASK) ? 1 : 4;
}

static void d68000_bchg_r(m68k_info *info)
{
	build_re_1(info, M68K_INS_BCHG, bit_op_size(info));
}

static void d68000_bchg_s(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_BCHG, bit_op_size(info), read_imm_8(info));
}

static void d68000_bclr_r(m68k_info *info)
{
	build_re_1(info, M68K_INS_BCLR, bit_op_size(info));
}

static void d68000_bclr_s(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_BCLR, bit_op_size(info), read_imm_8(info));
}

static void d68010_bkpt(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_absolute_jump_with_immediate(info, M68K_INS_BKPT, 0,
					   info->ir & 7);
}

static void d68020_bfchg(m68k_info *info)
{
	/* Bit field ops are 68020+ only; CPU32 does NOT support them
	 * despite sharing CS_MODE_M68K_020. */
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFCHG, false);
}

static void d68020_bfclr(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFCLR, false);
}

static void d68020_bfexts(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFEXTS, true);
}

static void d68020_bfextu(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFEXTU, true);
}

static void d68020_bfffo(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFFFO, true);
}

static void d68020_bfins(m68k_info *info)
{
	cs_m68k *ext = &info->extension;
	cs_m68k_op temp;

	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFINS, true);

	// a bit hacky but we need to flip the args on only this instruction

	temp = ext->operands[0];
	ext->operands[0] = ext->operands[1];
	ext->operands[1] = temp;
}

static void d68020_bfset(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFSET, false);
}

static void d68020_bftst(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_bitfield_ins(info, M68K_INS_BFTST, false);
}

static void d68000_bra_8(m68k_info *info)
{
	build_relative_branch(info, M68K_INS_BRA, 1, make_int_8(info->ir));
}

static void d68000_bra_16(m68k_info *info)
{
	build_relative_branch(info, M68K_INS_BRA, 2,
			      make_int_16(read_imm_16(info)));
}

static void d68020_bra_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_B |
				    CS_MODE_M68K_CF_ISA_C);
	build_relative_branch(info, M68K_INS_BRA, 4, read_imm_32(info));
}

static void d68000_bset_r(m68k_info *info)
{
	build_re_1(info, M68K_INS_BSET, bit_op_size(info));
}

static void d68000_bset_s(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_BSET, bit_op_size(info), read_imm_8(info));
}

static void d68000_bsr_8(m68k_info *info)
{
	build_relative_branch(info, M68K_INS_BSR, 1, make_int_8(info->ir));
}

static void d68000_bsr_16(m68k_info *info)
{
	build_relative_branch(info, M68K_INS_BSR, 2,
			      make_int_16(read_imm_16(info)));
}

static void d68020_bsr_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_B |
				    CS_MODE_M68K_CF_ISA_C);
	build_relative_branch(info, M68K_INS_BSR, 4, read_imm_32(info));
}

static void d68000_btst_r(m68k_info *info)
{
	// Size 2 reads a #imm destination as its full extension word.
	build_re_1(info, M68K_INS_BTST, 2);
	ISIZE = bit_op_size(info);
}

static void d68000_btst_s(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_BTST, bit_op_size(info), read_imm_8(info));
}

static void d68020_callm(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_ONLY);
	build_imm_ea(info, M68K_INS_CALLM, 0, read_imm_8(info));
}

static void d68020_cas_8(m68k_info *info)
{
	/*
	 * MC68060 traps CAS/CAS2/CHK2/CMP2 for software emulation, but they remain
	 * valid opcodes and must still disassemble successfully.
	 * CAS/CAS2 are NOT available on CPU32 despite its CS_MODE_M68K_020 overlap.
	 */
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_d_d_ea(info, M68K_INS_CAS, 1);
}

static void d68020_cas_16(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_d_d_ea(info, M68K_INS_CAS, 2);
}

static void d68020_cas_32(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_d_d_ea(info, M68K_INS_CAS, 4);
}

static void d68020_cas2_16(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_cas2(info, 2);
}

static void d68020_cas2_32(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_cas2(info, 4);
}

static void d68000_chk_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_CHK, 2);
}

static void d68020_chk_32(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_er_1(info, M68K_INS_CHK, 4);
}

static void d68020_chk2_cmp2_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_chk2_cmp2(info, 1);
}

static void d68020_chk2_cmp2_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_chk2_cmp2(info, 2);
}

static void d68020_chk2_cmp2_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_chk2_cmp2(info, 4);
}

static void d68040_cinv(m68k_info *info)
{
	LIMIT_FEATURE(info, M68040_PLUS);
	build_cpush_cinv(info, M68K_INS_CINVL);
}

static void d68000_clr_8(m68k_info *info)
{
	build_ea(info, M68K_INS_CLR, 1);
}

static void d68000_clr_16(m68k_info *info)
{
	build_ea(info, M68K_INS_CLR, 2);
}

static void d68000_clr_32(m68k_info *info)
{
	build_ea(info, M68K_INS_CLR, 4);
}

static void d68000_cmp_8(m68k_info *info)
{
	build_er_1(info, M68K_INS_CMP, 1);
}

static void d68000_cmp_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_CMP, 2);
}

static void d68000_cmp_32(m68k_info *info)
{
	build_er_1(info, M68K_INS_CMP, 4);
}

static void d68000_cmpa_16(m68k_info *info)
{
	build_ea_a(info, M68K_INS_CMPA, 2);
}

static void d68000_cmpa_32(m68k_info *info)
{
	build_ea_a(info, M68K_INS_CMPA, 4);
}

static void d68000_cmpi_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_CMPI, 1, read_imm_8(info));
}

static void d68020_cmpi_pcdi_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 1, read_imm_8(info));
}

static void d68020_cmpi_pcix_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 1, read_imm_8(info));
}

static void d68000_cmpi_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_CMPI, 2, read_imm_16(info));
}

static void d68020_cmpi_pcdi_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 2, read_imm_16(info));
}

static void d68020_cmpi_pcix_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 2, read_imm_16(info));
}

static void d68000_cmpi_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_CMPI, 4, read_imm_32(info));
}

static void d68020_cmpi_pcdi_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 4, read_imm_32(info));
}

static void d68020_cmpi_pcix_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_imm_ea(info, M68K_INS_CMPI, 4, read_imm_32(info));
}

static void d68000_cmpm_8(m68k_info *info)
{
	build_pi_pi(info, M68K_INS_CMPM, 1);
}

static void d68000_cmpm_16(m68k_info *info)
{
	build_pi_pi(info, M68K_INS_CMPM, 2);
}

static void d68000_cmpm_32(m68k_info *info)
{
	build_pi_pi(info, M68K_INS_CMPM, 4);
}

static void make_cpbcc_operand(cs_m68k_op *op, int size, int displacement)
{
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->type = M68K_OP_BR_DISP;
	op->br_disp.disp = displacement;
	op->br_disp.disp_size = size;
}

static void build_cpbcc(m68k_info *info, m68k_op_br_disp_size size)
{
	m68k_insn opcode;
	int32_t displacement;

	if (M68K_CPID(info) == M68K_CPID_MMU) {
		const unsigned int condition = info->ir & 0x3f;
		/* PBcc requires an external MC68851 on the 68020. */
		LIMIT_FEATURE_EXCLUDING(info, M68020_ONLY, CS_MODE_M68K_CPU32);
		if (condition >= ARR_SIZE(s_pbcc_lut)) {
			d68000_invalid(info);
			return;
		}
		opcode = s_pbcc_lut[condition];
	} else {
		LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
		REQUIRE_CPID_FPU(info);
		opcode = M68K_INS_FBF + m68k_fpu_condition_index(info->ir);
	}

	if (!imm_bytes_available(info, size)) {
		invalid_insn(info);
		return;
	}
	displacement = size == M68K_OP_BR_DISP_SIZE_WORD ?
			       make_int_16(read_imm_16(info)) :
			       (int32_t)read_imm_32(info);
	if (info->ir == 0xf280 && displacement == 0) {
		MCInst_setOpcode(info->inst, M68K_INS_FNOP);
		return;
	}
	build_relative_branch(info, opcode, size, displacement);
}

static void d68020_cpbcc_16(m68k_info *info)
{
	build_cpbcc(info, M68K_OP_BR_DISP_SIZE_WORD);
}

static void d68020_cpbcc_32(m68k_info *info)
{
	build_cpbcc(info, M68K_OP_BR_DISP_SIZE_LONG);
}

static void d68020_cpdbcc(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	uint32_t ext1, ext2;

	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);

	if (M68K_CPID(info) == M68K_CPID_CACHE &&
	    m68k_has_feature(info, M68040_PLUS)) {
		if (M68K_IR_IS_CPUSH(info))
			d68040_cpush(info);
		else
			d68040_cinv(info);
		return;
	}

	REQUIRE_CPID_FPU(info);

	ext1 = read_imm_16(info);
	ext2 = read_imm_16(info);

	ext = build_init_fpu_condition_op(info, M68K_INS_FDBF, ext1, 2, 0);
	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->reg = M68K_REG_D0 + (info->ir & 7);

	make_cpbcc_operand(op1, M68K_OP_BR_DISP_SIZE_WORD,
			   make_int_16(ext2) + 2);

	set_insn_group(info, M68K_GRP_JUMP);
	set_insn_group(info, M68K_GRP_BRANCH_RELATIVE);
}

static void fmove_fpcr(m68k_info *info, uint32_t extension)
{
	cs_m68k_op *special;
	cs_m68k_op *op_ea;

	int regsel = M68K_FEXT_REGSEL(extension);
	int dir = M68K_FEXT_DIR(extension);

	cs_m68k *ext = build_init_op(info, M68K_INS_FMOVE, 2, 4);

	special = &ext->operands[0];
	op_ea = &ext->operands[1];

	if (!dir) {
		cs_m68k_op *t = special;
		special = op_ea;
		op_ea = t;
	}

	if (!get_ea_mode_op(info, op_ea, info->ir, 4)) {
		invalid_insn(info);
		return;
	}

	if (regsel & 4)
		special->reg = M68K_REG_FPCR;
	else if (regsel & 2)
		special->reg = M68K_REG_FPSR;
	else if (regsel & 1)
		special->reg = M68K_REG_FPIAR;
}

static bool m68k_fmovem_is_valid(uint32_t ir, uint32_t extension)
{
	int dir = M68K_FEXT_DIR(extension);
	m68k_fmovem_mode mode = m68k_fmovem_get_mode(extension);
	bool is_predecrement = m68k_ea_mode(ir) ==
			       M68K_EA_MODE_ADDR_INDIRECT_PRE_DEC;
	bool is_postincrement = m68k_ea_mode(ir) ==
				M68K_EA_MODE_ADDR_INDIRECT_POST_INC;

	if (BITFIELD(extension, 10, 8) != 0)
		return false;

	switch (mode) {
	case M68K_FMOVEM_MODE_STATIC_PREDECREMENT:
		return dir && is_predecrement;
	case M68K_FMOVEM_MODE_DYNAMIC_PREDECREMENT:
		return m68k_fmovem_dynamic_reserved_bits_are_zero(extension) &&
		       dir && is_predecrement;
	case M68K_FMOVEM_MODE_STATIC_POSTINCREMENT_OR_CONTROL:
		return dir ? m68k_ea_is_alterable_control(ir) :
			     (is_postincrement || m68k_ea_is_control(ir));
	case M68K_FMOVEM_MODE_DYNAMIC_POSTINCREMENT_OR_CONTROL:
		return m68k_fmovem_dynamic_reserved_bits_are_zero(extension) &&
		       (dir ? m68k_ea_is_alterable_control(ir) :
			      (is_postincrement || m68k_ea_is_control(ir)));
	default:
		return false;
	}
}

static void fmovem(m68k_info *info, uint32_t extension)
{
	cs_m68k_op *op_reglist;
	cs_m68k_op *op_ea;
	int dir = M68K_FEXT_DIR(extension);
	m68k_fmovem_mode mode = m68k_fmovem_get_mode(extension);
	uint32_t reglist = m68k_fmovem_register_list(extension);
	cs_m68k *ext;

	if (!m68k_fmovem_is_valid(info->ir, extension)) {
		invalid_insn(info);
		return;
	}

	ext = build_init_op(info, M68K_INS_FMOVEM, 2, 0);

	op_reglist = &ext->operands[0];
	op_ea = &ext->operands[1];

	// flip args around

	if (!dir) {
		cs_m68k_op *t = op_reglist;
		op_reglist = op_ea;
		op_ea = t;
	}

	if (!get_ea_mode_op(info, op_ea, info->ir, 0)) {
		invalid_insn(info);
		return;
	}

	switch (mode) {
	case M68K_FMOVEM_MODE_DYNAMIC_PREDECREMENT:
	case M68K_FMOVEM_MODE_DYNAMIC_POSTINCREMENT_OR_CONTROL:
		op_reglist->reg =
			M68K_REG_D0 + m68k_fmovem_dynamic_register(extension);
		break;

	case M68K_FMOVEM_MODE_STATIC_PREDECREMENT:
		op_reglist->address_mode = M68K_AM_NONE;
		op_reglist->type = M68K_OP_REG_BITS;
		op_reglist->register_bits = reglist << 16;
		break;

	case M68K_FMOVEM_MODE_STATIC_POSTINCREMENT_OR_CONTROL:
		op_reglist->address_mode = M68K_AM_NONE;
		op_reglist->type = M68K_OP_REG_BITS;
		op_reglist->register_bits = ((uint32_t)reverse_bits_8(reglist))
					    << 16;
		break;
	default:
		break;
	}
}

static void d68020_cpgen(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	bool supports_single_op;
	bool packed_destination;
	bool ea_operand;
	bool to_ea;
	bool coldfire;
	uint32_t next;
	int command_type, src, dst, opmode;

	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);

	if (M68K_CPID(info) == M68K_CPID_MMU &&
	    m68k_has_feature(info, CS_MODE_M68K_030)) {
		d68030_pmmu(info);
		return;
	}

	REQUIRE_CPID_FPU(info);

	supports_single_op = true;

	next = peek_imm_16(info);
	command_type = M68K_FEXT_TYPE(next);
	if (command_type == M68K_FEXT_TYPE_RESERVED) {
		d68000_invalid(info);
		return;
	}
	if ((command_type == M68K_FEXT_TYPE_FP_REG ||
	     command_type == M68K_FEXT_TYPE_FP_EA) &&
	    !M68K_FEXT_IS_FMOVECR(next) && M68K_FEXT_SD_FLAG(next))
		LIMIT_FEATURE(info, M68040_PLUS | CS_MODE_M68K_CF_FPU);

	next = read_imm_16(info);

	ea_operand = M68K_FEXT_RM(next) != 0;
	to_ea = command_type == M68K_FEXT_TYPE_FMOVE_TO_EA;
	coldfire = m68k_has_feature(info, CS_MODE_M68K_CF_FPU);
	src = M68K_FEXT_SRC(next);
	dst = M68K_FEXT_DST(next);
	opmode = M68K_FEXT_OPMODE(next);
	packed_destination = to_ea && (src == M68K_FPDST_PACKED_STATIC ||
				       src == M68K_FPDST_PACKED_DYNAMIC);

	if (BITFIELD(info->ir, 5, 0) == 0 && M68K_FEXT_IS_FMOVECR(next)) {
		ext = build_init_op(info, M68K_INS_FMOVECR, 2, 0);

		op0 = &ext->operands[0];
		op1 = &ext->operands[1];

		op0->address_mode = M68K_AM_IMMEDIATE;
		op0->type = M68K_OP_IMM;
		op0->imm = M68K_FEXT_OPMODE(next);

		op1->reg = M68K_REG_FP0 + M68K_FEXT_DST(next);

		return;
	}

	switch (command_type) {
	case M68K_FEXT_TYPE_FPCR_FROM_EA:
	case M68K_FEXT_TYPE_FPCR_TO_EA:
		fmove_fpcr(info, next);
		return;

	case M68K_FEXT_TYPE_FMOVEM_FROM_EA:
	case M68K_FEXT_TYPE_FMOVEM_TO_EA:
		fmovem(info, next);
		return;
	default:
		break;
	}

	if (coldfire && ea_operand &&
	    (src == M68K_FPSRC_EXTENDED || src == M68K_FPSRC_PACKED ||
	     src == M68K_FPDST_PACKED_DYNAMIC)) {
		invalid_insn(info);
		return;
	}

	/* An is not a data addressing mode, so it can be neither an FPU source
	 * nor an FMOVE destination, which must also be alterable. Dn holds only
	 * byte, word, long and single operands (M68000PM/AD Rev. 1, FMOVE and
	 * the arithmetic instructions). */
	if (ea_operand && m68k_ea_mode(info->ir) == M68K_EA_MODE_ADDR_DIRECT) {
		invalid_insn(info);
		return;
	}
	if (ea_operand && m68k_ea_is_data_register_direct(info->ir) &&
	    src != M68K_FPSRC_LONG && src != M68K_FPSRC_SINGLE &&
	    src != M68K_FPSRC_WORD && src != M68K_FPSRC_BYTE) {
		invalid_insn(info);
		return;
	}

	if (to_ea) {
		m68k_insn opcode = M68K_INS_FMOVE;
		if (!m68k_ea_is_data_alterable(info->ir)) {
			invalid_insn(info);
			return;
		}
		/* GNU binutils emits these two ColdFire store aliases. Classic
		 * FMOVE uses the low seven bits only for a packed k-factor. */
		if (coldfire) {
			switch (opmode) {
			case 0x00:
				break;
			case 0x40:
				opcode = M68K_INS_FSMOVE;
				break;
			case 0x44:
				opcode = M68K_INS_FDMOVE;
				break;
			default:
				invalid_insn(info);
				return;
			}
		}
		MCInst_setOpcode(info->inst, opcode);
		goto fpu_operands;
	}

	switch (opmode) {
	case 0x00:
		MCInst_setOpcode(info->inst, M68K_INS_FMOVE);
		supports_single_op = false;
		break;
	case 0x01:
		MCInst_setOpcode(info->inst, M68K_INS_FINT);
		break;
	case 0x02:
		MCInst_setOpcode(info->inst, M68K_INS_FSINH);
		break;
	case 0x03:
		MCInst_setOpcode(info->inst, M68K_INS_FINTRZ);
		break;
	case 0x04:
		MCInst_setOpcode(info->inst, M68K_INS_FSQRT);
		break;
	case 0x06:
		MCInst_setOpcode(info->inst, M68K_INS_FLOGNP1);
		break;
	case 0x08:
		MCInst_setOpcode(info->inst, M68K_INS_FETOXM1);
		break;
	case 0x09:
		MCInst_setOpcode(info->inst, M68K_INS_FTANH);
		break;
	case 0x0a:
		MCInst_setOpcode(info->inst, M68K_INS_FATAN);
		break;
	case 0x0c:
		MCInst_setOpcode(info->inst, M68K_INS_FASIN);
		break;
	case 0x0d:
		MCInst_setOpcode(info->inst, M68K_INS_FATANH);
		break;
	case 0x0e:
		MCInst_setOpcode(info->inst, M68K_INS_FSIN);
		break;
	case 0x0f:
		MCInst_setOpcode(info->inst, M68K_INS_FTAN);
		break;
	case 0x10:
		MCInst_setOpcode(info->inst, M68K_INS_FETOX);
		break;
	case 0x11:
		MCInst_setOpcode(info->inst, M68K_INS_FTWOTOX);
		break;
	case 0x12:
		MCInst_setOpcode(info->inst, M68K_INS_FTENTOX);
		break;
	case 0x14:
		MCInst_setOpcode(info->inst, M68K_INS_FLOGN);
		break;
	case 0x15:
		MCInst_setOpcode(info->inst, M68K_INS_FLOG10);
		break;
	case 0x16:
		MCInst_setOpcode(info->inst, M68K_INS_FLOG2);
		break;
	case 0x18:
		MCInst_setOpcode(info->inst, M68K_INS_FABS);
		break;
	case 0x19:
		MCInst_setOpcode(info->inst, M68K_INS_FCOSH);
		break;
	case 0x1a:
		MCInst_setOpcode(info->inst, M68K_INS_FNEG);
		break;
	case 0x1c:
		MCInst_setOpcode(info->inst, M68K_INS_FACOS);
		break;
	case 0x1d:
		MCInst_setOpcode(info->inst, M68K_INS_FCOS);
		break;
	case 0x1e:
		MCInst_setOpcode(info->inst, M68K_INS_FGETEXP);
		break;
	case 0x1f:
		MCInst_setOpcode(info->inst, M68K_INS_FGETMAN);
		break;
	case 0x20:
		MCInst_setOpcode(info->inst, M68K_INS_FDIV);
		supports_single_op = false;
		break;
	case 0x21:
		MCInst_setOpcode(info->inst, M68K_INS_FMOD);
		supports_single_op = false;
		break;
	case 0x22:
		MCInst_setOpcode(info->inst, M68K_INS_FADD);
		supports_single_op = false;
		break;
	case 0x23:
		MCInst_setOpcode(info->inst, M68K_INS_FMUL);
		supports_single_op = false;
		break;
	case 0x24:
		MCInst_setOpcode(info->inst, M68K_INS_FSGLDIV);
		supports_single_op = false;
		break;
	case 0x25:
		MCInst_setOpcode(info->inst, M68K_INS_FREM);
		break;
	case 0x26:
		MCInst_setOpcode(info->inst, M68K_INS_FSCALE);
		break;
	case 0x27:
		MCInst_setOpcode(info->inst, M68K_INS_FSGLMUL);
		break;
	case 0x28:
		MCInst_setOpcode(info->inst, M68K_INS_FSUB);
		supports_single_op = false;
		break;
	case 0x30:
	case 0x31:
	case 0x32:
	case 0x33:
	case 0x34:
	case 0x35:
	case 0x36:
	case 0x37:
		LIMIT_FEATURE(info, M68020_PLUS);
		MCInst_setOpcode(info->inst, M68K_INS_FSINCOS);
		supports_single_op = false;
		break;
	case 0x38:
		MCInst_setOpcode(info->inst, M68K_INS_FCMP);
		supports_single_op = false;
		break;
	case 0x3a:
		MCInst_setOpcode(info->inst, M68K_INS_FTST);
		break;
	case 0x40:
	case 0x44:
		MCInst_setOpcode(info->inst, opmode == 0x40 ? M68K_INS_FSMOVE :
							      M68K_INS_FDMOVE);
		supports_single_op = false;
		break;
	case 0x41:
	case 0x45:
		MCInst_setOpcode(info->inst, opmode == 0x41 ? M68K_INS_FSSQRT :
							      M68K_INS_FDSQRT);
		break;
	case 0x58:
	case 0x5c:
		MCInst_setOpcode(info->inst, opmode == 0x58 ? M68K_INS_FSABS :
							      M68K_INS_FDABS);
		break;
	case 0x5a:
	case 0x5e:
		MCInst_setOpcode(info->inst, opmode == 0x5a ? M68K_INS_FSNEG :
							      M68K_INS_FDNEG);
		break;
	case 0x60:
	case 0x64:
		MCInst_setOpcode(info->inst, opmode == 0x60 ? M68K_INS_FSDIV :
							      M68K_INS_FDDIV);
		supports_single_op = false;
		break;
	case 0x62:
	case 0x66:
		MCInst_setOpcode(info->inst, opmode == 0x62 ? M68K_INS_FSADD :
							      M68K_INS_FDADD);
		supports_single_op = false;
		break;
	case 0x63:
	case 0x67:
		MCInst_setOpcode(info->inst, opmode == 0x63 ? M68K_INS_FSMUL :
							      M68K_INS_FDMUL);
		supports_single_op = false;
		break;
	case 0x68:
	case 0x6c:
		MCInst_setOpcode(info->inst, opmode == 0x68 ? M68K_INS_FSSUB :
							      M68K_INS_FDSUB);
		supports_single_op = false;
		break;
	default:
		invalid_insn(info);
		return;
	}

fpu_operands:
	ext = &info->extension;

	ext->op_count = 2;
	ext->op_size.type = M68K_SIZE_TYPE_CPU;
	ext->op_size.cpu_size = 0;

	if (to_ea) {
		op0 = &ext->operands[1];
		op1 = &ext->operands[0];
	} else {
		op0 = &ext->operands[0];
		op1 = &ext->operands[1];
	}

	if (!ea_operand && supports_single_op && src == dst) {
		ext->op_count = 1;
		op0->reg = M68K_REG_FP0 + dst;
		return;
	}

	if (packed_destination) {
		cs_m68k_op *op_k = &ext->operands[2];
		ext->op_size.type = M68K_SIZE_TYPE_FPU;
		ext->op_size.fpu_size = M68K_FPU_SIZE_PACKED;
		if (!get_ea_mode_op(info, op0, info->ir, 12)) {
			invalid_insn(info);
			return;
		}

		ext->op_count = 3;
		if (src == M68K_FPDST_PACKED_STATIC) {
			int k_factor = next & 0x7f;
			if (k_factor & 0x40)
				k_factor -= 0x80;
			op_k->address_mode = M68K_AM_IMMEDIATE;
			op_k->type = M68K_OP_IMM;
			op_k->imm = (uint64_t)(int64_t)k_factor;
		} else {
			op_k->address_mode = M68K_AM_NONE;
			op_k->type = M68K_OP_REG;
			op_k->reg = M68K_REG_D0 + ((next >> 4) & 7);
		}
		op1->reg = M68K_REG_FP0 + dst;
		return;
	}

	if (ea_operand) {
		switch (src) {
		case M68K_FPSRC_LONG:
			ext->op_size.cpu_size = M68K_CPU_SIZE_LONG;
			if (!get_ea_mode_op(info, op0, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
			break;

		case M68K_FPSRC_BYTE:
			ext->op_size.cpu_size = M68K_CPU_SIZE_BYTE;
			if (!get_ea_mode_op(info, op0, info->ir, 1)) {
				invalid_insn(info);
				return;
			}
			break;

		case M68K_FPSRC_WORD:
			ext->op_size.cpu_size = M68K_CPU_SIZE_WORD;
			if (!get_ea_mode_op(info, op0, info->ir, 2)) {
				invalid_insn(info);
				return;
			}
			break;

		case M68K_FPSRC_SINGLE:
			ext->op_size.type = M68K_SIZE_TYPE_FPU;
			ext->op_size.fpu_size = M68K_FPU_SIZE_SINGLE;
			if (!get_ea_mode_op(info, op0, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
			if (op0->address_mode == M68K_AM_IMMEDIATE) {
				op0->simm = BitsToFloat(op0->imm);
				op0->type = M68K_OP_FP_SINGLE;
			}
			break;

		case M68K_FPSRC_DOUBLE:
			ext->op_size.type = M68K_SIZE_TYPE_FPU;
			ext->op_size.fpu_size = M68K_FPU_SIZE_DOUBLE;
			if (!get_ea_mode_op(info, op0, info->ir, 8)) {
				invalid_insn(info);
				return;
			}
			if (op0->address_mode == M68K_AM_IMMEDIATE)
				op0->type = M68K_OP_FP_DOUBLE;
			break;

		case M68K_FPSRC_EXTENDED:
			ext->op_size.type = M68K_SIZE_TYPE_FPU;
			ext->op_size.fpu_size = M68K_FPU_SIZE_EXTENDED;
			if (m68k_ea_is_immediate(info->ir)) {
				if (!read_imm_extended(info,
						       &op0->fp_extended)) {
					invalid_insn(info);
					return;
				}
				op0->address_mode = M68K_AM_IMMEDIATE;
				op0->type = M68K_OP_FP_EXTENDED;
			} else if (!get_ea_mode_op(info, op0, info->ir, 12)) {
				invalid_insn(info);
				return;
			}
			break;

		case M68K_FPSRC_PACKED:
			ext->op_size.type = M68K_SIZE_TYPE_FPU;
			ext->op_size.fpu_size = M68K_FPU_SIZE_PACKED;
			if (m68k_ea_is_immediate(info->ir)) {
				if (!read_imm_packed(info, &op0->fp_packed)) {
					invalid_insn(info);
					return;
				}
				op0->address_mode = M68K_AM_IMMEDIATE;
				op0->type = M68K_OP_FP_PACKED;
			} else if (!get_ea_mode_op(info, op0, info->ir, 12)) {
				invalid_insn(info);
				return;
			}
			break;

		default:
			/* Source format 7 is only defined for FMOVECR. */
			invalid_insn(info);
			return;
		}
	} else {
		op0->reg = M68K_REG_FP0 + src;
	}

	/* FTST.<fmt> <ea> and FTST.X FPm only test the source. The destination
	 * register field is ignored and never written (M68000PM/AD Rev. 1,
	 * FTST). */
	if (MCInst_getOpcode(info->inst) == M68K_INS_FTST) {
		ext->op_count = 1;
		return;
	}

	if (MCInst_getOpcode(info->inst) == M68K_INS_FSINCOS) {
		if (!ea_operand) {
			ext->op_size.type = M68K_SIZE_TYPE_FPU;
			ext->op_size.fpu_size = M68K_FPU_SIZE_EXTENDED;
		}
		op1->type = M68K_OP_REG_PAIR;
		op1->reg_pair.reg_0 = M68K_REG_FP0 + (opmode & 7);
		op1->reg_pair.reg_1 = M68K_REG_FP0 + dst;
	} else {
		op1->reg = M68K_REG_FP0 + dst;
	}
}

static void d68020_cprestore(m68k_info *info)
{
	cs_m68k *ext;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);

	ext = build_init_op(info, M68K_INS_FRESTORE, 1, 0);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
}

static void d68020_cpsave(m68k_info *info)
{
	cs_m68k *ext;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);

	ext = build_init_op(info, M68K_INS_FSAVE, 1, 0);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
}

static void d68040_pflush_or_cpsave(m68k_info *info)
{
	if (m68k_has_feature(info, M68040_PLUS)) {
		d68040_pflush(info);
		return;
	}
	d68020_cpsave(info);
}

static void d68040_ptest_or_cprestore(m68k_info *info)
{
	if (m68k_has_feature(info, CS_MODE_M68K_040)) {
		d68040_ptest(info);
		return;
	}
	if (m68k_has_feature(info, CS_MODE_M68K_060)) {
		d68000_invalid(info);
		return;
	}
	d68020_cprestore(info);
}

static void d68020_cpscc(m68k_info *info)
{
	cs_m68k *ext;
	uint32_t condition;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);
	condition = read_imm_16(info);
	ext = build_init_fpu_condition_op(info, M68K_INS_FSF, condition, 1, 1);

	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
}

static void d68020_cptrapcc_0(m68k_info *info)
{
	uint32_t extension1;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);

	extension1 = read_imm_16(info);

	build_init_fpu_condition_op(info, M68K_INS_FTRAPF, extension1, 0, 0);
}

static void d68020_cptrapcc_16(m68k_info *info)
{
	uint32_t extension1, extension2;
	cs_m68k_op *op0;
	cs_m68k *ext;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);

	extension1 = read_imm_16(info);
	extension2 = read_imm_16(info);

	ext = build_init_fpu_condition_op(info, M68K_INS_FTRAPF, extension1, 1,
					  2);

	op0 = &ext->operands[0];

	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->type = M68K_OP_IMM;
	op0->imm = extension2;
}

static void d68020_cptrapcc_32(m68k_info *info)
{
	uint32_t extension1, extension2;
	cs_m68k *ext;
	cs_m68k_op *op0;
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_FPU);
	REQUIRE_CPID_FPU(info);

	extension1 = read_imm_16(info);
	extension2 = read_imm_32(info);

	ext = build_init_fpu_condition_op(info, M68K_INS_FTRAPF, extension1, 1,
					  4);

	op0 = &ext->operands[0];

	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->type = M68K_OP_IMM;
	op0->imm = extension2;
}

static void d68040_cpush(m68k_info *info)
{
	LIMIT_FEATURE(info, M68040_PLUS | CS_MODE_M68K_CF_ISA_A);
	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    M68K_IR_CACHE_SCOPE(info) != 1) {
		d68000_invalid(info);
		return;
	}
	build_cpush_cinv(info, M68K_INS_CPUSHL);
}

static void d68000_dbra(m68k_info *info)
{
	build_dbxx(info, M68K_INS_DBRA, 0, make_int_16(read_imm_16(info)));
}

static void d68000_dbcc(m68k_info *info)
{
	build_dbcc(info, 0, make_int_16(read_imm_16(info)));
}

static void d68000_divs(m68k_info *info)
{
	build_er_1(info, M68K_INS_DIVS, 2);
}

static void d68000_divu(m68k_info *info)
{
	build_er_1(info, M68K_INS_DIVU, 2);
}

static void d68020_divl(m68k_info *info)
{
	uint32_t extension, insn_signed;
	bool cf_remainder;
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	uint32_t reg_0, reg_1;
	m68k_insn opcode;

	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_DIV);

	extension = read_imm_16(info);
	insn_signed = 0;

	if (BIT_B((extension)))
		insn_signed = 1;

	reg_0 = extension & 7;
	reg_1 = (extension >> 12) & 7;
	cf_remainder = m68k_has_feature(info, CS_MODE_M68K_CF_DIV) &&
		       !BIT_A(extension) && (reg_0 != reg_1);

	if (cf_remainder)
		opcode = insn_signed ? M68K_INS_REMS : M68K_INS_REMU;
	else
		opcode = insn_signed ? M68K_INS_DIVS : M68K_INS_DIVU;

	ext = build_init_op(info, opcode, 2, 4);
	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, 4)) {
		invalid_insn(info);
		return;
	}

	op1->address_mode = M68K_AM_NONE;
	op1->type = M68K_OP_REG_PAIR;
	op1->reg_pair.reg_0 = reg_0 + M68K_REG_D0;
	op1->reg_pair.reg_1 = reg_1 + M68K_REG_D0;

	if ((reg_0 == reg_1) || (!BIT_A(extension) && !cf_remainder)) {
		op1->type = M68K_OP_REG;
		op1->reg = M68K_REG_D0 + reg_1;
	}
}

static void d68000_eor_8(m68k_info *info)
{
	build_re_1(info, M68K_INS_EOR, 1);
}

static void d68000_eor_16(m68k_info *info)
{
	build_re_1(info, M68K_INS_EOR, 2);
}

static void d68000_eor_32(m68k_info *info)
{
	build_re_1(info, M68K_INS_EOR, 4);
}

static void d68000_eori_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_EORI, 1, read_imm_8(info));
}

static void d68000_eori_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_EORI, 2, read_imm_16(info));
}

static void d68000_eori_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_EORI, 4, read_imm_32(info));
}

static void d68000_eori_to_ccr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_EORI, read_imm_8(info), 1,
			      M68K_REG_CCR);
}

static void d68000_eori_to_sr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_EORI, read_imm_16(info), 2,
			      M68K_REG_SR);
}

static void d68000_exg_dd(m68k_info *info)
{
	build_r(info, M68K_INS_EXG, 4);
}

static void d68000_exg_aa(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_EXG, 2, 4);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_A0 + ((info->ir >> 9) & 7);

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68000_exg_da(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_EXG, 2, 4);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68000_ext_16(m68k_info *info)
{
	build_d(info, M68K_INS_EXT, 2);
}

static void d68000_ext_32(m68k_info *info)
{
	build_d(info, M68K_INS_EXT, 4);
}

static void d68020_extb_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_A);
	build_d(info, M68K_INS_EXTB, 4);
}

static void d68000_jmp(m68k_info *info)
{
	cs_m68k *ext = build_init_op(info, M68K_INS_JMP, 1, 0);
	set_insn_group(info, M68K_GRP_JUMP);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 4)) {
		invalid_insn(info);
		return;
	}
}

static void d68000_jsr(m68k_info *info)
{
	cs_m68k *ext = build_init_op(info, M68K_INS_JSR, 1, 0);
	set_insn_group(info, M68K_GRP_JUMP);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 4)) {
		invalid_insn(info);
		return;
	}
}

static void d68000_lea(m68k_info *info)
{
	build_ea_a(info, M68K_INS_LEA, 4);
}

static void d68000_link_16(m68k_info *info)
{
	build_link(info, read_imm_16(info), 2);
}

static void d68020_link_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_link(info, read_imm_32(info), 4);
}

static void d68000_lsr_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSR, 1);
}

static void d68000_lsr_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSR, 2);
}

static void d68000_lsr_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSR, 4);
}

static void d68000_lsr_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_LSR, 1);
}

static void d68000_lsr_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_LSR, 2);
}

static void d68000_lsr_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_LSR, 4);
}

static void d68000_lsr_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_LSR, 2);
}

static void d68000_lsl_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSL, 1);
}

static void d68000_lsl_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSL, 2);
}

static void d68000_lsl_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_LSL, 4);
}

static void d68000_lsl_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_LSL, 1);
}

static void d68000_lsl_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_LSL, 2);
}

static void d68000_lsl_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_LSL, 4);
}

static void d68000_lsl_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_LSL, 2);
}

static void d68000_move_8(m68k_info *info)
{
	build_ea_ea(info, M68K_INS_MOVE, 1);
}

static void d68000_move_16(m68k_info *info)
{
	build_ea_ea(info, M68K_INS_MOVE, 2);
}

static void d68000_move_32(m68k_info *info)
{
	build_ea_ea(info, M68K_INS_MOVE, 4);
}

static void d68000_movea_16(m68k_info *info)
{
	build_ea_a(info, M68K_INS_MOVEA, 2);
}

static void d68000_movea_32(m68k_info *info)
{
	build_ea_a(info, M68K_INS_MOVEA, 4);
}

static void d68000_move_to_ccr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE, 2, 2);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    (!m68k_has_feature(info, CS_MODE_M68K_CF_ISA_A) ||
	     !cf_sr_ccr_source_ea_is_valid(info->ir))) {
		d68000_invalid(info);
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, 1)) {
		invalid_insn(info);
		return;
	}

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_CCR;
}

static void d68010_move_fr_ccr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext;

	LIMIT_FEATURE(info, M68010_PLUS | CS_MODE_M68K_CF_ISA_A);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    !cf_sr_ccr_destination_ea_is_valid(info->ir)) {
		d68000_invalid(info);
		return;
	}

	ext = build_init_op(info, M68K_INS_MOVE, 2, 2);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_CCR;

	if (!get_ea_mode_op(info, op1, info->ir, 1)) {
		invalid_insn(info);
		return;
	}
}

static void d68000_move_fr_sr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE, 2, 2);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    (!m68k_has_feature(info, CS_MODE_M68K_CF_ISA_A) ||
	     !cf_sr_ccr_destination_ea_is_valid(info->ir))) {
		d68000_invalid(info);
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_SR;

	if (!get_ea_mode_op(info, op1, info->ir, 2)) {
		invalid_insn(info);
		return;
	}
}

static void d68000_move_to_sr(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE, 2, 2);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    (!m68k_has_feature(info, CS_MODE_M68K_CF_ISA_A) ||
	     !cf_sr_ccr_source_ea_is_valid(info->ir))) {
		d68000_invalid(info);
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, 2)) {
		invalid_insn(info);
		return;
	}

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_SR;
}

static void d68000_move_fr_usp(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE, 2, 0);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    !m68k_has_feature(info, CS_MODE_M68K_CF_USP)) {
		d68000_invalid(info);
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_USP;

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68000_move_to_usp(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	cs_m68k *ext = build_init_op(info, M68K_INS_MOVE, 2, 0);

	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE) &&
	    !m68k_has_feature(info, CS_MODE_M68K_CF_USP)) {
		d68000_invalid(info);
		return;
	}

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->address_mode = M68K_AM_NONE;
	op0->reg = M68K_REG_A0 + (info->ir & 7);

	op1->address_mode = M68K_AM_NONE;
	op1->reg = M68K_REG_USP;
}

static void d68010_movec(m68k_info *info)
{
	uint32_t extension;
	m68k_reg reg;
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	LIMIT_FEATURE(info, M68010_PLUS | CS_MODE_M68K_CF_ISA_A);

	extension = read_imm_16(info);
	reg = M68K_REG_INVALID;

	ext = build_init_op(info, M68K_INS_MOVEC, 2, 0);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	switch (extension & 0xfff) {
	case 0x000:
		reg = M68K_REG_SFC;
		break;
	case 0x001:
		reg = M68K_REG_DFC;
		break;
	case 0x800:
		reg = M68K_REG_USP;
		break;
	case 0x801:
		reg = M68K_REG_VBR;
		break;
	case 0x002:
		reg = M68K_REG_CACR;
		break;
	case 0x802:
		reg = M68K_REG_CAAR;
		break;
	case 0x803:
		reg = M68K_REG_MSP;
		break;
	case 0x804:
		reg = M68K_REG_ISP;
		break;
	case 0x003:
		reg = M68K_REG_TC;
		break;
	case 0x004:
		reg = M68K_REG_ITT0;
		break;
	case 0x005:
		reg = M68K_REG_ITT1;
		break;
	case 0x006:
		reg = M68K_REG_DTT0;
		break;
	case 0x007:
		reg = M68K_REG_DTT1;
		break;
	case 0x805:
		reg = M68K_REG_MMUSR;
		break;
	case 0x806:
		reg = M68K_REG_URP;
		break;
	case 0x807:
		reg = M68K_REG_SRP;
		break;
	default:
		break;
	}

	if (BIT_0(info->ir)) {
		op0->reg = (BIT_F(extension) ? M68K_REG_A0 : M68K_REG_D0) +
			   ((extension >> 12) & 7);
		op1->reg = reg;
	} else {
		op0->reg = reg;
		op1->reg = (BIT_F(extension) ? M68K_REG_A0 : M68K_REG_D0) +
			   ((extension >> 12) & 7);
	}
}

static void d68000_movem_pd_16(m68k_info *info)
{
	build_movem_re(info, M68K_INS_MOVEM, 2);
}

static void d68000_movem_pd_32(m68k_info *info)
{
	build_movem_re(info, M68K_INS_MOVEM, 4);
}

static void d68000_movem_er_16(m68k_info *info)
{
	build_movem_er(info, M68K_INS_MOVEM, 2);
}

static void d68000_movem_er_32(m68k_info *info)
{
	build_movem_er(info, M68K_INS_MOVEM, 4);
}

static void d68000_movem_re_16(m68k_info *info)
{
	build_movem_re(info, M68K_INS_MOVEM, 2);
}

static void d68000_movem_re_32(m68k_info *info)
{
	build_movem_re(info, M68K_INS_MOVEM, 4);
}

static void d68000_movep_re_16(m68k_info *info)
{
	/*
	 * MC68060 leaves MOVEP to the software package, but the encoding is still
	 * part of the ISA and should decode as MOVEP.
	 */
	build_movep_re(info, 2);
}

static void d68000_movep_re_32(m68k_info *info)
{
	build_movep_re(info, 4);
}

static void d68000_movep_er_16(m68k_info *info)
{
	build_movep_er(info, 2);
}

static void d68000_movep_er_32(m68k_info *info)
{
	build_movep_er(info, 4);
}

static void d68010_moves_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_moves(info, 1);
}

static void d68010_moves_16(m68k_info *info)
{
	//uint32_t extension;
	LIMIT_FEATURE(info, M68010_PLUS);
	build_moves(info, 2);
}

static void d68010_moves_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68010_PLUS);
	build_moves(info, 4);
}

static void d68000_moveq(m68k_info *info)
{
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	cs_m68k *ext = build_init_op(info, M68K_INS_MOVEQ, 2, 0);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	op0->type = M68K_OP_IMM;
	op0->address_mode = M68K_AM_IMMEDIATE;
	op0->imm = (info->ir & 0xff);

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + ((info->ir >> 9) & 7);
}

static void d68040_move16_pi_pi(m68k_info *info)
{
	uint32_t data[] = { info->ir & 7, (read_imm_16(info) >> 12) & 7 };
	uint32_t modes[] = { M68K_AM_REGI_ADDR_POST_INC,
			     M68K_AM_REGI_ADDR_POST_INC };

	LIMIT_FEATURE(info, M68040_PLUS);

	build_move16(info, data, modes);
}

static void d68040_move16_pi_al(m68k_info *info)
{
	uint32_t data[2];
	uint32_t modes[] = { M68K_AM_REGI_ADDR_POST_INC,
			     M68K_AM_ABSOLUTE_DATA_LONG };

	LIMIT_FEATURE(info, M68040_PLUS);

	data[0] = info->ir & 7;
	data[1] = read_imm_32(info);
	build_move16(info, data, modes);
}

static void d68040_move16_al_pi(m68k_info *info)
{
	uint32_t data[2];
	uint32_t modes[] = { M68K_AM_ABSOLUTE_DATA_LONG,
			     M68K_AM_REGI_ADDR_POST_INC };

	LIMIT_FEATURE(info, M68040_PLUS);

	data[0] = read_imm_32(info);
	data[1] = info->ir & 7;
	build_move16(info, data, modes);
}

static void d68040_move16_ai_al(m68k_info *info)
{
	uint32_t data[2];
	uint32_t modes[] = { M68K_AM_REGI_ADDR, M68K_AM_ABSOLUTE_DATA_LONG };

	LIMIT_FEATURE(info, M68040_PLUS);

	data[0] = info->ir & 7;
	data[1] = read_imm_32(info);
	build_move16(info, data, modes);
}

static void d68040_move16_al_ai(m68k_info *info)
{
	uint32_t data[2];
	uint32_t modes[] = { M68K_AM_ABSOLUTE_DATA_LONG, M68K_AM_REGI_ADDR };

	LIMIT_FEATURE(info, M68040_PLUS);

	data[0] = read_imm_32(info);
	data[1] = info->ir & 7;
	build_move16(info, data, modes);
}

static void d68000_muls(m68k_info *info)
{
	build_er_1(info, M68K_INS_MULS, 2);
}

static void d68000_mulu(m68k_info *info)
{
	build_er_1(info, M68K_INS_MULU, 2);
}

static void d68020_mull(m68k_info *info)
{
	uint32_t extension, insn_signed;
	cs_m68k *ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;
	uint32_t reg_0, reg_1;

	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_A |
				    CS_MODE_M68K_CF_ISA_B |
				    CS_MODE_M68K_CF_ISA_C);

	extension = read_imm_16(info);
	insn_signed = 0;

	if (BIT_B((extension)))
		insn_signed = 1;

	ext = build_init_op(info, insn_signed ? M68K_INS_MULS : M68K_INS_MULU,
			    2, 4);

	op0 = &ext->operands[0];
	op1 = &ext->operands[1];

	if (!get_ea_mode_op(info, op0, info->ir, 4)) {
		invalid_insn(info);
		return;
	}

	reg_0 = extension & 7;
	reg_1 = (extension >> 12) & 7;

	op1->address_mode = M68K_AM_NONE;
	op1->type = M68K_OP_REG_PAIR;
	op1->reg_pair.reg_0 = reg_0 + M68K_REG_D0;
	op1->reg_pair.reg_1 = reg_1 + M68K_REG_D0;

	if (!BIT_A(extension)) {
		op1->type = M68K_OP_REG;
		op1->reg = M68K_REG_D0 + reg_1;
	}
}

static void d68000_nbcd(m68k_info *info)
{
	build_ea(info, M68K_INS_NBCD, 1);
}

static void d68000_neg_8(m68k_info *info)
{
	build_ea(info, M68K_INS_NEG, 1);
}

static void d68000_neg_16(m68k_info *info)
{
	build_ea(info, M68K_INS_NEG, 2);
}

static void d68000_neg_32(m68k_info *info)
{
	build_ea(info, M68K_INS_NEG, 4);
}

static void d68000_negx_8(m68k_info *info)
{
	build_ea(info, M68K_INS_NEGX, 1);
}

static void d68000_negx_16(m68k_info *info)
{
	build_ea(info, M68K_INS_NEGX, 2);
}

static void d68000_negx_32(m68k_info *info)
{
	build_ea(info, M68K_INS_NEGX, 4);
}

static void d68000_nop(m68k_info *info)
{
	MCInst_setOpcode(info->inst, M68K_INS_NOP);
}

static void d68000_not_8(m68k_info *info)
{
	build_ea(info, M68K_INS_NOT, 1);
}

static void d68000_not_16(m68k_info *info)
{
	build_ea(info, M68K_INS_NOT, 2);
}

static void d68000_not_32(m68k_info *info)
{
	build_ea(info, M68K_INS_NOT, 4);
}

static void d68000_or_er_8(m68k_info *info)
{
	build_er_1(info, M68K_INS_OR, 1);
}

static void d68000_or_er_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_OR, 2);
}

static void d68000_or_er_32(m68k_info *info)
{
	build_er_1(info, M68K_INS_OR, 4);
}

static void d68000_or_re_8(m68k_info *info)
{
	build_re_1(info, M68K_INS_OR, 1);
}

static void d68000_or_re_16(m68k_info *info)
{
	build_re_1(info, M68K_INS_OR, 2);
}

static void d68000_or_re_32(m68k_info *info)
{
	build_re_1(info, M68K_INS_OR, 4);
}

static void d68000_ori_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ORI, 1, read_imm_8(info));
}

static void d68000_ori_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ORI, 2, read_imm_16(info));
}

static void d68000_ori_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_ORI, 4, read_imm_32(info));
}

static void d68000_ori_to_ccr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_ORI, read_imm_8(info), 1,
			      M68K_REG_CCR);
}

static void d68000_ori_to_sr(m68k_info *info)
{
	build_imm_special_reg(info, M68K_INS_ORI, read_imm_16(info), 2,
			      M68K_REG_SR);
}

static void d68020_pack_rr(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_rr(info, M68K_INS_PACK, 0, read_imm_16(info));
}

static void d68020_pack_mm(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_mm(info, M68K_INS_PACK, 0, read_imm_16(info));
}

static void d68000_pea(m68k_info *info)
{
	build_ea(info, M68K_INS_PEA, 4);
}

static void d68000_reset(m68k_info *info)
{
	MCInst_setOpcode(info->inst, M68K_INS_RESET);
}

static void d68000_ror_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROR, 1);
}

static void d68000_ror_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROR, 2);
}

static void d68000_ror_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROR, 4);
}

static void d68000_ror_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ROR, 1);
}

static void d68000_ror_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ROR, 2);
}

static void d68000_ror_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ROR, 4);
}

static void d68000_ror_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ROR, 2);
}

static void d68000_rol_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROL, 1);
}

static void d68000_rol_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROL, 2);
}

static void d68000_rol_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROL, 4);
}

static void d68000_rol_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ROL, 1);
}

static void d68000_rol_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ROL, 2);
}

static void d68000_rol_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ROL, 4);
}

static void d68000_rol_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ROL, 2);
}

static void d68000_roxr_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXR, 1);
}

static void d68000_roxr_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXR, 2);
}

static void d68000_roxr_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXR, 4);
}

static void d68000_roxr_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ROXR, 1);
}

static void d68000_roxr_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ROXR, 2);
}

static void d68000_roxr_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ROXR, 4);
}

static void d68000_roxr_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ROXR, 2);
}

static void d68000_roxl_s_8(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXL, 1);
}

static void d68000_roxl_s_16(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXL, 2);
}

static void d68000_roxl_s_32(m68k_info *info)
{
	build_3bit_d(info, M68K_INS_ROXL, 4);
}

static void d68000_roxl_r_8(m68k_info *info)
{
	build_r(info, M68K_INS_ROXL, 1);
}

static void d68000_roxl_r_16(m68k_info *info)
{
	build_r(info, M68K_INS_ROXL, 2);
}

static void d68000_roxl_r_32(m68k_info *info)
{
	build_r(info, M68K_INS_ROXL, 4);
}

static void d68000_roxl_ea(m68k_info *info)
{
	build_ea(info, M68K_INS_ROXL, 2);
}

static void d68010_rtd(m68k_info *info)
{
	set_insn_group(info, M68K_GRP_RET);
	LIMIT_FEATURE(info, M68010_PLUS);
	build_absolute_jump_with_immediate(info, M68K_INS_RTD, 0,
					   read_imm_16(info));
}

static void d68000_rte(m68k_info *info)
{
	set_insn_group(info, M68K_GRP_IRET);
	MCInst_setOpcode(info->inst, M68K_INS_RTE);
}

static void d68020_rtm(m68k_info *info)
{
	cs_m68k *ext;
	cs_m68k_op *op;

	set_insn_group(info, M68K_GRP_RET);

	LIMIT_FEATURE(info, M68020_ONLY);

	build_absolute_jump_with_immediate(info, M68K_INS_RTM, 0, 0);

	ext = &info->extension;
	op = &ext->operands[0];

	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;

	if (BIT_3(info->ir)) {
		op->reg = M68K_REG_A0 + (info->ir & 7);
	} else {
		op->reg = M68K_REG_D0 + (info->ir & 7);
	}
}

static void d68000_rtr(m68k_info *info)
{
	set_insn_group(info, M68K_GRP_RET);
	MCInst_setOpcode(info->inst, M68K_INS_RTR);
}

static void d68000_rts(m68k_info *info)
{
	set_insn_group(info, M68K_GRP_RET);
	MCInst_setOpcode(info->inst, M68K_INS_RTS);
}

static void d68000_sbcd_rr(m68k_info *info)
{
	build_rr(info, M68K_INS_SBCD, 1, 0);
}

static void d68000_sbcd_mm(m68k_info *info)
{
	build_mm(info, M68K_INS_SBCD, 1, 0);
}

static void d68000_scc(m68k_info *info)
{
	cs_m68k *ext = build_init_op(
		info, s_scc_lut[M68K_IR_CONDITION_NIBBLE(info)], 1, 1);
	if (!get_ea_mode_op(info, &ext->operands[0], info->ir, 1)) {
		invalid_insn(info);
		return;
	}
}

static void d68000_stop(m68k_info *info)
{
	build_absolute_jump_with_immediate(info, M68K_INS_STOP, 0,
					   read_imm_16(info));
}

static void d68040_pflush(m68k_info *info)
{
	/* 68040/060 PFLUSH variants in the 0xF500-0xF51F range:
	 *   F500-F507: PFLUSHN (An)  — flush non-global ATC entries for (An)
	 *   F508-F50F: PFLUSH (An)   — flush all ATC entries for (An)
	 *   F510-F517: PFLUSHAN      — flush all non-global ATC entries
	 *   F518-F51F: PFLUSHA       — flush all ATC entries
	 */
	int mode;
	cs_m68k *ext;
	cs_m68k_op *op;

	LIMIT_FEATURE(info, M68040_PLUS);

	mode = (info->ir >> 3) & 3;

	switch (mode) {
	case 0: /* PFLUSHN (An) */
		ext = build_init_op(info, M68K_INS_PFLUSHN, 1, 0);
		op = &ext->operands[0];
		op->address_mode = M68K_AM_REGI_ADDR;
		op->type = M68K_OP_MEM;
		op->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
		break;
	case 1: /* PFLUSH (An) */
		ext = build_init_op(info, M68K_INS_PFLUSH, 1, 0);
		op = &ext->operands[0];
		op->address_mode = M68K_AM_REGI_ADDR;
		op->type = M68K_OP_MEM;
		op->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
		break;
	case 2: /* PFLUSHAN */
		build_init_op(info, M68K_INS_PFLUSHAN, 0, 0);
		break;
	case 3: /* PFLUSHA */
		build_init_op(info, M68K_INS_PFLUSHA, 0, 0);
		break;
	default:
		break;
	}
}

static void d68040_ptest(m68k_info *info)
{
	/* 68040-only PTEST instructions:
	 *   F548-F54F: PTESTW (An)
	 *   F568-F56F: PTESTR (An)
	 */
	int is_read;
	cs_m68k *ext;
	cs_m68k_op *op;
	int insn;

	LIMIT_FEATURE(info, CS_MODE_M68K_040);

	is_read = (info->ir >> 5) & 1;
	insn = is_read ? M68K_INS_PTESTR : M68K_INS_PTESTW;

	ext = build_init_op(info, insn, 1, 0);
	op = &ext->operands[0];
	op->address_mode = M68K_AM_REGI_ADDR;
	op->type = M68K_OP_MEM;
	op->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68060_plpa(m68k_info *info)
{
	/* 68060-only PLPA instructions:
	 *   F588-F58F: PLPAW (An)
	 *   F5C8-F5CF: PLPAR (An)
	 */
	int is_read;
	cs_m68k *ext;
	cs_m68k_op *op;
	int insn;

	LIMIT_FEATURE(info, CS_MODE_M68K_060);

	is_read = (info->ir >> 6) & 1;
	insn = is_read ? M68K_INS_PLPAR : M68K_INS_PLPAW;

	ext = build_init_op(info, insn, 1, 0);
	op = &ext->operands[0];
	op->address_mode = M68K_AM_REGI_ADDR;
	op->type = M68K_OP_MEM;
	op->mem.base_reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68060_halt(m68k_info *info)
{
	LIMIT_FEATURE_UNDECODED(info, CS_MODE_M68K_060 | CS_MODE_M68K_CF_ISA_A);
	build_init_op(info, M68K_INS_HALT, 0, 0);
}

static void d68cpu32_bgnd(m68k_info *info)
{
	LIMIT_FEATURE_UNDECODED(info, CS_MODE_M68K_CPU32);
	build_init_op(info, M68K_INS_BGND, 0, 0);
}

static void d68cpu32_tbl(m68k_info *info)
{
	uint16_t ext_word;
	int is_signed, is_round, is_memory;
	int dx, size_bits, size;
	int insn;
	cs_m68k *cs_ext;
	cs_m68k_op *op0;
	cs_m68k_op *op1;

	if (!m68k_has_feature(info, CS_MODE_M68K_CPU32)) {
		d68020_cpgen(info);
		return;
	}

	ext_word = (uint16_t)peek_imm_16(info);

	is_memory = (ext_word >> 8) & 1;
	size_bits = (ext_word >> 6) & 3;

	if ((ext_word & 0x8200) || size_bits == 3 ||
	    (!is_memory && ((info->ir >> 3) & 7) != 0) ||
	    (is_memory && ((info->ir >> 3) & 7) < 2)) {
		d68000_invalid(info);
		return;
	}

	ext_word = (uint16_t)read_imm_16(info);

	is_signed = (ext_word >> 11) & 1;
	is_round = (ext_word >> 10) & 1;
	is_memory = (ext_word >> 8) & 1;
	dx = (ext_word >> 12) & 7;

	switch (size_bits) {
	case 0:
		size = 1;
		break;
	case 1:
		size = 2;
		break;
	case 2:
		size = 4;
		break;
	default:
		d68000_invalid(info);
		return;
	}

	if (is_signed && is_round)
		insn = M68K_INS_TBLSN;
	else if (is_signed)
		insn = M68K_INS_TBLS;
	else if (is_round)
		insn = M68K_INS_TBLUN;
	else
		insn = M68K_INS_TBLU;

	cs_ext = build_init_op(info, insn, 2, size);
	op0 = &cs_ext->operands[0];
	op1 = &cs_ext->operands[1];

	if (is_memory) {
		if (!get_ea_mode_op(info, op0, info->ir, size)) {
			invalid_insn(info);
			return;
		}
	} else {
		int dm = info->ir & 7;
		int dn = ext_word & 7;

		op0->address_mode = M68K_AM_NONE;
		op0->type = M68K_OP_REG_PAIR;
		op0->reg_pair.reg_0 = M68K_REG_D0 + dm;
		op0->reg_pair.reg_1 = M68K_REG_D0 + dn;
	}

	op1->address_mode = M68K_AM_REG_DIRECT_DATA;
	op1->reg = M68K_REG_D0 + dx;
}

static int pmmu_valid_fc(int fc)
{
	return fc == 0 || fc == 1 || (fc & 0x18) == 0x08 || (fc & 0x10) != 0;
}

static void pmmu_decode_fc(m68k_info *info, cs_m68k_op *op, int fc_source)
{
	if (fc_source == 0) {
		op->address_mode = M68K_AM_NONE;
		op->type = M68K_OP_REG;
		op->reg = M68K_REG_SFC;
	} else if (fc_source == 1) {
		op->address_mode = M68K_AM_NONE;
		op->type = M68K_OP_REG;
		op->reg = M68K_REG_DFC;
	} else if ((fc_source & 0x18) == 0x08) {
		op->address_mode = M68K_AM_REG_DIRECT_DATA;
		op->type = M68K_OP_REG;
		op->reg = M68K_REG_D0 + (fc_source & 7);
	} else {
		op->type = M68K_OP_IMM;
		op->address_mode = M68K_AM_IMMEDIATE;
		op->imm = fc_source & 0xf;
	}
}

static void d68030_pmmu(m68k_info *info)
{
	uint16_t cmd;
	int type;

	cmd = (uint16_t)peek_imm_16(info);
	type = (cmd >> 13) & 7;

	switch (type) {
	case 0: {
		int preg = (cmd >> 10) & 7;
		int direction;
		m68k_reg pmmu_reg;
		cs_m68k *ext;
		cs_m68k_op *op0;
		cs_m68k_op *op1;

		if ((preg != 2 && preg != 3) || (cmd & 0xff)) {
			d68000_invalid(info);
			return;
		}

		read_imm_16(info);
		direction = (cmd >> 9) & 1;
		pmmu_reg = (preg == 2) ? M68K_REG_TT0 : M68K_REG_TT1;

		ext = build_init_op(info, M68K_INS_PMOVE, 2, 0);
		op0 = &ext->operands[0];
		op1 = &ext->operands[1];

		if (direction) {
			op0->address_mode = M68K_AM_NONE;
			op0->type = M68K_OP_REG;
			op0->reg = pmmu_reg;
			if (!get_ea_mode_op(info, op1, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
		} else {
			if (!get_ea_mode_op(info, op0, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
			op1->address_mode = M68K_AM_NONE;
			op1->type = M68K_OP_REG;
			op1->reg = pmmu_reg;
		}
		break;
	}

	case 1: {
		int is_flush;

		if (cmd == 0x2400 &&
		    m68k_ea_field(info->ir) == M68K_EA_DATA_DIRECT_D0) {
			read_imm_16(info);
			build_init_op(info, M68K_INS_PFLUSHA, 0, 0);
			break;
		}

		is_flush = (cmd >> 12) & 1;

		if (is_flush) {
			int fc = cmd & 0x1f;
			int mask;
			cs_m68k *ext;
			cs_m68k_op *op0;
			cs_m68k_op *op1;
			cs_m68k_op *op2;

			if (!pmmu_valid_fc(fc)) {
				d68000_invalid(info);
				return;
			}

			read_imm_16(info);
			mask = (cmd >> 5) & 7;
			ext = build_init_op(info, M68K_INS_PFLUSH, 3, 0);
			op0 = &ext->operands[0];
			op1 = &ext->operands[1];
			op2 = &ext->operands[2];

			pmmu_decode_fc(info, op0, fc);

			op1->type = M68K_OP_IMM;
			op1->address_mode = M68K_AM_IMMEDIATE;
			op1->imm = mask;

			if (!get_ea_mode_op(info, op2, info->ir, 1)) {
				invalid_insn(info);
				return;
			}
		} else {
			int fc_source = cmd & 0x1f;
			int is_read;
			int insn;
			cs_m68k *ext;
			cs_m68k_op *op0;
			cs_m68k_op *op1;

			if (!pmmu_valid_fc(fc_source) || (cmd & 0xde0) != 0) {
				d68000_invalid(info);
				return;
			}

			read_imm_16(info);
			is_read = (cmd >> 9) & 1;
			insn = is_read ? M68K_INS_PLOADR : M68K_INS_PLOADW;
			ext = build_init_op(info, insn, 2, 0);
			op0 = &ext->operands[0];
			op1 = &ext->operands[1];

			pmmu_decode_fc(info, op0, fc_source);
			if (!get_ea_mode_op(info, op1, info->ir, 1)) {
				invalid_insn(info);
				return;
			}
		}
		break;
	}

	case 2: {
		int preg = (cmd >> 10) & 7;
		int direction, fd, insn;
		m68k_reg pmmu_reg;
		cs_m68k *ext;
		cs_m68k_op *op0;
		cs_m68k_op *op1;

		if (cmd & 0xff) {
			d68000_invalid(info);
			return;
		}

		switch (preg) {
		case 0:
			pmmu_reg = M68K_REG_TC;
			break;
		case 2:
			pmmu_reg = M68K_REG_SRP;
			break;
		case 3:
			pmmu_reg = M68K_REG_CRP;
			break;
		default:
			d68000_invalid(info);
			return;
		}

		read_imm_16(info);
		direction = (cmd >> 9) & 1;
		fd = (cmd >> 8) & 1;
		insn = fd ? M68K_INS_PMOVEFD : M68K_INS_PMOVE;

		ext = build_init_op(info, insn, 2, 0);
		op0 = &ext->operands[0];
		op1 = &ext->operands[1];

		if (direction) {
			op0->address_mode = M68K_AM_NONE;
			op0->type = M68K_OP_REG;
			op0->reg = pmmu_reg;
			if (!get_ea_mode_op(info, op1, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
		} else {
			if (!get_ea_mode_op(info, op0, info->ir, 4)) {
				invalid_insn(info);
				return;
			}
			op1->address_mode = M68K_AM_NONE;
			op1->type = M68K_OP_REG;
			op1->reg = pmmu_reg;
		}
		break;
	}

	case 3: {
		int direction;
		cs_m68k *ext;
		cs_m68k_op *op0;
		cs_m68k_op *op1;

		if ((cmd & 0x1dff) != 0) {
			d68000_invalid(info);
			return;
		}

		read_imm_16(info);
		direction = (cmd >> 9) & 1;
		ext = build_init_op(info, M68K_INS_PMOVE, 2, 0);
		op0 = &ext->operands[0];
		op1 = &ext->operands[1];

		if (direction) {
			op0->address_mode = M68K_AM_NONE;
			op0->type = M68K_OP_REG;
			op0->reg = M68K_REG_MMUSR;
			if (!get_ea_mode_op(info, op1, info->ir, 2)) {
				invalid_insn(info);
				return;
			}
		} else {
			if (!get_ea_mode_op(info, op0, info->ir, 2)) {
				invalid_insn(info);
				return;
			}
			op1->address_mode = M68K_AM_NONE;
			op1->type = M68K_OP_REG;
			op1->reg = M68K_REG_MMUSR;
		}
		break;
	}

	case 4: {
		int fc_source = cmd & 0x1f;
		int is_read, level, insn;
		cs_m68k *ext;
		cs_m68k_op *op0;
		cs_m68k_op *op1;
		cs_m68k_op *op2;

		if (!pmmu_valid_fc(fc_source) || (cmd & 0x1e0) != 0 ||
		    ((info->ir >> 3) & 7) == 0) {
			d68000_invalid(info);
			return;
		}

		read_imm_16(info);
		is_read = (cmd >> 9) & 1;
		level = (cmd >> 10) & 7;
		insn = is_read ? M68K_INS_PTESTR : M68K_INS_PTESTW;
		ext = build_init_op(info, insn, 3, 0);
		op0 = &ext->operands[0];
		op1 = &ext->operands[1];
		op2 = &ext->operands[2];

		pmmu_decode_fc(info, op0, fc_source);
		if (!get_ea_mode_op(info, op1, info->ir, 1)) {
			invalid_insn(info);
			return;
		}

		op2->type = M68K_OP_IMM;
		op2->address_mode = M68K_AM_IMMEDIATE;
		op2->imm = level;
		break;
	}

	default:
		d68000_invalid(info);
		return;
	}
}

static void d68060_lpstop(m68k_info *info)
{
	if (!m68k_has_feature(info, CS_MODE_M68K_CPU32 | CS_MODE_M68K_060)) {
		d68020_cpgen(info);
		return;
	}

	/* LPSTOP extension word is 0x01c0. If it doesn't match,
	 * try TBL (CPU32) or fall through to cpgen.
	 */
	if (peek_imm_16(info) != 0x01c0) {
		if (m68k_has_feature(info, CS_MODE_M68K_CPU32)) {
			d68cpu32_tbl(info);
		} else {
			d68020_cpgen(info);
		}
		return;
	}

	read_imm_16(info);
	build_absolute_jump_with_immediate(info, M68K_INS_LPSTOP, 0,
					   read_imm_16(info));
}

static void d68000_sub_er_8(m68k_info *info)
{
	build_er_1(info, M68K_INS_SUB, 1);
}

static void d68000_sub_er_16(m68k_info *info)
{
	build_er_1(info, M68K_INS_SUB, 2);
}

static void d68000_sub_er_32(m68k_info *info)
{
	build_er_1(info, M68K_INS_SUB, 4);
}

static void d68000_sub_re_8(m68k_info *info)
{
	build_re_1(info, M68K_INS_SUB, 1);
}

static void d68000_sub_re_16(m68k_info *info)
{
	build_re_1(info, M68K_INS_SUB, 2);
}

static void d68000_sub_re_32(m68k_info *info)
{
	build_re_1(info, M68K_INS_SUB, 4);
}

static void d68000_suba_16(m68k_info *info)
{
	build_ea_a(info, M68K_INS_SUBA, 2);
}

static void d68000_suba_32(m68k_info *info)
{
	build_ea_a(info, M68K_INS_SUBA, 4);
}

static void d68000_subi_8(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_SUBI, 1, read_imm_8(info));
}

static void d68000_subi_16(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_SUBI, 2, read_imm_16(info));
}

static void d68000_subi_32(m68k_info *info)
{
	build_imm_ea(info, M68K_INS_SUBI, 4, read_imm_32(info));
}

static void d68000_subq_8(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_SUBQ, 1);
}

static void d68000_subq_16(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_SUBQ, 2);
}

static void d68000_subq_32(m68k_info *info)
{
	build_3bit_ea(info, M68K_INS_SUBQ, 4);
}

static void d68000_subx_rr_8(m68k_info *info)
{
	build_rr(info, M68K_INS_SUBX, 1, 0);
}

static void d68000_subx_rr_16(m68k_info *info)
{
	build_rr(info, M68K_INS_SUBX, 2, 0);
}

static void d68000_subx_rr_32(m68k_info *info)
{
	build_rr(info, M68K_INS_SUBX, 4, 0);
}

static void d68000_subx_mm_8(m68k_info *info)
{
	build_mm(info, M68K_INS_SUBX, 1, 0);
}

static void d68000_subx_mm_16(m68k_info *info)
{
	build_mm(info, M68K_INS_SUBX, 2, 0);
}

static void d68000_subx_mm_32(m68k_info *info)
{
	build_mm(info, M68K_INS_SUBX, 4, 0);
}

static void d68000_swap(m68k_info *info)
{
	build_d(info, M68K_INS_SWAP, 0);
}

static void d68000_tas(m68k_info *info)
{
	build_ea(info, M68K_INS_TAS, 1);
}

static void d68060_pulse(m68k_info *info)
{
	LIMIT_FEATURE(info, CS_MODE_M68K_060 | CS_MODE_M68K_CF_ISA_A);
	build_init_op(info, M68K_INS_PULSE, 0, 0);
}

static void d68000_trap(m68k_info *info)
{
	build_absolute_jump_with_immediate(info, M68K_INS_TRAP, 0,
					   info->ir & 0xf);
}

static void d68020_trapcc_0(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_A);
	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE)) {
		if (M68K_IR_CONDITION_NIBBLE(info) != M68K_CONDITION_FALSE) {
			d68000_invalid(info);
			return;
		}
		build_absolute_jump_with_immediate(info, M68K_INS_TPF, 0, 0);
		info->extension.op_count = 0;
		return;
	}

	build_trap(info, 0, 0);

	info->extension.op_count = 0;
}

static void d68020_trapcc_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_A);
	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE)) {
		if (M68K_IR_CONDITION_NIBBLE(info) != M68K_CONDITION_FALSE) {
			d68000_invalid(info);
			return;
		}
		build_absolute_jump_with_immediate(info, M68K_INS_TPF, 2,
						   read_imm_16(info));
		return;
	}

	build_trap(info, 2, read_imm_16(info));
}

static void d68020_trapcc_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS | CS_MODE_M68K_CF_ISA_A);
	if (m68k_has_feature(info, CS_MODE_M68K_COLDFIRE)) {
		if (M68K_IR_CONDITION_NIBBLE(info) != M68K_CONDITION_FALSE) {
			d68000_invalid(info);
			return;
		}
		build_absolute_jump_with_immediate(info, M68K_INS_TPF, 4,
						   read_imm_32(info));
		return;
	}

	build_trap(info, 4, read_imm_32(info));
}

static void d68000_trapv(m68k_info *info)
{
	MCInst_setOpcode(info->inst, M68K_INS_TRAPV);
}

static void d68000_tst_8(m68k_info *info)
{
	build_ea(info, M68K_INS_TST, 1);
}

static void d68020_tst_pcdi_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 1);
}

static void d68020_tst_pcix_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 1);
}

static void d68020_tst_i_8(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 1);
}

static void d68000_tst_16(m68k_info *info)
{
	build_ea(info, M68K_INS_TST, 2);
}

static void d68020_tst_a_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 2);
}

static void d68020_tst_pcdi_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 2);
}

static void d68020_tst_pcix_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 2);
}

static void d68020_tst_i_16(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 2);
}

static void d68000_tst_32(m68k_info *info)
{
	build_ea(info, M68K_INS_TST, 4);
}

static void d68020_tst_a_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 4);
}

static void d68020_tst_pcdi_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 4);
}

static void d68020_tst_pcix_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 4);
}

static void d68020_tst_i_32(m68k_info *info)
{
	LIMIT_FEATURE(info, M68020_PLUS);
	build_ea(info, M68K_INS_TST, 4);
}

static void d68000_unlk(m68k_info *info)
{
	cs_m68k_op *op;
	cs_m68k *ext = build_init_op(info, M68K_INS_UNLK, 1, 0);

	op = &ext->operands[0];

	op->address_mode = M68K_AM_REG_DIRECT_ADDR;
	op->reg = M68K_REG_A0 + (info->ir & 7);
}

static void d68020_unpk_rr(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_rr(info, M68K_INS_UNPK, 0, read_imm_16(info));
}

static void d68020_unpk_mm(m68k_info *info)
{
	LIMIT_FEATURE_EXCLUDING(info, M68020_PLUS, CS_MODE_M68K_CPU32);
	build_mm(info, M68K_INS_UNPK, 0, read_imm_16(info));
}

/* This table is auto-generated. Look in contrib/m68k_instruction_tbl_gen for more info */
#include "M68KInstructionTable.inc"

static int instruction_is_valid(m68k_info *info, const uint32_t word_check)
{
	const uint32_t instruction = info->ir;
	const instruction_struct *i = &g_instruction_table[instruction];

	if ((i->word2_mask &&
	     ((word_check & i->word2_mask) != i->word2_match)) ||
	    (i->instruction == d68000_invalid)) {
		d68000_invalid(info);
		return 0;
	}

	return 1;
}

static void add_reg_to_rw_list(m68k_info *info, m68k_reg reg, cs_ac_type access)
{
	if (reg == M68K_REG_INVALID)
		return;

	if ((access & CS_AC_READ) &&
	    info->regs_read_count < ARR_SIZE(info->regs_read) &&
	    !arr_exist(info->regs_read, info->regs_read_count, reg))
		info->regs_read[info->regs_read_count++] = (uint16_t)reg;

	if ((access & CS_AC_WRITE) &&
	    info->regs_write_count < ARR_SIZE(info->regs_write) &&
	    !arr_exist(info->regs_write, info->regs_write_count, reg))
		info->regs_write[info->regs_write_count++] = (uint16_t)reg;
}

static void update_am_reg_list(m68k_info *info, const cs_m68k_op *op)
{
	switch (op->address_mode) {
	case M68K_AM_REGI_ADDR:
	case M68K_AM_REGI_ADDR_DISP:
		add_reg_to_rw_list(info, op->mem.base_reg, CS_AC_READ);
		break;

	case M68K_AM_PCI_DISP:
		add_reg_to_rw_list(info, M68K_REG_PC, CS_AC_READ);
		break;

	case M68K_AM_AREGI_INDEX_8_BIT_DISP:
	case M68K_AM_AREGI_INDEX_BASE_DISP:
	case M68K_AM_MEMI_POST_INDEX:
	case M68K_AM_MEMI_PRE_INDEX:
	case M68K_AM_PCI_INDEX_8_BIT_DISP:
	case M68K_AM_PCI_INDEX_BASE_DISP:
	case M68K_AM_PC_MEMI_PRE_INDEX:
	case M68K_AM_PC_MEMI_POST_INDEX:
		add_reg_to_rw_list(info, op->mem.index_reg, CS_AC_READ);
		add_reg_to_rw_list(info, op->mem.base_reg, CS_AC_READ);
		break;

	// no register(s) in the other addressing modes
	default:
		break;
	}
}

static void update_bits_range(m68k_info *info, m68k_reg reg_start, uint8_t bits,
			      cs_ac_type access)
{
	int i;

	for (i = 0; i < 8; ++i) {
		if (bits & (1 << i)) {
			add_reg_to_rw_list(info, reg_start + i, access);
		}
	}
}

static void update_reg_list_regbits(m68k_info *info, const cs_m68k_op *op,
				    cs_ac_type access)
{
	uint32_t bits = op->register_bits;
	update_bits_range(info, M68K_REG_D0, bits & 0xff, access);
	update_bits_range(info, M68K_REG_A0, (bits >> 8) & 0xff, access);
	update_bits_range(info, M68K_REG_FP0, (bits >> 16) & 0xff, access);
}

static void add_bitfield_reg(m68k_info *info, uint8_t field)
{
	if (M68K_BF_IS_REG(field))
		add_reg_to_rw_list(info, M68K_REG_D0 + M68K_BF_REG_NUM(field),
				   CS_AC_READ);
}

static void update_op_reg_list(m68k_info *info, const cs_m68k_op *op,
			       cs_ac_type access)
{
	/* CMPM and the predecrement forms of ADDX/SUBX use register operands. */
	if (op->address_mode == M68K_AM_REGI_ADDR_POST_INC ||
	    op->address_mode == M68K_AM_REGI_ADDR_PRE_DEC) {
		m68k_reg base = op->type == M68K_OP_MEM ? op->mem.base_reg :
							  op->reg;
		add_reg_to_rw_list(info, base, CS_AC_READ_WRITE);
		return;
	}

	switch ((int)op->type) {
	case M68K_OP_REG:
		add_reg_to_rw_list(info, op->reg, access);
		break;

	case M68K_OP_MEM:
		update_am_reg_list(info, op);
		break;

	case M68K_OP_REG_BITS:
		update_reg_list_regbits(info, op, access);
		break;

	case M68K_OP_REG_PAIR:
		/* A long multiply reads only Dl and writes the product to Dh:Dl. */
		if (info->inst->Opcode == M68K_INS_MULS ||
		    info->inst->Opcode == M68K_INS_MULU)
			add_reg_to_rw_list(info, op->reg_pair.reg_0,
					   CS_AC_WRITE);
		else
			add_reg_to_rw_list(info, op->reg_pair.reg_0, access);
		add_reg_to_rw_list(info, op->reg_pair.reg_1, access);
		break;
	default:
		break;
	}

	if (op->mem.bitfield) {
		add_bitfield_reg(info, op->mem.offset);
		add_bitfield_reg(info, op->mem.width);
	}
}

static void build_regs_read_write_counts(m68k_info *info)
{
	const cs_m68k *ext = &info->extension;
	const m68k_insn opcode = MCInst_getOpcode(info->inst);
	cs_ac_type src = CS_AC_READ;
	cs_ac_type dst = CS_AC_WRITE;
	cs_ac_type stack = CS_AC_INVALID;
	int i;

	switch (opcode) {
	case M68K_INS_FMOVE:
		if (ext->op_size.type == M68K_SIZE_TYPE_FPU &&
		    ext->op_size.fpu_size == M68K_FPU_SIZE_PACKED &&
		    ext->op_count == 3) {
			/* Packed FMOVE reads its k-factor from the third operand. */
			update_op_reg_list(info, &ext->operands[0], CS_AC_READ);
			update_op_reg_list(info, &ext->operands[1],
					   CS_AC_WRITE);
			update_op_reg_list(info, &ext->operands[2], CS_AC_READ);
			return;
		}
		break;
	case M68K_INS_FMOVEM:
		if (ext->op_count == 2 && ext->operands[1].type == M68K_OP_REG)
			dst = CS_AC_READ;
		break;
	case M68K_INS_BTST:
	case M68K_INS_BFTST:
	case M68K_INS_TST:
	case M68K_INS_FTST:
	case M68K_INS_CHK:
	case M68K_INS_CHK2:
	case M68K_INS_CMP:
	case M68K_INS_CMPA:
	case M68K_INS_CMPI:
	case M68K_INS_CMPM:
	case M68K_INS_CMP2:
	case M68K_INS_FCMP:
		dst = CS_AC_READ;
		break;
	case M68K_INS_ABCD:
	case M68K_INS_ADD:
	case M68K_INS_ADDA:
	case M68K_INS_ADDI:
	case M68K_INS_ADDQ:
	case M68K_INS_ADDX:
	case M68K_INS_AND:
	case M68K_INS_ANDI:
	case M68K_INS_ASL:
	case M68K_INS_ASR:
	case M68K_INS_BCHG:
	case M68K_INS_BCLR:
	case M68K_INS_BSET:
	case M68K_INS_BFCHG:
	case M68K_INS_BFCLR:
	case M68K_INS_BFINS:
	case M68K_INS_BFSET:
	case M68K_INS_DIVS:
	case M68K_INS_DIVU:
	case M68K_INS_EOR:
	case M68K_INS_EORI:
	case M68K_INS_EXT:
	case M68K_INS_EXTB:
	case M68K_INS_LSL:
	case M68K_INS_LSR:
	case M68K_INS_MULS:
	case M68K_INS_MULU:
	case M68K_INS_NBCD:
	case M68K_INS_NEG:
	case M68K_INS_NEGX:
	case M68K_INS_NOT:
	case M68K_INS_OR:
	case M68K_INS_ORI:
	case M68K_INS_ROL:
	case M68K_INS_ROR:
	case M68K_INS_ROXL:
	case M68K_INS_ROXR:
	case M68K_INS_SBCD:
	case M68K_INS_SUB:
	case M68K_INS_SUBA:
	case M68K_INS_SUBI:
	case M68K_INS_SUBQ:
	case M68K_INS_SUBX:
	case M68K_INS_SWAP:
	case M68K_INS_TAS:
		dst = CS_AC_READ_WRITE;
		break;
	case M68K_INS_CAS:
	case M68K_INS_CAS2:
		/* A failed comparison loads the memory value into Dc. */
		src = CS_AC_READ_WRITE;
		dst = CS_AC_READ;
		break;
	case M68K_INS_EXG:
		src = dst = CS_AC_READ_WRITE;
		break;
	case M68K_INS_LINK:
		src = stack = CS_AC_READ_WRITE;
		break;
	case M68K_INS_UNLK:
		dst = CS_AC_READ_WRITE;
		stack = CS_AC_WRITE;
		break;
	case M68K_INS_BSR:
	case M68K_INS_JSR:
	case M68K_INS_PEA:
	case M68K_INS_RTD:
	case M68K_INS_RTE:
	case M68K_INS_RTR:
	case M68K_INS_RTS:
		stack = CS_AC_READ_WRITE;
		break;
	case M68K_INS_DBT:
	case M68K_INS_FDBT:
	case M68K_INS_FDBST:
		/* The condition is always true, so the counter isn't used. */
		return;
	default:
		/* DBcc and FDBcc decrement their counter on the false path. */
		if (ext->op_count == 2 &&
		    ext->operands[1].type == M68K_OP_BR_DISP)
			src = CS_AC_READ_WRITE;
		break;
	}

	for (i = 0; i < ext->op_count; ++i)
		update_op_reg_list(info, &ext->operands[i],
				   i == 0 && ext->op_count > 1 ? src : dst);
	if (stack != CS_AC_INVALID)
		add_reg_to_rw_list(info, M68K_REG_A7, stack);
}

static void m68k_setup_internals(m68k_info *info, MCInst *inst, uint32_t pc,
				 m68k_feature_mask features)
{
	info->inst = inst;
	info->pc = pc;
	info->ir = 0;
	info->features = features;
	if (m68k_has_feature(info, M68010_LESS))
		info->address_mask = 0x00ffffff;
	else
		info->address_mask = 0xffffffff;
}

/* ======================================================================== */
/* ================================= API ================================== */
/* ======================================================================== */

static bool valid_register(m68k_reg reg)
{
	return reg > M68K_REG_INVALID && reg < M68K_REG_ENDING;
}

static bool valid_operand(const cs_m68k_op *op)
{
	switch (op->type) {
	case M68K_OP_INVALID:
		return false;
	case M68K_OP_REG:
		return valid_register(op->reg);
	case M68K_OP_REG_PAIR:
		return valid_register(op->reg_pair.reg_0) &&
		       valid_register(op->reg_pair.reg_1);
	case M68K_OP_MEM:
		return op->address_mode != M68K_AM_NONE;
	default:
		return true;
	}
}

static uint32_t m68k_disassemble(m68k_info *info, uint32_t pc)
{
	MCInst *inst = info->inst;
	cs_m68k *ext = &info->extension;
	int i;
	uint32_t size;

	inst->Opcode = M68K_INS_INVALID;

	memset(ext, 0, sizeof(cs_m68k));
	ext->op_size.type = M68K_SIZE_TYPE_CPU;

	for (i = 0; i < M68K_OPERAND_COUNT; ++i)
		ext->operands[i].type = M68K_OP_REG;

	info->ir = peek_imm_16(info);
	if (instruction_is_valid(info, peek_imm_32(info) & 0xffff)) {
		info->ir = read_imm_16(info);
		g_instruction_table[info->ir].instruction(info);
		for (i = 0; i < ext->op_count; ++i) {
			if (!valid_operand(&ext->operands[i])) {
				invalid_insn(info);
				break;
			}
		}
	}

	size = info->pc - pc;
	info->pc = pc;

	return size;
}

bool M68K_getInstruction(csh ud, const uint8_t *code, size_t code_len,
			 MCInst *instr, uint16_t *size, uint64_t address,
			 void *inst_info)
{
#ifdef M68K_DEBUG
	SStream ss;
#endif
	uint32_t sz = 0;
	m68k_feature_mask features = 0;
	cs_struct *handle = instr->csh;
	m68k_info *info = (m68k_info *)handle->printer_info;

	// code len has to be at least 2 bytes to be valid m68k

	if (code_len < 2) {
		*size = 0;
		return false;
	}

	if (instr->flat_insn->detail) {
		memset(instr->flat_insn->detail, 0,
		       offsetof(cs_detail, m68k) + sizeof(cs_m68k));
	}

	info->groups_count = 0;
	info->regs_read_count = 0;
	info->regs_write_count = 0;
	info->code = code;
	info->code_len = code_len;
	info->baseAddress = address;

	features =
		(m68k_feature_mask)(handle->mode & CS_MODE_M68K_FEATURE_MASK);
	if (!features)
		features = CS_MODE_M68K_000;

	m68k_setup_internals(info, instr, (uint32_t)address, features);
	sz = m68k_disassemble(info, (uint32_t)address);

	if (sz == 0 || sz > code_len) {
		*size = 2;
		return false;
	}

	if (instr->flat_insn->detail)
		build_regs_read_write_counts(info);

#ifdef M68K_DEBUG
	SStream_Init(&ss);
	M68K_printInst(instr, &ss, info);
#endif

	*size = (uint16_t)sz;
	return true;
}
