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
 *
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../cs_priv.h"
#include "../../utils.h"

#include "../../Mapping.h"
#include "../../MCInst.h"
#include "../../MCInstrDesc.h"
#include "../../MCRegisterInfo.h"
#include "../../MathExtras.h"
#include "M68KDisassembler.h"
#include "M68KInstPrinter.h"

#include "../../bstream.h"
/* Generated prelude: m68k_disasm_ctx, feature mask helpers, tables */
#define M68K_GEN_PRELUDE
#include "M68KGenDisassembler.inc"
#undef M68K_GEN_PRELUDE

/* ======================================================================== */
/* =========================== CORE HELPERS =============================== */
/* ======================================================================== */

static inline int make_int_8(uint32_t value)
{
	return (int8_t)(uint8_t)value;
}

static inline int make_int_16(uint32_t value)
{
	return (int16_t)(uint16_t)value;
}

static uint8_t reverse_bits_8(uint8_t v)
{
	uint32_t x = v;
	x = ((x >> 1) & 0x55u) | ((x & 0x55u) << 1);
	x = ((x >> 2) & 0x33u) | ((x & 0x33u) << 2);
	return (uint8_t)((x >> 4) | ((x & 0x0fu) << 4));
}

static uint16_t reverse_bits(uint32_t v)
{
	uint32_t lo = reverse_bits_8((uint8_t)v);
	uint32_t hi = reverse_bits_8((uint8_t)(v >> 8));
	return (uint16_t)((lo << 8) | hi);
}

static cs_m68k *m68k_init_insn(m68k_disasm_ctx *ctx, int opcode, int count,
			       int size)
{
	cs_m68k *ext = ctx->detail;

	ctx->inst->Opcode = (unsigned)opcode;
	ext->op_count = (uint8_t)count;
	ext->op_size.type = M68K_SIZE_TYPE_CPU;
	ext->op_size.cpu_size = size;
	return ext;
}

static inline void m68k_reject_invalid(m68k_disasm_ctx *ctx)
{
	ctx->inst->Opcode = M68K_INS_INVALID;
	ctx->stream.pos = 0;
}

static bool read_imm_extended(m68k_disasm_ctx *ctx, m68k_op_fp_extended *value)
{
	if (!bs_avail(&ctx->stream, 12))
		return false;

	memset(value, 0, sizeof(*value));
	value->sign_exp = (uint16_t)bs_read_u16(&ctx->stream);
	value->reserved = (uint16_t)bs_read_u16(&ctx->stream);
	value->significand = bs_read_u64(&ctx->stream);
	return true;
}

static bool read_imm_packed(m68k_disasm_ctx *ctx, m68k_op_fp_packed *value)
{
	if (!bs_avail(&ctx->stream, 12))
		return false;

	memset(value, 0, sizeof(*value));
	value->header = bs_read_u32(&ctx->stream);
	value->fraction = bs_read_u64(&ctx->stream);
	return true;
}

/* ======================================================================== */
/* ======================= EFFECTIVE ADDRESS DECODER ====================== */
/* ======================================================================== */

static bool full_ext_is_reserved(uint32_t ext)
{
	uint32_t iis = ext & 0x7u;

	return (ext & 0x8u) || (ext & 0x30u) == 0x0u || iis == 0x4u ||
	       ((ext & 0x40u) && iis > 0x4u);
}

static bool decode_ea_index(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t reg,
			    uint32_t is_pc)
{
	uint8_t pc_offset = bs_offset(&ctx->stream);
	uint32_t extension = bs_read_u16(&ctx->stream);

	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_AREGI_INDEX_BASE_DISP;

	if (extension & 0x100u) {
		uint32_t iis = extension & 0x7u;
		bool bd_present = (extension & 0x30u) > 0x10u;
		bool bd_long = (extension & 0x30u) == 0x30u;
		bool od_present = (extension & 0x3u) > 0x1u;
		bool od_long = (extension & 0x3u) == 0x3u;
		bool base_present = (extension & 0x80u) == 0;
		bool idx_present = (extension & 0x40u) == 0;

		if (full_ext_is_reserved(extension))
			return false;

		op->mem.base_reg = M68K_REG_INVALID;
		op->mem.index_reg = M68K_REG_INVALID;

		op->mem.in_disp =
			bd_present ?
				(bd_long ? (int32_t)bs_read_u32(&ctx->stream) :
					   (int16_t)bs_read_u16(&ctx->stream)) :
				0;
		op->mem.in_disp_size = (bd_present && bd_long) ? 1 : 0;

		op->mem.out_disp =
			od_present ?
				(od_long ? (int32_t)bs_read_u32(&ctx->stream) :
					   (int16_t)bs_read_u16(&ctx->stream)) :
				0;
		op->mem.out_disp_size = (od_present && od_long) ? 1 : 0;

		if (base_present) {
			if (is_pc) {
				op->mem.base_reg = M68K_REG_PC;
				op->mem.pc_offset = pc_offset;
			} else {
				op->mem.base_reg = M68K_REG_A0 + (reg & 7u);
			}
		}

		if (idx_present) {
			uint32_t idx_reg = (extension >> 12) & 7u;
			uint32_t scale = (extension >> 9) & 3u;
			op->mem.index_reg = ((extension & 0x8000u) ?
						     M68K_REG_A0 :
						     M68K_REG_D0) +
					    idx_reg;
			op->mem.index_size = (extension & 0x800u) ? 1 : 0;
			if (scale)
				op->mem.scale = (uint8_t)(1u << scale);
		}

		if (iis > 0 && iis < 4)
			op->address_mode = is_pc ? M68K_AM_PC_MEMI_PRE_INDEX :
						   M68K_AM_MEMI_PRE_INDEX;
		else if (iis > 4)
			op->address_mode = is_pc ? M68K_AM_PC_MEMI_POST_INDEX :
						   M68K_AM_MEMI_POST_INDEX;
		else
			op->address_mode =
				is_pc ? M68K_AM_PCI_INDEX_BASE_DISP :
					M68K_AM_AREGI_INDEX_BASE_DISP;
		return true;
	}

	op->mem.index_reg =
		((extension & 0x8000u) ? M68K_REG_A0 : M68K_REG_D0) +
		((extension >> 12) & 7u);
	op->mem.index_size = (extension & 0x800u) ? 1 : 0;

	if (is_pc) {
		op->mem.base_reg = M68K_REG_PC;
		op->mem.pc_offset = pc_offset;
		op->address_mode = M68K_AM_PCI_INDEX_8_BIT_DISP;
	} else {
		op->mem.base_reg = M68K_REG_A0 + (reg & 7u);
		op->address_mode = M68K_AM_AREGI_INDEX_8_BIT_DISP;
	}

	op->mem.disp = (int8_t)(uint8_t)extension;
	op->mem.disp_size = 0;
	if ((extension >> 9) & 3u)
		op->mem.scale = (uint8_t)(1u << ((extension >> 9) & 3u));
	return true;
}

static bool decode_ea_predec(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_REGI_ADDR_PRE_DEC;
	op->mem.base_reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_ea_disp16(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_REGI_ADDR_DISP;
	op->mem.base_reg = M68K_REG_A0 + (r & 7u);
	op->mem.disp = (int16_t)bs_read_u16(&ctx->stream);
	op->mem.disp_size = 1;
	return true;
}

static bool decode_ea_abs16(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_ABSOLUTE_DATA_SHORT;
	op->mem.address = bs_read_u16(&ctx->stream);
	return true;
}

static bool decode_ea_pc_disp16(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_PCI_DISP;
	op->mem.pc_offset = bs_offset(&ctx->stream);
	op->mem.disp = (int16_t)bs_read_u16(&ctx->stream);
	op->mem.disp_size = 1;
	return true;
}

static bool decode_ea_imm(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t size)
{
	op->address_mode = M68K_AM_IMMEDIATE;
	op->type = M68K_OP_IMM;
	if (size == 1)
		op->imm = (uint8_t)bs_read_u16(&ctx->stream);
	else if (size == 2)
		op->imm = bs_read_u16(&ctx->stream);
	else if (size == 4)
		op->imm = bs_read_u32(&ctx->stream);
	else
		op->imm = bs_read_u64(&ctx->stream);
	return true;
}

/* ======================================================================== */
/* ============================ LEAF DECODERS ============================= */
/* ======================================================================== */

static bool decode_ea_bf(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t ea,
			 uint32_t do_reg, uint32_t offset, uint32_t dw_reg,
			 uint32_t width)
{
	uint8_t off = do_reg ? (uint8_t)((offset & 7u) | M68K_BF_REG_FLAG) :
			       (uint8_t)(offset & 31u);
	uint8_t wid = dw_reg ? (uint8_t)((width & 7u) | M68K_BF_REG_FLAG) :
			       (uint8_t)((width & 31u) ? (width & 31u) : 32u);
	if (!m68k_decode_ea(ctx, op, ea, 1))
		return false;
	op->mem.bitfield = 1;
	op->mem.width = wid;
	op->mem.offset = off;
	return true;
}

static bool decode_dreg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_REG_DIRECT_DATA;
	op->reg = M68K_REG_D0 + (r & 7u);
	return true;
}

static bool decode_dreg_am_none(m68k_disasm_ctx *ctx, cs_m68k_op *op,
				uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_NONE;
	op->reg = M68K_REG_D0 + (r & 7u);
	return true;
}

static bool decode_areg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_REG_DIRECT_ADDR;
	op->reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_areg_am_none(m68k_disasm_ctx *ctx, cs_m68k_op *op,
				uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_NONE;
	op->reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_areg_pd(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_REGI_ADDR_PRE_DEC;
	op->reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_areg_pi(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->address_mode = M68K_AM_REGI_ADDR_POST_INC;
	op->reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_da_reg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t v)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = ((v & 8u) ? M68K_REG_A0 : M68K_REG_D0) + (v & 7u);
	return true;
}

static bool decode_mem_areg_ind(m68k_disasm_ctx *ctx, cs_m68k_op *op,
				uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_REGI_ADDR;
	op->mem.base_reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_mem_areg_pi(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_REGI_ADDR_POST_INC;
	op->mem.base_reg = M68K_REG_A0 + (r & 7u);
	return true;
}

static bool decode_mem_abs_long(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_MEM;
	op->address_mode = M68K_AM_ABSOLUTE_DATA_LONG;
	op->mem.address = bs_read_u32(&ctx->stream);
	return true;
}

static bool decode_fixed_reg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t reg)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = (m68k_reg)reg;
	return true;
}

static bool decode_imm_8(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = (uint8_t)bs_read_u16(&ctx->stream);
	return true;
}

static bool decode_imm_16(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = bs_read_u16(&ctx->stream);
	return true;
}

static bool decode_imm_32(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = bs_read_u32(&ctx->stream);
	return true;
}

static bool decode_simm_32(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = (uint64_t)(int64_t)(int32_t)bs_read_u32(&ctx->stream);
	return true;
}

static bool decode_imm_val(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t val)
{
	(void)ctx;
	op->type = M68K_OP_IMM;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->imm = val;
	return true;
}

static bool decode_imm_qdata3(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t q)
{
	return decode_imm_val(ctx, op, (q & 7u) ? (q & 7u) : 8u);
}

static bool decode_imm_mov3q(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t q)
{
	uint32_t v = q & 7u;
	return decode_imm_val(ctx, op, v == 0 ? UINT32_MAX : v);
}

static bool decode_imm_cp_id(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t id)
{
	return decode_imm_val(ctx, op, (id & 7u) + 1u);
}

static bool decode_br_disp8(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t disp)
{
	(void)ctx;
	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = make_int_8(disp);
	op->br_disp.disp_size = 1;
	return true;
}

static bool decode_br_disp16(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = make_int_16(bs_read_u16(&ctx->stream));
	op->br_disp.disp_size = 2;
	return true;
}

static bool decode_br_disp32(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = (int32_t)bs_read_u32(&ctx->stream);
	op->br_disp.disp_size = 4;
	return true;
}

static bool decode_br_cp_disp16(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->type = M68K_OP_BR_DISP;
	op->address_mode = M68K_AM_BRANCH_DISPLACEMENT;
	op->br_disp.disp = make_int_16(bs_read_u16(&ctx->stream)) + 2;
	op->br_disp.disp_size = M68K_OP_BR_DISP_SIZE_WORD;
	return true;
}

static bool decode_reg_bits(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t bits)
{
	(void)ctx;
	op->type = M68K_OP_REG_BITS;
	op->register_bits = bits;
	return true;
}

static bool decode_reg_bits_rev(m68k_disasm_ctx *ctx, cs_m68k_op *op,
				uint32_t bits)
{
	return decode_reg_bits(ctx, op, reverse_bits(bits));
}

static bool decode_cf_da_reg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t nib)
{
	(void)ctx;
	m68k_reg reg = (nib & 8u) ? (m68k_reg)(M68K_REG_A0 + (nib & 7u)) :
				    (m68k_reg)(M68K_REG_D0 + (nib & 7u));
	op->type = M68K_OP_REG;
	op->reg = reg;
	op->address_mode = (nib & 8u) ? M68K_AM_REG_DIRECT_ADDR :
					M68K_AM_REG_DIRECT_DATA;
	return true;
}

static inline m68k_reg cf_acc_reg(uint32_t acc)
{
	return (m68k_reg)(M68K_REG_ACC0 + (acc & 3u));
}

static bool decode_cf_acc(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t acc)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = cf_acc_reg(acc);
	return true;
}

static bool decode_cf_acc_mem(m68k_disasm_ctx *ctx, cs_m68k_op *op,
			      uint32_t acc_lo, uint32_t acc_hi)
{
	return decode_cf_acc(ctx, op, ((acc_hi & 1u) << 1) | ((~acc_lo) & 1u));
}

static bool decode_cf_primary_acc(m68k_disasm_ctx *ctx, cs_m68k_op *op)
{
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = m68k_has_feature(ctx, CS_MODE_M68K_CF_EMAC) ? M68K_REG_ACC0 :
								M68K_REG_ACC;
	return true;
}

static bool decode_cf_accext(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t sel)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = sel ? M68K_REG_ACCEXT23 : M68K_REG_ACCEXT01;
	return true;
}

static bool decode_cf_mac_half_reg(m68k_disasm_ctx *ctx, cs_m68k_op *op,
				   uint32_t r, uint32_t upper)
{
	decode_cf_da_reg(ctx, op, r);
	op->flags = upper ? M68K_OP_FLAG_REG_UPPER : M68K_OP_FLAG_REG_LOWER;
	return true;
}

static bool decode_cf_shift(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t sf)
{
	(void)ctx;
	op->type = M68K_OP_SHIFT;
	op->address_mode = M68K_AM_NONE;
	op->flags = (sf == 1u) ? M68K_OP_FLAG_SHIFT_LEFT :
				 M68K_OP_FLAG_SHIFT_RIGHT;
	return true;
}

static bool decode_cf_mac_ea(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t ea,
			     uint32_t size, uint32_t mask)
{
	if (!m68k_decode_ea(ctx, op, ea, size))
		return false;
	if (mask)
		op->flags |= M68K_OP_FLAG_MEM_UPDATE;
	return true;
}

static bool decode_ctrl_reg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t code)
{
	m68k_reg reg = m68k_ctrl_reg_lookup((uint16_t)(code & 0xfffu));
	(void)ctx;
	if (reg == M68K_REG_INVALID)
		return false;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG;
	op->reg = reg;
	return true;
}

static bool decode_dreg_pair(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r0,
			     uint32_t r1)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG_PAIR;
	op->reg_pair.reg_0 = M68K_REG_D0 + (r0 & 7u);
	op->reg_pair.reg_1 = M68K_REG_D0 + (r1 & 7u);
	return true;
}

static bool decode_da_reg_pair(m68k_disasm_ctx *ctx, cs_m68k_op *op,
			       uint32_t r0, uint32_t r1)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG_PAIR;
	op->reg_pair.reg_0 = M68K_REG_D0 + (r0 & 15u);
	op->reg_pair.reg_1 = M68K_REG_D0 + (r1 & 15u);
	return true;
}

/* ======================================================================== */
/* ========================== FPU LEAF DECODERS =========================== */
/* ======================================================================== */

static bool decode_fpreg(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r)
{
	(void)ctx;
	op->type = M68K_OP_REG;
	op->reg = M68K_REG_FP0 + (r & 7u);
	return true;
}

static bool decode_fmovem_list(m68k_disasm_ctx *ctx, cs_m68k_op *op,
			       uint32_t list, uint32_t reverse)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG_BITS;
	op->register_bits =
		reverse ? ((uint32_t)reverse_bits_8((uint8_t)list) << 16) :
			  (list << 16);
	return true;
}

static const struct {
	uint8_t size_type;
	uint8_t op_size;
	uint8_t ea_bytes;
	uint8_t imm_type;
	bool allow_dn;
	bool allow_cf;
} s_fpu_fmt_info[7] = {
	/* 0: long     */ { M68K_SIZE_TYPE_CPU, M68K_CPU_SIZE_LONG, 4,
			    M68K_OP_IMM, true, true },
	/* 1: single   */
	{ M68K_SIZE_TYPE_FPU, M68K_FPU_SIZE_SINGLE, 4, M68K_OP_FP_SINGLE, true,
	  true },
	/* 2: extended */
	{ M68K_SIZE_TYPE_FPU, M68K_FPU_SIZE_EXTENDED, 12, M68K_OP_FP_EXTENDED,
	  false, false },
	/* 3: packed   */
	{ M68K_SIZE_TYPE_FPU, M68K_FPU_SIZE_PACKED, 12, M68K_OP_FP_PACKED,
	  false, false },
	/* 4: word     */
	{ M68K_SIZE_TYPE_CPU, M68K_CPU_SIZE_WORD, 2, M68K_OP_IMM, true, true },
	/* 5: double   */
	{ M68K_SIZE_TYPE_FPU, M68K_FPU_SIZE_DOUBLE, 8, M68K_OP_FP_DOUBLE, false,
	  true },
	/* 6: byte     */
	{ M68K_SIZE_TYPE_CPU, M68K_CPU_SIZE_BYTE, 1, M68K_OP_IMM, true, true },
};

static bool decode_fpu_ea(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t ea,
			  uint32_t fmt)
{
	uint32_t mode = (ea >> 3) & 7u;
	cs_m68k *ext = ctx->detail;

	if (fmt >= 7)
		return false;
	if (m68k_has_feature(ctx, CS_MODE_M68K_CF_FPU) &&
	    !s_fpu_fmt_info[fmt].allow_cf)
		return false;
	if (mode == 1 || (mode == 0 && !s_fpu_fmt_info[fmt].allow_dn))
		return false;

	ext->op_size.type = (m68k_size_type)s_fpu_fmt_info[fmt].size_type;
	if (ext->op_size.type == M68K_SIZE_TYPE_FPU)
		ext->op_size.fpu_size =
			(m68k_fpu_size)s_fpu_fmt_info[fmt].op_size;
	else
		ext->op_size.cpu_size =
			(m68k_cpu_size)s_fpu_fmt_info[fmt].op_size;

	if (ea == 0x3cu &&
	    (s_fpu_fmt_info[fmt].imm_type == M68K_OP_FP_EXTENDED ||
	     s_fpu_fmt_info[fmt].imm_type == M68K_OP_FP_PACKED)) {
		bool ok = s_fpu_fmt_info[fmt].imm_type == M68K_OP_FP_EXTENDED ?
				  read_imm_extended(ctx, &op->fp_extended) :
				  read_imm_packed(ctx, &op->fp_packed);
		if (!ok)
			return false;
		op->address_mode = M68K_AM_IMMEDIATE;
		op->type = (m68k_op_type)s_fpu_fmt_info[fmt].imm_type;
		return true;
	}
	if (!m68k_decode_ea(ctx, op, ea, s_fpu_fmt_info[fmt].ea_bytes))
		return false;
	if (op->address_mode == M68K_AM_IMMEDIATE &&
	    s_fpu_fmt_info[fmt].imm_type != M68K_OP_IMM) {
		if (s_fpu_fmt_info[fmt].imm_type == M68K_OP_FP_SINGLE)
			op->simm = BitsToFloat((uint32_t)op->imm);
		op->type = (m68k_op_type)s_fpu_fmt_info[fmt].imm_type;
	}
	return true;
}

static bool decode_imm_s7(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t val)
{
	int k_factor = (int)(val & 0x7fu);
	(void)ctx;

	if (k_factor & 0x40)
		k_factor -= 0x80;
	op->address_mode = M68K_AM_IMMEDIATE;
	op->type = M68K_OP_IMM;
	op->imm = (uint64_t)(int64_t)k_factor;
	return true;
}

static bool decode_fpreg_pair(m68k_disasm_ctx *ctx, cs_m68k_op *op, uint32_t r0,
			      uint32_t r1)
{
	(void)ctx;
	op->address_mode = M68K_AM_NONE;
	op->type = M68K_OP_REG_PAIR;
	op->reg_pair.reg_0 = M68K_REG_FP0 + (r0 & 7u);
	op->reg_pair.reg_1 = M68K_REG_FP0 + (r1 & 7u);
	return true;
}

static void post_fpu_unary_collapse(m68k_disasm_ctx *ctx, cs_m68k *ext,
				    uint32_t src, uint32_t dst)
{
	if (src == dst) {
		ctx->op_access = M68K_ACC_RW;
		ext->op_count = 1;
		ext->operands[0].reg = M68K_REG_FP0 + (dst & 7u);
	}
}

static void post_fpu_ext_size(m68k_disasm_ctx *ctx, cs_m68k *ext)
{
	(void)ctx;
	ext->op_size.type = M68K_SIZE_TYPE_FPU;
	ext->op_size.fpu_size = M68K_FPU_SIZE_EXTENDED;
}

/* Generated body: tables, dispatch nodes, deduplicated shapes, root dispatcher */
#include "M68KGenDisassembler.inc"

/* ======================================================================== */
/* =========================== REGISTER ACCESS ============================ */
/* ======================================================================== */

#ifndef CAPSTONE_DIET
static int exists_reg_list(const uint16_t *regs, uint8_t count, m68k_reg reg)
{
	uint8_t i;

	for (i = 0; i < count; ++i) {
		if (regs[i] == (uint16_t)reg)
			return 1;
	}
	return 0;
}

static void add_reg_to_rw_list(cs_detail *detail, m68k_reg reg,
			       unsigned int access)
{
	if (reg == M68K_REG_INVALID)
		return;

	if ((access & M68K_ACC_R) &&
	    detail->regs_read_count < ARR_SIZE(detail->regs_read) &&
	    !exists_reg_list(detail->regs_read, detail->regs_read_count, reg))
		detail->regs_read[detail->regs_read_count++] = (uint16_t)reg;
	if ((access & M68K_ACC_W) &&
	    detail->regs_write_count < ARR_SIZE(detail->regs_write) &&
	    !exists_reg_list(detail->regs_write, detail->regs_write_count, reg))
		detail->regs_write[detail->regs_write_count++] = (uint16_t)reg;
}

static inline void add_bitfield_reg(cs_detail *detail, uint8_t field)
{
	if (M68K_BF_IS_REG(field))
		add_reg_to_rw_list(detail, M68K_REG_D0 + M68K_BF_REG_NUM(field),
				   M68K_ACC_R);
}

static void update_am_reg_list(cs_detail *detail, const cs_m68k_op *op,
			       unsigned int access)
{
	switch (op->address_mode) {
	case M68K_AM_REG_DIRECT_ADDR:
	case M68K_AM_REG_DIRECT_DATA:
		add_reg_to_rw_list(detail, op->reg, access);
		break;
	case M68K_AM_REGI_ADDR:
	case M68K_AM_REGI_ADDR_DISP:
		add_reg_to_rw_list(detail, op->mem.base_reg, M68K_ACC_R);
		break;
	case M68K_AM_PCI_DISP:
		add_reg_to_rw_list(detail, M68K_REG_PC, M68K_ACC_R);
		break;
	case M68K_AM_AREGI_INDEX_8_BIT_DISP:
	case M68K_AM_AREGI_INDEX_BASE_DISP:
	case M68K_AM_MEMI_POST_INDEX:
	case M68K_AM_MEMI_PRE_INDEX:
	case M68K_AM_PCI_INDEX_8_BIT_DISP:
	case M68K_AM_PCI_INDEX_BASE_DISP:
	case M68K_AM_PC_MEMI_PRE_INDEX:
	case M68K_AM_PC_MEMI_POST_INDEX:
		add_reg_to_rw_list(detail, op->mem.index_reg, M68K_ACC_R);
		add_reg_to_rw_list(detail, op->mem.base_reg, M68K_ACC_R);
		break;
	default:
		break;
	}
}

static void append_reg_bits(uint16_t *regs, uint8_t *count,
			    unsigned int capacity, uint32_t bits)
{
	unsigned int n = *count;

	/* The addressing mode may already have contributed a register. */
	for (unsigned int i = 0; i < n; ++i) {
		unsigned int bit = regs[i] - M68K_REG_D0;
		if (bit <= M68K_REG_FP7 - M68K_REG_D0)
			bits &= ~(1u << bit);
	}
	while (bits && n < capacity) {
		regs[n++] =
			(uint16_t)(M68K_REG_D0 + CountTrailingZeros_32(bits));
		bits &= bits - 1u;
	}
	*count = (uint8_t)n;
}

static void update_reg_list_regbits(cs_detail *detail, const cs_m68k_op *op,
				    unsigned int access)
{
	if (access & M68K_ACC_R)
		append_reg_bits(detail->regs_read, &detail->regs_read_count,
				ARR_SIZE(detail->regs_read), op->register_bits);
	if (access & M68K_ACC_W)
		append_reg_bits(detail->regs_write, &detail->regs_write_count,
				ARR_SIZE(detail->regs_write),
				op->register_bits);
}

static void update_reg_pair(cs_detail *detail, const cs_m68k_op *op,
			    unsigned int access, unsigned int opcode)
{
	unsigned int first = access, second = access;

	switch (opcode) {
	case M68K_INS_MULS:
	case M68K_INS_MULU:
	case M68K_INS_DIVSL:
	case M68K_INS_DIVUL:
		/* Only the low register supplies the 32-bit input. */
		first = M68K_ACC_W;
		break;
	case M68K_INS_REMS:
	case M68K_INS_REMU:
		/* ColdFire writes the remainder but leaves the dividend intact. */
		first = M68K_ACC_W;
		second = M68K_ACC_R;
		break;
	}
	add_reg_to_rw_list(detail, op->reg_pair.reg_0, first);
	add_reg_to_rw_list(detail, op->reg_pair.reg_1, second);
}

static inline bool updates_base(m68k_address_mode mode)
{
	return mode == M68K_AM_REGI_ADDR_POST_INC ||
	       mode == M68K_AM_REGI_ADDR_PRE_DEC;
}

/* Register operands and unindexed An modes contribute at most one register
 * to each list. Auto-update reads and writes the base for either type. */
static inline bool single_reg_access(const cs_m68k_op *op, unsigned int access,
				     m68k_reg *read, m68k_reg *write)
{
	bool direct = op->type == M68K_OP_REG;
	if (op->mem.bitfield)
		return false;
	if (!direct && (op->address_mode < M68K_AM_REGI_ADDR ||
			op->address_mode > M68K_AM_REGI_ADDR_DISP))
		return false;

	m68k_reg reg = direct ? op->reg : op->mem.base_reg;
	if (updates_base(op->address_mode))
		access = M68K_ACC_RW;
	else if (!direct)
		access = M68K_ACC_R;
	*read = access & M68K_ACC_R ? reg : M68K_REG_INVALID;
	*write = access & M68K_ACC_W ? reg : M68K_REG_INVALID;
	return true;
}

static inline uint8_t store_reg_pair(uint16_t *regs, m68k_reg first,
				     m68k_reg second)
{
	/* If the first operand is absent from this list, the second takes
	 * slot zero. Leave duplicate and unused slots clear. */
	unsigned int count = first != M68K_REG_INVALID;
	regs[0] = (uint16_t)first;
	regs[count] = first != second ? (uint16_t)second : M68K_REG_INVALID;
	return (uint8_t)(count +
			 (second != M68K_REG_INVALID && second != first));
}

static void add_operand_regs(cs_detail *detail, const m68k_disasm_ctx *ctx)
{
	const cs_m68k_op *ops = ctx->detail->operands;
	unsigned int accesses = ctx->op_access;
	unsigned int first = accesses & 3u;
	unsigned int second = (accesses >> 2) & 3u;
	m68k_reg r0, w0, r1, w1;
	if (ctx->detail->op_count == 2 && first && second &&
	    single_reg_access(&ops[0], first, &r0, &w0) &&
	    single_reg_access(&ops[1], second, &r1, &w1)) {
		detail->regs_read_count =
			store_reg_pair(detail->regs_read, r0, r1);
		detail->regs_write_count =
			store_reg_pair(detail->regs_write, w0, w1);
		return;
	}

	/* An always-true DBcc terminates before testing the counter. */
	if (ctx->inst->Opcode == M68K_INS_DBT ||
	    ctx->inst->Opcode == M68K_INS_FDBT ||
	    ctx->inst->Opcode == M68K_INS_FDBST)
		return;

	for (int i = 0; i < ctx->detail->op_count; ++i) {
		const cs_m68k_op *op = &ops[i];
		unsigned int access = (accesses >> (i * 2)) & 3u;

		if (!access)
			continue;

		if (updates_base(op->address_mode)) {
			m68k_reg base = op->type == M68K_OP_REG ?
						op->reg :
						op->mem.base_reg;
			add_reg_to_rw_list(detail, base, M68K_ACC_RW);
			continue;
		}

		switch ((int)op->type) {
		case M68K_OP_REG:
			add_reg_to_rw_list(detail, op->reg, access);
			break;
		case M68K_OP_MEM:
			update_am_reg_list(detail, op, access);
			break;
		case M68K_OP_REG_BITS:
			update_reg_list_regbits(detail, op, access);
			break;
		case M68K_OP_REG_PAIR:
			update_reg_pair(detail, op, access, ctx->inst->Opcode);
			break;
		}

		if (op->mem.bitfield) {
			add_bitfield_reg(detail, op->mem.offset);
			add_bitfield_reg(detail, op->mem.width);
		}
	}
}

static void build_regs_read_write_counts(cs_detail *detail,
					 const m68k_disasm_ctx *ctx)
{
	add_operand_regs(detail, ctx);

	switch (ctx->inst->Opcode) {
	case M68K_INS_BSR:
	case M68K_INS_CALLM:
	case M68K_INS_JSR:
	case M68K_INS_LINK:
	case M68K_INS_PEA:
	case M68K_INS_RTD:
	case M68K_INS_RTM:
	case M68K_INS_RTS:
		add_reg_to_rw_list(detail, M68K_REG_A7, M68K_ACC_RW);
		break;
	case M68K_INS_RTR:
		add_reg_to_rw_list(detail, M68K_REG_A7, M68K_ACC_RW);
		add_reg_to_rw_list(detail, M68K_REG_CCR, M68K_ACC_W);
		break;
	case M68K_INS_RTE:
		add_reg_to_rw_list(detail, M68K_REG_A7, M68K_ACC_RW);
		add_reg_to_rw_list(detail, M68K_REG_SR, M68K_ACC_W);
		break;
	case M68K_INS_STRLDSR:
		add_reg_to_rw_list(detail, M68K_REG_A7, M68K_ACC_RW);
		add_reg_to_rw_list(detail, M68K_REG_SR, M68K_ACC_RW);
		break;
	case M68K_INS_UNLK:
		/* An replaces SP before the pop. */
		add_reg_to_rw_list(detail, M68K_REG_A7, M68K_ACC_W);
		break;
	case M68K_INS_MAC:
	case M68K_INS_MSAC:
		if (!m68k_has_feature(ctx, CS_MODE_M68K_CF_EMAC))
			add_reg_to_rw_list(detail, M68K_REG_ACC, M68K_ACC_RW);
		break;
	}
}
#endif

/* ======================================================================== */
/* ================================= API ================================== */
/* ======================================================================== */

/* Operand-sized clears let the compiler inline stores even for the full
 * cs_detail prefix. The final partial block includes any trailing padding. */
static inline void clear_detail(void *dst, size_t len)
{
	uint8_t *p = dst;
	while (len >= sizeof(cs_m68k_op)) {
		memset(p, 0, sizeof(cs_m68k_op));
		p += sizeof(cs_m68k_op);
		len -= sizeof(cs_m68k_op);
	}
	memset(p, 0, len);
}

bool M68K_getInstruction(csh ud, const uint8_t *code, size_t code_len,
			 MCInst *instr, uint16_t *size, uint64_t address,
			 void *inst_info)
{
	(void)ud;
	(void)inst_info;

	if (code_len < 2) {
		*size = 0;
		return false;
	}

	cs_struct *handle = instr->csh;
	cs_detail *detail = instr->flat_insn && detail_is_set(instr) ?
				    get_detail(instr) :
				    NULL;
	cs_m68k *ext = detail ? &detail->m68k : (cs_m68k *)handle->printer_info;
	m68k_disasm_ctx ctx = {
		.stream = { .code = code,
			    .code_len = code_len,
			    .big_endian = M68K_STREAM_BIG_ENDIAN != 0 },
		.inst = instr,
		.detail = ext,
		.insn_detail = detail,
		.features = handle->mode & CS_MODE_M68K_FEATURE_MASK,
	};

	if (detail)
		clear_detail(detail, offsetof(cs_detail, m68k) + sizeof(*ext));
	else
		clear_detail(ext, sizeof(*ext));
	ext->op_size.type = M68K_SIZE_TYPE_CPU;

	if (!ctx.features)
		ctx.features = CS_MODE_M68K_000;

	instr->address = address;
	instr->flags = 0;
	instr->Opcode = M68K_INS_INVALID;
	m68k_gen_disassemble(&ctx);

	if (instr->Opcode == M68K_INS_INVALID || ctx.stream.pos == 0 ||
	    ctx.stream.pos > code_len) {
		*size = 0;
		return false;
	}

#ifndef CAPSTONE_DIET
	if (detail)
		build_regs_read_write_counts(detail, &ctx);
#endif
	*size = (uint16_t)ctx.stream.pos;
	return true;
}
