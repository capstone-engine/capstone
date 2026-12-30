/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: AArch64 (renamed from ARM64 in v6).
 * Demonstrates 64-bit mem.disp, post-index/writeback, SME matrix operands,
 * predicate operands, and explicit wide-immediate syntax.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_aarch64_detail(csh handle, const cs_insn *ins)
{
	const cs_aarch64 *a64 = &ins->detail->aarch64;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    writeback=%d post_index=%d update_flags=%d op_count=%u\n",
	       ins->detail->writeback ? 1 : 0, a64->post_index ? 1 : 0,
	       a64->update_flags ? 1 : 0, a64->op_count);

	for (uint8_t i = 0; i < a64->op_count; i++) {
		const cs_aarch64_op *op = &a64->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case AARCH64_OP_REG:
			printf("REG = %s%s", cs_reg_name(handle, op->reg),
			       op->is_vreg ? " (vreg)" : "");
			break;
		case AARCH64_OP_IMM:
			printf("IMM = 0x%" PRIx64, (uint64_t)op->imm);
			break;
		case AARCH64_OP_MEM:
			printf("MEM(base=%s",
			       op->mem.base != AARCH64_REG_INVALID ?
				       cs_reg_name(handle, op->mem.base) :
				       "none");
			if (op->mem.index != AARCH64_REG_INVALID)
				printf(" index=%s",
				       cs_reg_name(handle, op->mem.index));
			if (op->mem.disp != 0)
				printf(" disp=0x%" PRIx64,
				       (uint64_t)op->mem.disp);
			printf(")");
			break;
		case AARCH64_OP_SME:
			printf("SME(type=%d tile=%s slice_reg=%s vertical=%d)",
			       op->sme.type,
			       op->sme.tile != AARCH64_REG_INVALID ?
				       cs_reg_name(handle, op->sme.tile) :
				       "none",
			       op->sme.slice_reg != AARCH64_REG_INVALID ?
				       cs_reg_name(handle, op->sme.slice_reg) :
				       "none",
			       op->sme.is_vertical ? 1 : 0);
			break;
		case AARCH64_OP_PRED:
			printf("PRED(reg=%s)",
			       op->pred.reg != AARCH64_REG_INVALID ?
				       cs_reg_name(handle, op->pred.reg) :
				       "none");
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		if (op->shift.type != AARCH64_SFT_INVALID)
			printf(" [shift=%u val=%u]", op->shift.type,
			       op->shift.value);
		printf("\n");
	}
}

int main(void)
{
	if (!cs_support(CS_ARCH_AARCH64) || cs_support(CS_SUPPORT_DIET)) {
		printf("AArch64 non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/*
	 * stp  x29, x30, [sp, #-16]!         (pre-index writeback)
	 * ldr  w1, [sp], #16                 (post-index writeback)
	 * ld1w {za0h.s[w12, 0]}, p2/z, [x6]  (SME tile load)
	 * movn w4, #0x17, lsl #16            (shifted wide immediate)
	 */
	static const uint8_t code[] = {
		0xfd, 0x7b, 0xbf, 0xa9, 0xe1, 0x07, 0x41, 0xb8,
		0xc0, 0x08, 0x9f, 0xe0, 0xe4, 0x02, 0xa0, 0x12,
	};

	csh handle = 0;
	if (cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &handle) !=
	    CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK ||
	    cs_option(handle, CS_OPT_SYNTAX,
		      CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM) != CS_ERR_OK) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++)
		print_aarch64_detail(handle, &insn[i]);

	cs_free(insn, count);
	cs_close(&handle);
	return EXIT_SUCCESS;
}
