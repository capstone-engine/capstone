/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: ARM32 and Thumb-2.
 * Highlights v6 changes: ARMCC_CondCodes (ARMCC_EQ == 0), post-index offsets
 * inside ARM_OP_MEM, positive mem.disp + op.subtracted, detail->writeback,
 * and separated ARM_OP_SYSREG operands.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_arm_detail(csh handle, const cs_insn *ins)
{
	const cs_arm *arm = &ins->detail->arm;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    ");
	if (arm->cc != ARMCC_Invalid) {
		if (arm->cc == ARMCC_EQ)
			printf("cc=ARMCC_EQ(0)");
		else if (arm->cc == ARMCC_AL)
			printf("cc=ARMCC_AL(%u)", (unsigned int)arm->cc);
		else
			printf("cc=%u", (unsigned int)arm->cc);
	} else {
		printf("cc=ARMCC_Invalid");
	}
	printf(" update_flags=%d writeback=%d post_index=%d op_count=%u\n",
	       arm->update_flags ? 1 : 0, ins->detail->writeback ? 1 : 0,
	       arm->post_index ? 1 : 0, arm->op_count);

	for (uint8_t i = 0; i < arm->op_count; i++) {
		const cs_arm_op *op = &arm->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case ARM_OP_REG:
			printf("REG = %s", cs_reg_name(handle, op->reg));
			break;
		case ARM_OP_IMM:
			printf("IMM = 0x%" PRIx64, (uint64_t)op->imm);
			break;
		case ARM_OP_MEM:
			printf("MEM(base=%s",
			       op->mem.base != ARM_REG_INVALID ?
				       cs_reg_name(handle, op->mem.base) :
				       "none");
			if (op->mem.index != ARM_REG_INVALID)
				printf(" index=%s",
				       cs_reg_name(handle, op->mem.index));
			if (op->mem.disp != 0)
				printf(" disp=0x%x",
				       (unsigned int)op->mem.disp);
			printf(")");
			break;
		case ARM_OP_SYSREG:
			printf("SYSREG(raw=0x%x sysm=0x%x)",
			       op->sysop.reg.raw_val, op->sysop.sysm);
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		if (op->subtracted)
			printf(" [subtracted]");
		if (op->shift.type != ARM_SFT_INVALID)
			printf(" [shift type=%u val=%u]", op->shift.type,
			       op->shift.value);
		printf("\n");
	}
}

static int run_mode(const char *label, cs_mode mode, const uint8_t *code,
		    size_t size)
{
	csh handle = 0;
	if (cs_open(CS_ARCH_ARM, mode, &handle) != CS_ERR_OK)
		return 1;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return 1;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, size, 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return 1;
	}
	printf("=== %s ===\n", label);
	for (size_t i = 0; i < count; i++)
		print_arm_detail(handle, &insn[i]);
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_ARM) || cs_support(CS_SUPPORT_DIET)) {
		printf("ARM non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/* ARM32: str lr, [sp, #-4]!; ldr r1, [r0], #-8; addeq r0, r1, r2; adds r0, r1, r2, lsl #2; movne r0, #0x2a; ldr r2, [r0, r1] */
	static const uint8_t arm32[] = {
		0x04, 0xe0, 0x2d, 0xe5, /* str lr, [sp, #-4]! */
		0x08, 0x10, 0x10, 0xe4, /* ldr r1, [r0], #-8 */
		0x02, 0x00, 0x81, 0x00, /* addeq r0, r1, r2 (ARMCC_EQ == 0) */
		0x02, 0x01, 0x91, 0xe0, /* adds r0, r1, r2, lsl #2 */
		0x2a, 0x00, 0xa0, 0x13, /* movne r0, #0x2a */
		0x01, 0x20, 0x90, 0xe7, /* ldr r2, [r0, r1] */
	};
	/* Thumb-2 M-class: mrs r0, msp; bx lr */
	static const uint8_t thumb_m[] = {
		0xef, 0xf3, 0x08, 0x80, /* mrs r0, msp */
		0x70, 0x47, /* bx lr */
	};

	if (run_mode("ARM32 (pre/post-index + shift)", CS_MODE_ARM, arm32,
		     sizeof(arm32)) != 0)
		return EXIT_FAILURE;
	if (run_mode("Thumb-2 Cortex-M (sysreg)",
		     CS_MODE_THUMB | CS_MODE_MCLASS, thumb_m,
		     sizeof(thumb_m)) != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
