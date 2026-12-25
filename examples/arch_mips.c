/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: MIPS (MIPS32R5, MIPS64 + PTR64, microMIPS32R3,
 * operand access, is_unsigned/uimm, is_reglist, and NO_DOLLAR syntax).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_mips_detail(csh handle, const cs_insn *ins)
{
	const cs_mips *mips = &ins->detail->mips;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	for (uint8_t i = 0; i < mips->op_count; i++) {
		const cs_mips_op *op = &mips->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case MIPS_OP_REG:
			printf("REG = %s (id=%u, reglist=%d)",
			       cs_reg_name(handle, op->reg),
			       (unsigned int)op->reg, op->is_reglist ? 1 : 0);
			break;
		case MIPS_OP_IMM:
			if (op->is_unsigned)
				printf("UIMM = 0x%" PRIx64, op->uimm);
			else
				printf("IMM = %" PRId64, op->imm);
			break;
		case MIPS_OP_MEM:
			printf("MEM(base=%s disp=0x%" PRIx64 ")",
			       cs_reg_name(handle, op->mem.base),
			       (uint64_t)op->mem.disp);
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		printf(" [access=0x%x]\n", op->access);
	}
}

static int run_mode(const char *label, cs_mode mode, cs_opt_value syntax,
		    const uint8_t *code, size_t size)
{
	csh handle = 0;
	if (cs_open(CS_ARCH_MIPS, mode, &handle) != CS_ERR_OK)
		return 1;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return 1;
	}
	if (syntax != 0 &&
	    cs_option(handle, CS_OPT_SYNTAX, syntax) != CS_ERR_OK) {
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
		print_mips_detail(handle, &insn[i]);
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_MIPS) || cs_support(CS_SUPPORT_DIET)) {
		printf("MIPS non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/* MIPS32R5 BE: jal 0x40025c; nop; addiu $v0, $zero, 0xc; lw $v0, 0($sp) */
	static const uint8_t mips32_be[] = {
		0x0c, 0x10, 0x00, 0x97, 0x00, 0x00, 0x00, 0x00,
		0x24, 0x02, 0x00, 0x0c, 0x8f, 0xa2, 0x00, 0x00,
	};
	/* MIPS64 BE (PTR64 selects 64-bit pointer regs): jalr $t4; jr $ra; addiu $v0, $zero, 0xc */
	static const uint8_t mips64_ptr64_be[] = {
		0x01, 0x80, 0xf8, 0x09, 0x03, 0xe0,
		0x00, 0x08, 0x24, 0x02, 0x00, 0x0c,
	};
	/* microMIPS32R3 BE: lwm32 reglist */
	static const uint8_t micromips_be[] = { 0x21, 0x3f, 0x5c, 0x6d };

	if (run_mode("MIPS32R5 big-endian (default syntax)",
		     CS_MODE_MIPS32R5 | CS_MODE_BIG_ENDIAN, 0, mips32_be,
		     sizeof(mips32_be)) != 0)
		return EXIT_FAILURE;

	if (run_mode("MIPS64 big-endian + PTR64 + NO_DOLLAR",
		     CS_MODE_MIPS64R5 | CS_MODE_BIG_ENDIAN | CS_MODE_MIPS_PTR64,
		     CS_OPT_SYNTAX_NO_DOLLAR, mips64_ptr64_be,
		     sizeof(mips64_ptr64_be)) != 0)
		return EXIT_FAILURE;

	if (run_mode("microMIPS32R3 big-endian (reglist)",
		     CS_MODE_MICRO32R3 | CS_MODE_BIG_ENDIAN, 0, micromips_be,
		     sizeof(micromips_be)) != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
