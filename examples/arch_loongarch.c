/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: LoongArch64 (new in v6).
 * Demonstrates cs_loongarch.format, REG/IMM/MEM operands, operand access,
 * and CS_OPT_SYNTAX_NO_DOLLAR.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_loongarch_detail(csh handle, const cs_insn *ins)
{
	const cs_loongarch *la = &ins->detail->loongarch;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    format=%u op_count=%u\n", (unsigned int)la->format,
	       la->op_count);

	for (uint8_t i = 0; i < la->op_count; i++) {
		const cs_loongarch_op *op = &la->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case LOONGARCH_OP_REG:
			printf("REG = %s", cs_reg_name(handle, op->reg));
			break;
		case LOONGARCH_OP_IMM:
			printf("IMM = 0x%" PRIx64, (uint64_t)op->imm);
			break;
		case LOONGARCH_OP_MEM:
			printf("MEM(base=%s",
			       op->mem.base != LOONGARCH_REG_INVALID ?
				       cs_reg_name(handle, op->mem.base) :
				       "none");
			if (op->mem.index != LOONGARCH_REG_INVALID)
				printf(" index=%s",
				       cs_reg_name(handle, op->mem.index));
			if (op->mem.disp != 0)
				printf(" disp=0x%" PRIx64,
				       (uint64_t)op->mem.disp);
			printf(")");
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		printf(" [access=0x%x]\n", op->access);
	}
}

int main(void)
{
	if (!cs_support(CS_ARCH_LOONGARCH) || cs_support(CS_SUPPORT_DIET)) {
		printf("LoongArch non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/* LoongArch64: beqz $a0, ...; addi.d $sp, $sp, -0x20; st.d $s1, $sp, 8; ldx.d $a0, $a1, $a2 */
	static const uint8_t la64[] = {
		0x80, 0x80, 0x00, 0x40, 0x63, 0x80, 0xff, 0x02,
		0x78, 0x20, 0xc0, 0x29, 0xa4, 0x18, 0x0c, 0x38,
	};

	csh handle = 0;
	if (cs_open(CS_ARCH_LOONGARCH, CS_MODE_LOONGARCH64, &handle) !=
	    CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	printf("=== LoongArch64 (default syntax) ===\n");
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, la64, sizeof(la64), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++)
		print_loongarch_detail(handle, &insn[i]);
	cs_free(insn, count);

	printf("\n=== LoongArch64 (CS_OPT_SYNTAX_NO_DOLLAR) ===\n");
	if (cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_NO_DOLLAR) !=
	    CS_ERR_OK) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	count = cs_disasm(handle, la64, sizeof(la64), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++) {
		printf("  0x%" PRIx64 ":\t%s\t%s\n", insn[i].address,
		       insn[i].mnemonic, insn[i].op_str);
	}
	cs_free(insn, count);

	cs_close(&handle);
	return EXIT_SUCCESS;
}
