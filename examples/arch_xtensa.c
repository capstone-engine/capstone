/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: Xtensa (new in v6: ESP32).
 * Demonstrates cs_xtensa.format, REG/IMM/MEM/L32R operands, and operand access.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_xtensa_detail(csh handle, const cs_insn *ins)
{
	const cs_xtensa *xt = &ins->detail->xtensa;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    format=%u op_count=%u\n", (unsigned int)xt->format,
	       xt->op_count);

	for (uint8_t i = 0; i < xt->op_count; i++) {
		const cs_xtensa_op *op = &xt->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case XTENSA_OP_REG:
			printf("REG = %s", cs_reg_name(handle, op->reg));
			break;
		case XTENSA_OP_IMM:
			printf("IMM = 0x%" PRIx32, (uint32_t)op->imm);
			break;
		case XTENSA_OP_MEM:
			printf("MEM(base=%s disp=0x%" PRIx32 ")",
			       cs_reg_name(handle, op->mem.base),
			       (uint32_t)op->mem.disp);
			break;
		case XTENSA_OP_L32R:
			printf("L32R = 0x%" PRIx32, (uint32_t)op->imm);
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
	if (!cs_support(CS_ARCH_XTENSA) || cs_support(CS_SUPPORT_DIET)) {
		printf("Xtensa non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/*
	 * Xtensa ESP32:
	 *   60 51 60 -> abs a5, a6      (24-bit RRR)
	 *   1a 23    -> add.n a2, a3, a1 (16-bit RRRN)
	 *   18 23    -> l32i.n a1, a3, 8 (16-bit MEM)
	 *   12 af ff -> movi a1, -1     (24-bit RRI8)
	 *   11 ff ff -> l32r a1, ...    (24-bit L32R)
	 */
	static const uint8_t code[] = {
		0x60, 0x51, 0x60, 0x1a, 0x23, 0x18, 0x23,
		0x12, 0xaf, 0xff, 0x11, 0xff, 0xff,
	};

	csh handle = 0;
	if (cs_open(CS_ARCH_XTENSA, CS_MODE_XTENSA_ESP32, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_insn *insn = NULL;
	size_t count =
		cs_disasm(handle, code, sizeof(code), 0x100000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++)
		print_xtensa_detail(handle, &insn[i]);

	cs_free(insn, count);
	cs_close(&handle);
	return EXIT_SUCCESS;
}
