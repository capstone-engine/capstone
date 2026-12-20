/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: RISC-V (RV32 / RV64 with compressed, atomic, and FP
 * extensions). Highlights v6 features: CS_MODE_RISCV_* flags, RISCV_OP_CSR,
 * cs_riscv.rounding_mode, operand access, and cs_regs_access().
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_riscv_detail(csh handle, const cs_insn *ins)
{
	const cs_riscv *rv = &ins->detail->riscv;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	if (rv->rounding_mode != RISCV_RM_INVALID)
		printf("    rounding_mode=%u\n",
		       (unsigned int)rv->rounding_mode);

	for (uint8_t i = 0; i < rv->op_count; i++) {
		const cs_riscv_op *op = &rv->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case RISCV_OP_REG:
			printf("REG = %s", cs_reg_name(handle, op->reg));
			break;
		case RISCV_OP_IMM:
			printf("IMM = 0x%" PRIx64, (uint64_t)op->imm);
			break;
		case RISCV_OP_MEM:
			printf("MEM(base=%s disp=0x%" PRIx64 ")",
			       cs_reg_name(handle, op->mem.base),
			       (uint64_t)op->mem.disp);
			break;
		case RISCV_OP_CSR:
			printf("CSR = 0x%x", (unsigned int)op->csr);
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		printf(" [access=0x%x]\n", op->access);
	}

	cs_regs regs_read, regs_write;
	uint8_t r_cnt = 0, w_cnt = 0;
	if (cs_regs_access(handle, ins, regs_read, &r_cnt, regs_write,
			   &w_cnt) == CS_ERR_OK) {
		if (r_cnt > 0) {
			printf("    regs_read:");
			for (uint8_t i = 0; i < r_cnt; i++)
				printf(" %s",
				       cs_reg_name(handle, regs_read[i]));
			printf("\n");
		}
		if (w_cnt > 0) {
			printf("    regs_write:");
			for (uint8_t i = 0; i < w_cnt; i++)
				printf(" %s",
				       cs_reg_name(handle, regs_write[i]));
			printf("\n");
		}
	}
}

int main(void)
{
	if (!cs_support(CS_ARCH_RISCV) || cs_support(CS_SUPPORT_DIET)) {
		printf("RISC-V non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/*
	 * RV32 + C + A + FD:
	 *   2e 85          -> mv a0, a1 (compressed)
	 *   13 05 15 00    -> addi a0, a0, 1        (immediate operand)
	 *   73 15 04 c0    -> csrrw a0, cycle, s0   (CSR operand)
	 *   53 72 73 00    -> fadd.s ft4, ft6, ft7  (FP + rounding_mode)
	 *   03 25 81 00    -> lw a0, 8(sp)          (memory operand)
	 */
	static const uint8_t code[] = {
		0x2e, 0x85, 0x13, 0x05, 0x15, 0x00, 0x73, 0x15, 0x04,
		0xc0, 0x53, 0x72, 0x73, 0x00, 0x03, 0x25, 0x81, 0x00,
	};

	cs_mode mode = CS_MODE_RISCV32 | CS_MODE_RISCV_C | CS_MODE_RISCV_A |
		       CS_MODE_RISCV_FD;
	csh handle = 0;
	if (cs_open(CS_ARCH_RISCV, mode, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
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
		print_riscv_detail(handle, &insn[i]);

	cs_free(insn, count);
	cs_close(&handle);
	return EXIT_SUCCESS;
}
