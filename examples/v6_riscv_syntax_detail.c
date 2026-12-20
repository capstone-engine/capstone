/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: Independent RISC-V syntax & detail selection across
 * REAL, UNCOMPRESSED_REAL, and ALIAS forms.
 *
 * CS_OPT_SYNTAX_{REAL,UNCOMPRESSED_REAL,ALIAS} controls printed text.
 * CS_OPT_DETAIL_{REAL,UNCOMPRESSED_REAL,ALIAS} controls cs_detail operands.
 * They can be mixed freely (e.g. compressed text + uncompressed details).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/*
 * RV32C compressed instructions:
 *   0x2e, 0x85 -> c.mv a0, a1            (uncompressed: addi a0, a1, 0; alias: mv a0, a1)
 *   0x01, 0x00 -> c.nop                  (uncompressed: addi zero, zero, 0; alias: nop)
 *   0xe0, 0x1f -> c.addi4spn s0, sp, 0x3fc (uncompressed: addi s0, sp, 0x3fc)
 */
static const uint8_t RV32C_CODE[] = {
	0x2e, 0x85, /* c.mv a0, a1 */
	0x01, 0x00, /* c.nop */
	0xe0, 0x1f, /* c.addi4spn s0, sp, 0x3fc */
};

static int show_combo(const char *label, cs_opt_value syntax_opt,
		      cs_opt_value detail_opt)
{
	csh handle = 0;
	cs_err err = cs_open(CS_ARCH_RISCV, CS_MODE_RISCV32 | CS_MODE_RISCV_C,
			     &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open(%s) failed: %s\n", label,
			cs_strerror(err));
		return 1;
	}

	if (cs_option(handle, CS_OPT_SYNTAX, syntax_opt) != CS_ERR_OK ||
	    cs_option(handle, CS_OPT_DETAIL, detail_opt | CS_OPT_ON) !=
		    CS_ERR_OK) {
		fprintf(stderr, "cs_option(%s) failed\n", label);
		cs_close(&handle);
		return 1;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, RV32C_CODE, sizeof(RV32C_CODE), 0x1000,
				 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return 1;
	}

	printf("=== %s ===\n", label);
	for (size_t i = 0; i < count; i++) {
		const cs_insn *ins = &insn[i];
		const cs_riscv *rv = &ins->detail->riscv;
		char asm_buf[192];
		if (ins->op_str[0] != '\0')
			snprintf(asm_buf, sizeof(asm_buf), "%s %s",
				 ins->mnemonic, ins->op_str);
		else
			snprintf(asm_buf, sizeof(asm_buf), "%s", ins->mnemonic);

		printf("  0x%" PRIx64 ": %-24s | id=%-14s is_alias=%d ops=[",
		       ins->address, asm_buf, cs_insn_name(handle, ins->id),
		       ins->is_alias ? 1 : 0);
		for (uint8_t j = 0; j < rv->op_count; j++) {
			const cs_riscv_op *op = &rv->operands[j];
			if (j > 0)
				printf(", ");
			if (op->type == RISCV_OP_REG)
				printf("%s", cs_reg_name(handle, op->reg));
			else if (op->type == RISCV_OP_IMM)
				printf("0x%" PRIx64, (uint64_t)op->imm);
			else
				printf("op%u", j);
		}
		printf("]\n");
	}
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_RISCV) || cs_support(CS_SUPPORT_DIET)) {
		printf("RISC-V non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	if (show_combo("Default: SYNTAX_ALIAS + DETAIL_ALIAS",
		       CS_OPT_SYNTAX_ALIAS, CS_OPT_DETAIL_ALIAS) != 0)
		return EXIT_FAILURE;
	if (show_combo("SYNTAX_REAL + DETAIL_REAL (compressed as-is)",
		       CS_OPT_SYNTAX_REAL, CS_OPT_DETAIL_REAL) != 0)
		return EXIT_FAILURE;
	if (show_combo("SYNTAX_UNCOMPRESSED_REAL + DETAIL_UNCOMPRESSED_REAL",
		       CS_OPT_SYNTAX_UNCOMPRESSED_REAL,
		       CS_OPT_DETAIL_UNCOMPRESSED_REAL) != 0)
		return EXIT_FAILURE;
	if (show_combo("Mixed: SYNTAX_REAL + DETAIL_UNCOMPRESSED_REAL",
		       CS_OPT_SYNTAX_REAL,
		       CS_OPT_DETAIL_UNCOMPRESSED_REAL) != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
