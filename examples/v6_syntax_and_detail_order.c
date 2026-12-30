/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: New syntax, detail-order, and CPU-quirk options across architectures:
 *   - AArch64: CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM
 *   - ARM:     CS_OPT_SYNTAX_CS_REG_ALIAS
 *   - MIPS:    CS_OPT_SYNTAX_NO_DOLLAR, CS_OPT_SYNTAX_NOREGNAME
 *   - PPC:     CS_OPT_SYNTAX_PERCENT
 *   - x86-64:  CS_OPT_DETAIL_INTEL_ORDER / CS_OPT_DETAIL_ATT_ORDER,
 *              CS_MODE_X86_INTEL vs CS_MODE_X86_AMD (66-prefixed near Jcc)
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static int disasm_one(const char *label, cs_arch arch, cs_mode mode,
		      cs_opt_value syntax, const uint8_t *code, size_t size)
{
	csh handle = 0;
	cs_err err = cs_open(arch, mode, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open(%s) failed: %s\n", label,
			cs_strerror(err));
		return 1;
	}
	if (syntax != 0) {
		err = cs_option(handle, CS_OPT_SYNTAX, syntax);
		if (err != CS_ERR_OK) {
			fprintf(stderr, "cs_option(%s) failed: %s\n", label,
				cs_strerror(err));
			cs_close(&handle);
			return 1;
		}
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, size, 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return 1;
	}
	printf("  %-44s -> %s %s (size=%u)\n", label, insn[0].mnemonic,
	       insn[0].op_str, insn[0].size);

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

static int demo_x86_detail_order_case(const char *label, cs_opt_value syntax,
				      cs_opt_value detail_order)
{
	/* x86-64: mov rax, rbx */
	static const uint8_t code[] = { 0x48, 0x89, 0xd8 };
	csh handle = 0;
	cs_err err = cs_open(CS_ARCH_X86, CS_MODE_64, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open(%s) failed: %s\n", label,
			cs_strerror(err));
		return 1;
	}

	if (cs_option(handle, CS_OPT_SYNTAX, syntax) != CS_ERR_OK ||
	    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON | detail_order) !=
		    CS_ERR_OK) {
		fprintf(stderr, "cs_option(%s) failed\n", label);
		cs_close(&handle);
		return 1;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 0, &insn);
	if (count == 0 || !insn[0].detail) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		cs_free(insn, count);
		cs_close(&handle);
		return 1;
	}

	const cs_x86 *x86 = &insn[0].detail->x86;
	printf("=== %s ===\n", label);
	printf("  asm: %s %s\n", insn[0].mnemonic, insn[0].op_str);
	printf("  detail operands:");
	for (uint8_t i = 0; i < x86->op_count; i++) {
		printf(" [%u]=%s", i,
		       cs_reg_name(handle, x86->operands[i].reg));
	}
	printf("\n\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (cs_support(CS_ARCH_AARCH64)) {
		/* Shifted MOVN w4, #0x17, lsl #16 (default prints as mov alias) */
		static const uint8_t code[] = { 0xe4, 0x02, 0xa0, 0x12 };
		printf("=== AArch64 CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM ===\n");
		if (disasm_one("default", CS_ARCH_AARCH64,
			       CS_MODE_LITTLE_ENDIAN, 0, code,
			       sizeof(code)) != 0 ||
		    disasm_one("CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM",
			       CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN,
			       CS_OPT_SYNTAX_AARCH64_EXPLICIT_WIDE_IMM, code,
			       sizeof(code)) != 0)
			return EXIT_FAILURE;
		printf("\n");
	}

	if (cs_support(CS_ARCH_ARM)) {
		/* strls r1, [r0, -r12] (with CS_REG_ALIAS: r12 -> ip) */
		static const uint8_t code[] = { 0x0c, 0x10, 0x00, 0x97 };
		printf("=== ARM CS_OPT_SYNTAX_CS_REG_ALIAS ===\n");
		if (disasm_one("default (LLVM register names)", CS_ARCH_ARM,
			       CS_MODE_ARM, 0, code, sizeof(code)) != 0 ||
		    disasm_one("CS_OPT_SYNTAX_CS_REG_ALIAS", CS_ARCH_ARM,
			       CS_MODE_ARM, CS_OPT_SYNTAX_CS_REG_ALIAS, code,
			       sizeof(code)) != 0)
			return EXIT_FAILURE;
		printf("\n");
	}

	if (cs_support(CS_ARCH_MIPS)) {
		/* addiu $v0, $zero, 0xc */
		static const uint8_t code[] = { 0x24, 0x02, 0x00, 0x0c };
		printf("=== MIPS CS_OPT_SYNTAX_NO_DOLLAR & NOREGNAME ===\n");
		if (disasm_one("default", CS_ARCH_MIPS,
			       CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN, 0, code,
			       sizeof(code)) != 0 ||
		    disasm_one("CS_OPT_SYNTAX_NO_DOLLAR", CS_ARCH_MIPS,
			       CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN,
			       CS_OPT_SYNTAX_NO_DOLLAR, code,
			       sizeof(code)) != 0 ||
		    disasm_one("CS_OPT_SYNTAX_NOREGNAME", CS_ARCH_MIPS,
			       CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN,
			       CS_OPT_SYNTAX_NOREGNAME, code,
			       sizeof(code)) != 0)
			return EXIT_FAILURE;
		printf("\n");
	}

	if (cs_support(CS_ARCH_PPC)) {
		/* stwu r24, 0x100c(0) -> stwu %r24, 0x100c(0) */
		static const uint8_t code[] = { 0x0c, 0x10, 0x00, 0x97 };
		printf("=== PPC CS_OPT_SYNTAX_PERCENT ===\n");
		if (disasm_one("default", CS_ARCH_PPC,
			       CS_MODE_32 | CS_MODE_LITTLE_ENDIAN, 0, code,
			       sizeof(code)) != 0 ||
		    disasm_one("CS_OPT_SYNTAX_PERCENT", CS_ARCH_PPC,
			       CS_MODE_32 | CS_MODE_LITTLE_ENDIAN,
			       CS_OPT_SYNTAX_PERCENT, code, sizeof(code)) != 0)
			return EXIT_FAILURE;
		printf("\n");
	}

	if (cs_support(CS_ARCH_X86)) {
		if (!cs_support(CS_SUPPORT_DIET)) {
			if (demo_x86_detail_order_case(
				    "x86-64 AT&T syntax + CS_OPT_DETAIL_INTEL_ORDER",
				    CS_OPT_SYNTAX_ATT,
				    CS_OPT_DETAIL_INTEL_ORDER) != 0 ||
			    demo_x86_detail_order_case(
				    "x86-64 Intel syntax + CS_OPT_DETAIL_ATT_ORDER",
				    CS_OPT_SYNTAX_INTEL,
				    CS_OPT_DETAIL_ATT_ORDER) != 0)
				return EXIT_FAILURE;
		}

		/* 66-prefixed near Jcc in 64-bit mode: Intel ignores 66, AMD honors it */
		static const uint8_t jcc[] = { 0x66, 0x0f, 0x80, 0xce,
					       0xfa, 0xa5, 0xd8 };
		printf("=== x86-64 CS_MODE_X86_INTEL vs CS_MODE_X86_AMD ===\n");
		if (disasm_one("CS_MODE_64 | CS_MODE_X86_INTEL", CS_ARCH_X86,
			       CS_MODE_64 | CS_MODE_X86_INTEL, 0, jcc,
			       sizeof(jcc)) != 0 ||
		    disasm_one("CS_MODE_64 | CS_MODE_X86_AMD", CS_ARCH_X86,
			       CS_MODE_64 | CS_MODE_X86_AMD, 0, jcc,
			       sizeof(jcc)) != 0)
			return EXIT_FAILURE;
		printf("\n");
	}

	return EXIT_SUCCESS;
}
