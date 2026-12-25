/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: Instruction aliases vs real instructions.
 * Demonstrates is_alias, alias_id, usesAliasDetails, cs_insn_name() for both
 * real and alias IDs, and CS_OPT_DETAIL_REAL | CS_OPT_ON vs default alias details.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/* PPC64 BE: rotldi r10, r20, 4 (alias of rldicl r10, r20, 4, 0) */
static const uint8_t PPC_ALIAS_CODE[] = { 0x7a, 0x8a, 0x20, 0x00 };

/* AArch64: mov x0, x1 (alias of orr x0, xzr, x1) */
static const uint8_t AARCH64_ALIAS_CODE[] = { 0xe0, 0x03, 0x01, 0xaa };

static int inspect_alias(const char *label, cs_arch arch, cs_mode mode,
			 const uint8_t *code, size_t size,
			 cs_opt_value detail_opt)
{
	if (!cs_support(arch))
		return 0;

	csh handle = 0;
	cs_err err = cs_open(arch, mode, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open(%s) failed: %s\n", label,
			cs_strerror(err));
		return 1;
	}

	err = cs_option(handle, CS_OPT_DETAIL, detail_opt);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_option(%s) failed: %s\n", label,
			cs_strerror(err));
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
	for (size_t i = 0; i < count; i++) {
		const cs_insn *ins = &insn[i];
		printf("  asm: %s %s\n", ins->mnemonic, ins->op_str);
		printf("  real id: %u (%s)\n", ins->id,
		       cs_insn_name(handle, ins->id));
		printf("  is_alias: %s", ins->is_alias ? "true" : "false");
		if (ins->is_alias) {
			printf(" -> alias_id: %" PRIu64 " (%s)", ins->alias_id,
			       cs_insn_name(handle,
					    (unsigned int)ins->alias_id));
		}
		printf("\n  usesAliasDetails: %s\n",
		       ins->usesAliasDetails ? "true" : "false");

		if (ins->detail) {
			if (arch == CS_ARCH_PPC) {
				printf("  ppc.op_count: %u\n",
				       ins->detail->ppc.op_count);
			} else if (arch == CS_ARCH_AARCH64) {
				printf("  aarch64.op_count: %u\n",
				       ins->detail->aarch64.op_count);
			}
		}
	}
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (cs_support(CS_SUPPORT_DIET)) {
		printf("Non-diet build required for instruction names/details.\n");
		return EXIT_SUCCESS;
	}

	if (inspect_alias("PPC64 default (alias details)", CS_ARCH_PPC,
			  CS_MODE_64 | CS_MODE_BIG_ENDIAN, PPC_ALIAS_CODE,
			  sizeof(PPC_ALIAS_CODE), CS_OPT_ON) != 0)
		return EXIT_FAILURE;
	if (inspect_alias("PPC64 CS_OPT_DETAIL_REAL | CS_OPT_ON (real details)",
			  CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN,
			  PPC_ALIAS_CODE, sizeof(PPC_ALIAS_CODE),
			  CS_OPT_DETAIL_REAL | CS_OPT_ON) != 0)
		return EXIT_FAILURE;

	if (inspect_alias("AArch64 default (alias details)", CS_ARCH_AARCH64,
			  CS_MODE_LITTLE_ENDIAN, AARCH64_ALIAS_CODE,
			  sizeof(AARCH64_ALIAS_CODE), CS_OPT_ON) != 0)
		return EXIT_FAILURE;
	if (inspect_alias(
		    "AArch64 CS_OPT_DETAIL_REAL | CS_OPT_ON (real details)",
		    CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, AARCH64_ALIAS_CODE,
		    sizeof(AARCH64_ALIAS_CODE),
		    CS_OPT_DETAIL_REAL | CS_OPT_ON) != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
