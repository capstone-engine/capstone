/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: Xtensa LITBASE configuration via CS_OPT_LITBASE.
 * When bit 0 of LITBASE is set, L32R computes its literal address relative
 * to (LITBASE & ~0xfff) instead of PC.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/* Two Xtensa L32R instructions */
static const uint8_t XTENSA_L32R[] = { 0x11, 0x00, 0x00, 0x11, 0xff, 0xff };

static int disasm_l32r(csh handle, const char *label)
{
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, XTENSA_L32R, sizeof(XTENSA_L32R),
				 0x100000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		return 1;
	}
	printf("=== %s ===\n", label);
	for (size_t i = 0; i < count; i++) {
		printf("  0x%" PRIx64 ":\t%s\t%s\n", insn[i].address,
		       insn[i].mnemonic, insn[i].op_str);
	}
	printf("\n");
	cs_free(insn, count);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_XTENSA)) {
		printf("Xtensa support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	if (cs_open(CS_ARCH_XTENSA, CS_MODE_XTENSA_ESP32, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	if (disasm_l32r(handle, "Default LITBASE = 0 (PC-relative L32R)") !=
	    0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	if (cs_option(handle, CS_OPT_LITBASE, (uintptr_t)0xfffff001U) !=
		    CS_ERR_OK ||
	    disasm_l32r(handle,
			"Custom LITBASE = 0xfffff001 (LITBASE-relative)") !=
		    0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	if (cs_option(handle, CS_OPT_LITBASE, 0) != CS_ERR_OK ||
	    disasm_l32r(handle, "Reset LITBASE = 0") != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_close(&handle);
	return EXIT_SUCCESS;
}
