/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Overriding and resetting instruction mnemonics at runtime via CS_OPT_MNEMONIC.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/* x86-32: jne 0x1010 */
static const uint8_t X86_CODE[] = { 0x75, 0x0e };

static int show(csh handle, const char *label)
{
	cs_insn *insn = NULL;
	size_t count =
		cs_disasm(handle, X86_CODE, sizeof(X86_CODE), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		return 1;
	}
	printf("%s:\n", label);
	for (size_t i = 0; i < count; i++) {
		printf("  0x%" PRIx64 ":\t%s\t%s\n", insn[i].address,
		       insn[i].mnemonic, insn[i].op_str);
	}
	cs_free(insn, count);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_X86)) {
		printf("X86 support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	if (cs_open(CS_ARCH_X86, CS_MODE_32, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	if (show(handle, "Default mnemonic") != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_opt_mnem custom = { .id = X86_INS_JNE, .mnemonic = "jnz" };
	if (cs_option(handle, CS_OPT_MNEMONIC, (uintptr_t)&custom) !=
		    CS_ERR_OK ||
	    show(handle, "Customized X86_INS_JNE -> jnz") != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	/* Pass NULL to restore the default mnemonic. */
	cs_opt_mnem reset = { .id = X86_INS_JNE, .mnemonic = NULL };
	if (cs_option(handle, CS_OPT_MNEMONIC, (uintptr_t)&reset) !=
		    CS_ERR_OK ||
	    show(handle, "Reset to default") != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_close(&handle);
	return EXIT_SUCCESS;
}
