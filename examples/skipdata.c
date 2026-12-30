/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Handling embedded data inside code buffers with CS_OPT_SKIPDATA and
 * CS_OPT_SKIPDATA_SETUP (custom mnemonic + user callback).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/* x86-64: invalid 2-byte sequence followed by "mov eax, 1; ret" */
static const uint8_t MIXED_CODE[] = {
	0xff, 0xff, /* invalid data */
	0xb8, 0x01, 0x00, 0x00, 0x00, /* mov eax, 1 */
	0xc3, /* ret */
};

static size_t CAPSTONE_API skip_two_bytes(const uint8_t *code, size_t code_size,
					  size_t offset, void *user_data)
{
	(void)code;
	const size_t *step = (const size_t *)user_data;
	size_t remaining = code_size - offset;
	return remaining >= *step ? *step : remaining;
}

static int run_disasm(csh handle, const char *label)
{
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, MIXED_CODE, sizeof(MIXED_CODE), 0x1000,
				 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", label,
			cs_strerror(cs_errno(handle)));
		return 1;
	}
	printf("=== %s ===\n", label);
	for (size_t i = 0; i < count; i++) {
		/* In SKIPDATA mode, skipped data chunks have id == 0 and detail == NULL. */
		printf("  0x%" PRIx64 " (id=%u):\t%s\t%s\n", insn[i].address,
		       insn[i].id, insn[i].mnemonic, insn[i].op_str);
	}
	printf("\n");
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
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON) != CS_ERR_OK ||
	    run_disasm(handle, "Default SKIPDATA (.byte, 1 byte at a time)") !=
		    0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	size_t step = 2;
	cs_opt_skipdata setup = {
		.mnemonic = "dw",
		.callback = skip_two_bytes,
		.user_data = &step,
	};
	if (cs_option(handle, CS_OPT_SKIPDATA_SETUP, (uintptr_t)&setup) !=
		    CS_ERR_OK ||
	    run_disasm(handle, "Custom SKIPDATA (dw, 2-byte callback)") != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_close(&handle);
	return EXIT_SUCCESS;
}
