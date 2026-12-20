/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Streaming disassembly with cs_malloc() + cs_disasm_iter(), plus runtime
 * mode switching via CS_OPT_MODE (ARM <-> Thumb).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static const uint8_t ARM_CODE[] = { 0x04, 0xe0, 0x2d, 0xe5,
				    0x00, 0x00, 0xa0, 0xe3 };
static const uint8_t THUMB_CODE[] = { 0x70, 0x47, 0xeb, 0x46,
				      0x83, 0xb0, 0xc9, 0x68 };

static int iterate_stream(csh handle, const char *label, const uint8_t *code,
			  size_t size, uint64_t address)
{
	cs_insn *insn = cs_malloc(handle);
	if (!insn) {
		fprintf(stderr, "cs_malloc failed\n");
		return 1;
	}

	printf("=== %s ===\n", label);
	while (cs_disasm_iter(handle, &code, &size, &address, insn)) {
		printf("  0x%" PRIx64 " (%u bytes):\t%s\t%s\n", insn->address,
		       insn->size, insn->mnemonic, insn->op_str);
	}
	printf("  remaining bytes: %zu, next address: 0x%" PRIx64 "\n\n", size,
	       address);

	cs_free(insn, 1);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_ARM)) {
		printf("ARM support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	cs_err err = cs_open(CS_ARCH_ARM, CS_MODE_ARM, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open failed: %s\n", cs_strerror(err));
		return EXIT_FAILURE;
	}

	if (iterate_stream(handle, "ARM32 mode", ARM_CODE, sizeof(ARM_CODE),
			   0x1000) != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	/* Switch the existing handle to Thumb mode at runtime. */
	err = cs_option(handle, CS_OPT_MODE, CS_MODE_THUMB);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_option(CS_OPT_MODE) failed: %s\n",
			cs_strerror(err));
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	if (iterate_stream(handle, "Thumb mode (runtime switch)", THUMB_CODE,
			   sizeof(THUMB_CODE), 0x2000) != 0) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_close(&handle);
	return EXIT_SUCCESS;
}
