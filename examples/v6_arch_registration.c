/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: On-demand architecture registration (CAPSTONE_USE_ARCH_REGISTRATION).
 *
 * When Capstone is built as a static library with
 * -DCAPSTONE_USE_ARCH_REGISTRATION=ON, no architectures are registered by
 * default. Calling only cs_arch_register_<arch>() for needed architectures
 * lets the linker dead-strip unused architecture backends.
 *
 * When CAPSTONE_USE_ARCH_REGISTRATION is OFF (default), the registration
 * functions are safe no-ops.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static const uint8_t AARCH64_CODE[] = { 0x20, 0x00, 0x80, 0xd2,
					0xc0, 0x03, 0x5f, 0xd6 };

int main(void)
{
	/* Explicitly register only AArch64 before calling cs_support / cs_open. */
	cs_arch_register_aarch64();

	if (!cs_support(CS_ARCH_AARCH64)) {
		printf("AArch64 support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	cs_err err = cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open failed: %s\n", cs_strerror(err));
		return EXIT_FAILURE;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, AARCH64_CODE, sizeof(AARCH64_CODE),
				 0x1000, 0, &insn);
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
