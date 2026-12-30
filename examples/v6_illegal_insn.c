/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * v6 feature: Detecting decodable-but-ISA-illegal instructions via cs_insn.illegal.
 *
 * LLVM-based modules can decode an instruction whose operands or context
 * violate the ISA (a "soft-fail"). Capstone decodes it and sets insn.illegal = true.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/*
 * ARM32 little-endian:
 *   0xf0, 0x00, 0xf0, 0xe7 -> udf #0                    (valid: illegal=false)
 *   0x07, 0xb0, 0xbd, 0xe8 -> pop {r0,r1,r2,r12,sp,pc}  (UNPREDICTABLE: illegal=true)
 */
static const uint8_t ARM_SOFTFAIL_CODE[] = {
	0xf0, 0x00, 0xf0, 0xe7, /* udf #0 */
	0x07, 0xb0, 0xbd, 0xe8, /* pop {r0, r1, r2, r12, sp, pc} */
	0xf0, 0x00, 0xf0, 0xe7, /* udf #0 */
};

int main(void)
{
	if (!cs_support(CS_ARCH_ARM)) {
		printf("ARM support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	if (cs_open(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN,
		    &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, ARM_SOFTFAIL_CODE,
				 sizeof(ARM_SOFTFAIL_CODE), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++) {
		printf("  0x%" PRIx64 ": %-8s %-28s | illegal=%s\n",
		       insn[i].address, insn[i].mnemonic, insn[i].op_str,
		       insn[i].illegal ? "true" : "false");
	}

	cs_free(insn, count);
	cs_close(&handle);
	return EXIT_SUCCESS;
}
