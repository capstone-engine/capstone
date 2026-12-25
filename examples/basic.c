/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Basic C API usage: version/support queries, cs_open, cs_disasm, cs_free,
 * cs_close, and error reporting across multiple architectures.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

typedef struct {
	const char *label;
	cs_arch arch;
	cs_mode mode;
	const uint8_t *code;
	size_t size;
	uint64_t address;
} sample_t;

static const uint8_t X86_64_CODE[] = { 0x55, 0x48, 0x8b, 0x05,
				       0xb8, 0x13, 0x00, 0x00 };
static const uint8_t ARM_CODE[] = { 0x04, 0xe0, 0x2d, 0xe5,
				    0x00, 0x00, 0xa0, 0xe3 };
static const uint8_t AARCH64_CODE[] = { 0x21, 0x7c, 0x02, 0x9b,
					0xe1, 0x0b, 0x40, 0xb9 };
static const uint8_t MIPS32_BE_CODE[] = { 0x24, 0x02, 0x00, 0x0c,
					  0x8f, 0xa2, 0x00, 0x00 };
static const uint8_t PPC64_BE_CODE[] = { 0x7a, 0x8a, 0x20, 0x00,
					 0x7c, 0x43, 0x20, 0x14 };
static const uint8_t RISCV64_CODE[] = { 0x13, 0x05, 0x15, 0x00,
					0x93, 0x85, 0xf5, 0xff };
static const uint8_t LOONGARCH64_CODE[] = { 0x80, 0x80, 0x00, 0x40,
					    0x63, 0x80, 0xff, 0x02 };
static const uint8_t XTENSA_CODE[] = { 0x60, 0x51, 0x60, 0x1a, 0x23 };

static int disasm_sample(const sample_t *s)
{
	csh handle = 0;
	cs_insn *insn = NULL;

	printf("=== %s ===\n", s->label);
	if (!cs_support(s->arch)) {
		printf("  (architecture not compiled in)\n\n");
		return 0;
	}

	cs_err err = cs_open(s->arch, s->mode, &handle);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_open(%s) failed: %s\n", s->label,
			cs_strerror(err));
		return 1;
	}

	size_t count =
		cs_disasm(handle, s->code, s->size, s->address, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm(%s) failed: %s\n", s->label,
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return 1;
	}

	for (size_t i = 0; i < count; i++) {
		printf("  0x%" PRIx64 ":\t%s\t%s\n", insn[i].address,
		       insn[i].mnemonic, insn[i].op_str);
	}
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	int major = 0, minor = 0;
	cs_version(&major, &minor);
	printf("Capstone API %d.%d (diet=%s)\n\n", major, minor,
	       cs_support(CS_SUPPORT_DIET) ? "yes" : "no");

	const sample_t samples[] = {
		{ "x86-64", CS_ARCH_X86, CS_MODE_64, X86_64_CODE,
		  sizeof(X86_64_CODE), 0x1000 },
		{ "ARM32 (little-endian)", CS_ARCH_ARM, CS_MODE_ARM, ARM_CODE,
		  sizeof(ARM_CODE), 0x1000 },
		{ "AArch64", CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN,
		  AARCH64_CODE, sizeof(AARCH64_CODE), 0x1000 },
		{ "MIPS32 (big-endian)", CS_ARCH_MIPS,
		  CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN, MIPS32_BE_CODE,
		  sizeof(MIPS32_BE_CODE), 0x1000 },
		{ "PowerPC 64 (big-endian)", CS_ARCH_PPC,
		  CS_MODE_64 | CS_MODE_BIG_ENDIAN, PPC64_BE_CODE,
		  sizeof(PPC64_BE_CODE), 0x1000 },
		{ "RISC-V 64", CS_ARCH_RISCV, CS_MODE_RISCV64, RISCV64_CODE,
		  sizeof(RISCV64_CODE), 0x1000 },
		{ "LoongArch 64", CS_ARCH_LOONGARCH, CS_MODE_LOONGARCH64,
		  LOONGARCH64_CODE, sizeof(LOONGARCH64_CODE), 0x1000 },
		{ "Xtensa", CS_ARCH_XTENSA, CS_MODE_XTENSA_ESP32, XTENSA_CODE,
		  sizeof(XTENSA_CODE), 0x1000 },
	};

	for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
		if (disasm_sample(&samples[i]) != 0)
			return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
