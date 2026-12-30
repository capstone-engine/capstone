/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: X86 (32/64-bit, Intel/AT&T syntax, operand details,
 * memory addressing, and v6 cs_ac_type operand access).
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static const char *access_str(cs_ac_type access)
{
	switch (access) {
	case CS_AC_READ:
		return "READ";
	case CS_AC_WRITE:
		return "WRITE";
	case CS_AC_READ | CS_AC_WRITE:
		return "READ | WRITE";
	default:
		return "NONE";
	}
}

static void print_x86_detail(csh handle, const cs_insn *ins)
{
	const cs_x86 *x86 = &ins->detail->x86;
	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    addr_size=%u modrm=0x%02x rex=0x%02x op_count=%u\n",
	       x86->addr_size, x86->modrm, x86->rex, x86->op_count);

	for (uint8_t i = 0; i < x86->op_count; i++) {
		const cs_x86_op *op = &x86->operands[i];
		printf("    operands[%u] (size=%u, access=%s): ", i, op->size,
		       access_str(op->access));
		switch (op->type) {
		case X86_OP_REG:
			printf("REG = %s\n", cs_reg_name(handle, op->reg));
			break;
		case X86_OP_IMM:
			printf("IMM = 0x%" PRIx64 "\n", (uint64_t)op->imm);
			break;
		case X86_OP_MEM:
			printf("MEM(");
			if (op->mem.segment != X86_REG_INVALID)
				printf("seg=%s ",
				       cs_reg_name(handle, op->mem.segment));
			if (op->mem.base != X86_REG_INVALID)
				printf("base=%s ",
				       cs_reg_name(handle, op->mem.base));
			if (op->mem.index != X86_REG_INVALID)
				printf("index=%s*%d ",
				       cs_reg_name(handle, op->mem.index),
				       op->mem.scale);
			if (op->mem.disp != 0)
				printf("disp=0x%" PRIx64,
				       (uint64_t)op->mem.disp);
			printf(")\n");
			break;
		default:
			printf("OTHER(%d)\n", op->type);
			break;
		}
	}
}

static int run_case(const char *label, cs_mode mode, cs_opt_value syntax,
		    const uint8_t *code, size_t size)
{
	csh handle = 0;
	if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK)
		return 1;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return 1;
	}
	if (syntax != 0 &&
	    cs_option(handle, CS_OPT_SYNTAX, syntax) != CS_ERR_OK) {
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
	for (size_t i = 0; i < count; i++)
		print_x86_detail(handle, &insn[i]);
	printf("\n");

	cs_free(insn, count);
	cs_close(&handle);
	return 0;
}

int main(void)
{
	if (!cs_support(CS_ARCH_X86) || cs_support(CS_SUPPORT_DIET)) {
		printf("X86 non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/* 64-bit: push rbp; mov rax, [rip+0x13b8]; lea rcx, [rdx+rsi*4+0x10]; mov rax, fs:[0x28] */
	static const uint8_t x64[] = {
		0x55, 0x48, 0x8b, 0x05, 0xb8, 0x13, 0x00, 0x00,
		0x48, 0x8d, 0x4c, 0xb2, 0x10, 0x64, 0x48, 0x8b,
		0x04, 0x25, 0x28, 0x00, 0x00, 0x00,
	};
	/* 32-bit: mov edx, 0xabcd; add eax, ebx */
	static const uint8_t x32[] = {
		0xba, 0xcd, 0xab, 0x00, 0x00, 0x01, 0xd8
	};

	if (run_case("x86-64 (Intel syntax)", CS_MODE_64, CS_OPT_SYNTAX_INTEL,
		     x64, sizeof(x64)) != 0)
		return EXIT_FAILURE;
	if (run_case("x86-32 (AT&T syntax)", CS_MODE_32, CS_OPT_SYNTAX_ATT, x32,
		     sizeof(x32)) != 0)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}
