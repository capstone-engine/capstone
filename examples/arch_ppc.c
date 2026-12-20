/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture example: PowerPC (64-bit big-endian).
 * Highlights v6 changes: detailed cs_ppc.bc (bo/bi/crX/pred_cr/pred_ctr/hint),
 * cs_ppc.format, update_cr0, and instruction aliases.
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static void print_ppc_detail(csh handle, const cs_insn *ins)
{
	const cs_ppc *ppc = &ins->detail->ppc;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	printf("    format=%u update_cr0=%d is_alias=%d op_count=%u\n",
	       (unsigned int)ppc->format, ppc->update_cr0 ? 1 : 0,
	       ins->is_alias ? 1 : 0, ppc->op_count);

	for (uint8_t i = 0; i < ppc->op_count; i++) {
		const cs_ppc_op *op = &ppc->operands[i];
		printf("    operands[%u]: ", i);
		switch (op->type) {
		case PPC_OP_REG:
			printf("REG = %s", cs_reg_name(handle, op->reg));
			break;
		case PPC_OP_IMM:
			printf("IMM = 0x%" PRIx64, (uint64_t)op->imm);
			break;
		case PPC_OP_MEM:
			printf("MEM(base=%s",
			       op->mem.base != PPC_REG_INVALID ?
				       cs_reg_name(handle, op->mem.base) :
				       "none");
			if (op->mem.offset != PPC_REG_INVALID)
				printf(" offset=%s",
				       cs_reg_name(handle, op->mem.offset));
			if (op->mem.disp != 0)
				printf(" disp=0x%x",
				       (unsigned int)op->mem.disp);
			printf(")");
			break;
		default:
			printf("TYPE(%d)", op->type);
			break;
		}
		printf(" [access=0x%x]\n", op->access);
	}

	if (ppc->bc.pred_cr != PPC_PRED_INVALID ||
	    ppc->bc.pred_ctr != PPC_PRED_INVALID) {
		printf("    branch: bo=%u bi=%u", ppc->bc.bo, ppc->bc.bi);
		if (ppc->bc.pred_cr != PPC_PRED_INVALID)
			printf(" pred_cr=%u", (unsigned int)ppc->bc.pred_cr);
		if (ppc->bc.pred_ctr != PPC_PRED_INVALID)
			printf(" pred_ctr=%u", (unsigned int)ppc->bc.pred_ctr);
		printf(" hint=%u", (unsigned int)ppc->bc.hint);
		if (ppc->bc.crX != PPC_REG_INVALID)
			printf(" crX=%s", cs_reg_name(handle, ppc->bc.crX));
		printf("\n");
	}
}

int main(void)
{
	if (!cs_support(CS_ARCH_PPC) || cs_support(CS_SUPPORT_DIET)) {
		printf("PowerPC non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	/*
	 * PPC64 BE:
	 *   7a 8a 20 00 -> rotldi r10, r20, 4 (alias of rldicl)
	 *   43 20 0c 07 -> bcla 0x19, lt, 0xc04 (pred_ctr + hint)
	 *   41 80 00 18 -> bt lt, 0x1020 (pred_cr + crX)
	 *   7c 43 20 15 -> addc. r2, r3, r4 (update_cr0=1)
	 *   80 3f 00 10 -> lwz r1, 0x10(r31) (base + disp)
	 *   7c 22 18 2e -> lwzx r1, r2, r3 (base + offset)
	 */
	static const uint8_t code[] = {
		0x7a, 0x8a, 0x20, 0x00, 0x43, 0x20, 0x0c, 0x07,
		0x41, 0x80, 0x00, 0x18, 0x7c, 0x43, 0x20, 0x15,
		0x80, 0x3f, 0x00, 0x10, 0x7c, 0x22, 0x18, 0x2e,
	};

	csh handle = 0;
	if (cs_open(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN, &handle) !=
	    CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++)
		print_ppc_detail(handle, &insn[i]);

	cs_free(insn, count);
	cs_close(&handle);
	return EXIT_SUCCESS;
}
