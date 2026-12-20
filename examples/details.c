/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Architecture-neutral instruction detail APIs:
 *   - CS_OPT_DETAIL, cs_op_count, cs_op_index, cs_insn_group
 *   - cs_reg_read, cs_reg_write, cs_regs_access (implicit + explicit)
 *   - cs_detail.writeback (moved to cs_detail in v6)
 *   - CS_OPT_UNSIGNED and CS_OPT_ONLY_OFFSET_BRANCH
 */

#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

/* AArch64:
 *   stp x29, x30, [sp, #-16]!  (writeback, implicit/explicit regs)
 *   b   #-4                    (relative branch)
 *   sub x0, x1, #0x10          (immediate operand)
 */
static const uint8_t AARCH64_CODE[] = {
	0xfd, 0x7b, 0xbf, 0xa9, /* stp x29, x30, [sp, #-16]! */
	0xff, 0xff, 0xff, 0x17, /* b #-4 */
	0x20, 0x40, 0x00, 0xd1, /* sub x0, x1, #0x10 */
};

static void print_generic_details(csh handle, const cs_insn *ins)
{
	cs_detail *d = ins->detail;

	printf("  0x%" PRIx64 ":\t%s\t%s\n", ins->address, ins->mnemonic,
	       ins->op_str);
	if (!d)
		return;

	printf("    writeback: %s\n", d->writeback ? "true" : "false");
	printf("    in CS_GRP_BRANCH_RELATIVE: %s\n",
	       cs_insn_group(handle, ins, CS_GRP_BRANCH_RELATIVE) ? "yes" :
								    "no");
	printf("    sp read=%s write=%s\n",
	       cs_reg_read(handle, ins, AARCH64_REG_SP) ? "yes" : "no",
	       cs_reg_write(handle, ins, AARCH64_REG_SP) ? "yes" : "no");

	int reg_ops = cs_op_count(handle, ins, AARCH64_OP_REG);
	if (reg_ops > 0) {
		int first_idx = cs_op_index(handle, ins, AARCH64_OP_REG, 1);
		printf("    REG operands: %d (first at operands[%d])\n",
		       reg_ops, first_idx);
	}

	if (d->groups_count > 0) {
		printf("    groups:");
		for (uint8_t i = 0; i < d->groups_count; i++)
			printf(" %s", cs_group_name(handle, d->groups[i]));
		printf("\n");
	}

	cs_regs regs_read, regs_write;
	uint8_t r_cnt = 0, w_cnt = 0;
	if (cs_regs_access(handle, ins, regs_read, &r_cnt, regs_write,
			   &w_cnt) == CS_ERR_OK) {
		if (r_cnt > 0) {
			printf("    all regs read:");
			for (uint8_t i = 0; i < r_cnt; i++)
				printf(" %s",
				       cs_reg_name(handle, regs_read[i]));
			printf("\n");
		}
		if (w_cnt > 0) {
			printf("    all regs written:");
			for (uint8_t i = 0; i < w_cnt; i++)
				printf(" %s",
				       cs_reg_name(handle, regs_write[i]));
			printf("\n");
		}
	}
}

int main(void)
{
	if (!cs_support(CS_ARCH_AARCH64) || cs_support(CS_SUPPORT_DIET)) {
		printf("AArch64 non-diet build required.\n");
		return EXIT_SUCCESS;
	}

	csh handle = 0;
	if (cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &handle) !=
	    CS_ERR_OK)
		return EXIT_FAILURE;

	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		fprintf(stderr, "cs_option(CS_OPT_DETAIL) failed\n");
		cs_close(&handle);
		return EXIT_FAILURE;
	}

	printf("=== Default (resolved branch target, signed immediates) ===\n");
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, AARCH64_CODE, sizeof(AARCH64_CODE),
				 0x1000, 0, &insn);
	if (count == 0) {
		fprintf(stderr, "cs_disasm failed: %s\n",
			cs_strerror(cs_errno(handle)));
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < count; i++)
		print_generic_details(handle, &insn[i]);
	cs_free(insn, count);

	printf("\n=== CS_OPT_ONLY_OFFSET_BRANCH + CS_OPT_UNSIGNED ===\n");
	if (cs_option(handle, CS_OPT_ONLY_OFFSET_BRANCH, CS_OPT_ON) !=
		    CS_ERR_OK ||
	    cs_option(handle, CS_OPT_UNSIGNED, CS_OPT_ON) != CS_ERR_OK) {
		fprintf(stderr, "cs_option failed\n");
		cs_close(&handle);
		return EXIT_FAILURE;
	}
	count = cs_disasm(handle, AARCH64_CODE, sizeof(AARCH64_CODE), 0x1000, 0,
			  &insn);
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
