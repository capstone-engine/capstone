// Copyright © 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: BSD-3

#include "../../include/capstone/capstone.h"
#include "../../utils.h"
#include "unit_test.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool test_cs_mem_setup_fail()
{
	printf("Test test_cs_mem_setup_fail\n");
	cs_opt_mem mem = { .malloc = malloc,
			   .calloc = calloc,
			   .realloc = realloc,
			   .free = free,
			   .vsnprintf = NULL };
	CHECK_INT_EQUAL_RET_FALSE((size_t)cs_option(0, CS_OPT_MEM,
						    (size_t)&mem),
				  CS_ERR_MEMSETUP);
	mem.vsnprintf = vsnprintf;
	mem.malloc = NULL;
	CHECK_INT_EQUAL_RET_FALSE((size_t)cs_option(0, CS_OPT_MEM,
						    (size_t)&mem),
				  CS_ERR_MEMSETUP);
	mem.malloc = malloc;
	mem.calloc = NULL;
	CHECK_INT_EQUAL_RET_FALSE((size_t)cs_option(0, CS_OPT_MEM,
						    (size_t)&mem),
				  CS_ERR_MEMSETUP);
	mem.calloc = calloc;
	mem.realloc = NULL;
	CHECK_INT_EQUAL_RET_FALSE((size_t)cs_option(0, CS_OPT_MEM,
						    (size_t)&mem),
				  CS_ERR_MEMSETUP);
	mem.realloc = realloc;
	mem.free = NULL;
	CHECK_INT_EQUAL_RET_FALSE((size_t)cs_option(0, CS_OPT_MEM,
						    (size_t)&mem),
				  CS_ERR_MEMSETUP);

	return true;
}

static bool test_arm_mode_switch(void)
{
	if (!cs_support(CS_ARCH_ARM) || cs_support(CS_SUPPORT_DIET))
		return true;

	const struct {
		cs_mode mode;
		uint8_t code[4];
		uint16_t size;
		const char *mnemonic;
	} steps[] = {
		{ CS_MODE_THUMB, { 0x02, 0xc6, 0x8f, 0xe2 }, 2, "stm" },
		{ CS_MODE_THUMB, { 0xff, 0xff, 0xff, 0xff }, 2, ".byte" },
		{ CS_MODE_THUMB, { 0x08, 0xbf }, 2, "it" },
		{ CS_MODE_ARM, { 0x02, 0xc6, 0x8f, 0xe2 }, 4, "add" },
		{ CS_MODE_ARM, { 0xff, 0xff, 0xff, 0xff }, 4, ".byte" },
		{ CS_MODE_THUMB, { 0x00, 0xbf }, 2, "nop" },
		{ CS_MODE_THUMB | CS_MODE_MCLASS,
		  { 0x41, 0xfe, 0x00, 0x0f },
		  4,
		  "vpt.i8" },
		{ CS_MODE_ARM, { 0x02, 0xc6, 0x8f, 0xe2 }, 4, "add" },
		{ CS_MODE_THUMB | CS_MODE_MCLASS,
		  { 0xa8, 0xee, 0x48, 0x1f },
		  4,
		  "vmovlt.s8" },
	};
	csh handle;
	if (cs_open(CS_ARCH_ARM, CS_MODE_ARM, &handle) != CS_ERR_OK)
		return false;
	bool result = cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON) ==
		      CS_ERR_OK;
	for (size_t i = 0; i < ARR_SIZE(steps); ++i) {
		if (cs_option(handle, CS_OPT_MODE, steps[i].mode) !=
		    CS_ERR_OK) {
			result = false;
			break;
		}
		cs_insn *insn = NULL;
		size_t count = cs_disasm(handle, steps[i].code,
					 sizeof(steps[i].code), 0xb7f4, 1,
					 &insn);
		if (count != 1 || insn->size != steps[i].size ||
		    strcmp(insn->mnemonic, steps[i].mnemonic) != 0) {
			printf("ARM mode step %zu: expected %s (%u bytes), got %s (%u bytes)\n",
			       i, steps[i].mnemonic, steps[i].size,
			       count ? insn->mnemonic : "no instruction",
			       count ? insn->size : 0);
			result = false;
		}
		cs_free(insn, count);
	}
	return cs_close(&handle) == CS_ERR_OK && result;
}

static bool test_iter_alias_reset(void)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;

	const struct {
		cs_arch arch;
		cs_mode mode;
		bool skipdata;
		uint8_t code[8];
		size_t size;
		bool alias[2];
	} cases[] = {
		// b 0x10 (alias of beq $zero, $zero), then beq $v0, $v1, 0x10
		{ CS_ARCH_MIPS,
		  CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN,
		  false,
		  { 0x10, 0x00, 0x00, 0x03, 0x10, 0x43, 0x00, 0x02 },
		  8,
		  { true, false } },
		// nop: the x86 printer never writes is_alias
		{ CS_ARCH_X86, CS_MODE_32, false, { 0x90 }, 1, { false } },
		// .byte: the skipdata path does not run the printer
		{ CS_ARCH_ARM,
		  CS_MODE_ARM,
		  true,
		  { 0xff, 0xff, 0xff, 0xff },
		  4,
		  { false } },
	};
	const uint64_t stale_alias_id = 0x5a5a;
	bool result = true;
	for (size_t c = 0; c < ARR_SIZE(cases); ++c) {
		if (!cs_support(cases[c].arch))
			continue;
		csh handle;
		if (cs_open(cases[c].arch, cases[c].mode, &handle) != CS_ERR_OK)
			return false;
		if (cases[c].skipdata)
			cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);
		cs_insn *insn = cs_malloc(handle);
		const uint8_t *p = cases[c].code;
		size_t size = cases[c].size;
		uint64_t address = 0x1000;
		size_t i = 0;
		while (true) {
			// Stale values from an earlier instruction or malloc.
			insn->is_alias = true;
			insn->alias_id = stale_alias_id;
			if (!cs_disasm_iter(handle, &p, &size, &address, insn))
				break;
			bool alias = i < ARR_SIZE(cases[c].alias) &&
				     cases[c].alias[i];
			uint64_t id = insn->alias_id;
			bool id_ok = alias ? id != 0 && id != stale_alias_id :
					     id == 0;
			if (insn->is_alias != alias || !id_ok) {
				printf("iter case %zu step %zu: %s %s, is_alias %d, alias_id %" PRIu64
				       "\n",
				       c, i, insn->mnemonic, insn->op_str,
				       insn->is_alias, insn->alias_id);
				result = false;
			}
			++i;
		}
		cs_free(insn, 1);
		if (cs_close(&handle) != CS_ERR_OK || size != 0)
			result = false;
	}
	return result;
}

static bool test_cs_detail_off(void)
{
	if (!cs_support(CS_ARCH_X86) || cs_support(CS_SUPPORT_DIET))
		return true;

	const uint8_t code[] = { 0x89, 0xd8 }; // mov eax, ebx
	const cs_opt_value options[] = { CS_OPT_ON | CS_OPT_DETAIL_ATT_ORDER,
					 CS_OPT_OFF, CS_OPT_ON };
	csh handle;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
		return false;

	bool result = true;
	for (size_t i = 0; i < ARR_SIZE(options); ++i) {
		if (cs_option(handle, CS_OPT_DETAIL, options[i]) != CS_ERR_OK) {
			result = false;
			break;
		}
		bool enabled = options[i] != CS_OPT_OFF;
		cs_insn *single = cs_malloc(handle);
		cs_insn *batch = NULL;
		size_t count =
			cs_disasm(handle, code, sizeof(code), 0, 1, &batch);
		if (!single || (single->detail != NULL) != enabled ||
		    count != 1 || (batch->detail != NULL) != enabled) {
			printf("Unexpected detail allocation at step %zu\n", i);
			result = false;
		} else if (options[i] == CS_OPT_ON &&
			   batch->detail->x86.operands[0].reg != X86_REG_EAX) {
			printf("CS_OPT_OFF did not reset operand order\n");
			result = false;
		}
		if (single)
			cs_free(single, 1);
		cs_free(batch, count);
	}
	return cs_close(&handle) == CS_ERR_OK && result;
}

int main()
{
	bool result = true;
	result &= test_cs_detail_off();
	result &= test_arm_mode_switch();
	result &= test_iter_alias_reset();
	result &= test_cs_mem_setup_fail();

	if (result) {
		printf("All tests passed.\n");
	} else {
		printf("Some tests failed.\n");
	}
	return result ? 0 : -1;
}
