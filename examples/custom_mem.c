/* Capstone Disassembler Engine - v6 Examples */
/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Providing custom memory management routines via CS_OPT_MEM.
 * CS_OPT_MEM must be configured before the first cs_open() call.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include <capstone/platform.h>
#include <capstone/capstone.h>

static size_t g_alloc_calls = 0;
static size_t g_free_calls = 0;

static void *CAPSTONE_API my_malloc(size_t size)
{
	g_alloc_calls++;
	return malloc(size);
}

static void *CAPSTONE_API my_calloc(size_t nmemb, size_t size)
{
	g_alloc_calls++;
	return calloc(nmemb, size);
}

static void *CAPSTONE_API my_realloc(void *ptr, size_t size)
{
	return realloc(ptr, size);
}

static void CAPSTONE_API my_free(void *ptr)
{
	if (ptr)
		g_free_calls++;
	free(ptr);
}

static int CAPSTONE_API my_vsnprintf(char *str, size_t size, const char *fmt,
				     va_list ap)
{
	return vsnprintf(str, size, fmt, ap);
}

int main(void)
{
	if (!cs_support(CS_ARCH_X86)) {
		printf("X86 support not compiled in.\n");
		return EXIT_SUCCESS;
	}

	cs_opt_mem mem_setup = {
		.malloc = my_malloc,
		.calloc = my_calloc,
		.realloc = my_realloc,
		.free = my_free,
		.vsnprintf = my_vsnprintf,
	};

	cs_err err = cs_option(0, CS_OPT_MEM, (uintptr_t)&mem_setup);
	if (err != CS_ERR_OK) {
		fprintf(stderr, "cs_option(CS_OPT_MEM) failed: %s\n",
			cs_strerror(err));
		return EXIT_FAILURE;
	}

	csh handle = 0;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
		return EXIT_FAILURE;

	static const uint8_t code[] = { 0x90, 0xc3 };
	cs_insn *insn = NULL;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 0, &insn);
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

	printf("Custom allocator stats: alloc=%zu, free=%zu\n", g_alloc_calls,
	       g_free_calls);
	return EXIT_SUCCESS;
}
