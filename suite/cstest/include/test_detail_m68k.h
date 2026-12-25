// Copyright © 2024 Rot127 <unisono@quyllur.org>
// SPDX-License-Identifier: BSD-3

#ifndef TEST_DETAIL_M68K_H
#define TEST_DETAIL_M68K_H

#include "test_compare.h"
#include <cyaml/cyaml.h>
#include <capstone/capstone.h>

typedef struct {
	char *base_reg;
	char *index_reg;
	char *in_base_reg;
	tbool index_size; // -1 == word, 1 == long
	tbool disp_size; // -1 == byte, 1 == word
	tbool in_disp_size; // -1 == word, 1 == long
	tbool out_disp_size; // -1 == word, 1 == long
	int16_t disp;
	int32_t in_disp;
	int32_t out_disp;
	uint8_t scale;
	uint8_t bitfield;
	uint8_t width;
	uint8_t offset;
	uint8_t pc_offset;
	uint64_t address;
} TestDetailM68KOpMem;

#ifdef CSTEST_DEFINE_RUNNER_DATA
static const cyaml_schema_field_t test_detail_m68k_op_mem_mapping_schema[] = {
	CYAML_FIELD_INT("disp", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem, disp),
	CYAML_FIELD_STRING_PTR(
		"base_reg", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOpMem, base_reg, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR(
		"index_reg", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOpMem, index_reg, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR(
		"in_base_reg", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOpMem, in_base_reg, 0, CYAML_UNLIMITED),
	CYAML_FIELD_INT("index_size", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			TestDetailM68KOpMem, index_size),
	CYAML_FIELD_INT("disp", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem, disp),
	CYAML_FIELD_INT("in_disp", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			in_disp),
	CYAML_FIELD_INT("out_disp", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			out_disp),
	CYAML_FIELD_UINT("scale", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 scale),
	CYAML_FIELD_UINT("bitfield", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 bitfield),
	CYAML_FIELD_UINT("width", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 width),
	CYAML_FIELD_UINT("offset", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 offset),
	CYAML_FIELD_UINT("pc_offset", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 pc_offset),
	CYAML_FIELD_UINT("address", CYAML_FLAG_OPTIONAL, TestDetailM68KOpMem,
			 address),
	CYAML_FIELD_INT("in_disp_size",
			CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			TestDetailM68KOpMem, in_disp_size),
	CYAML_FIELD_INT("out_disp_size",
			CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			TestDetailM68KOpMem, out_disp_size),
	CYAML_FIELD_INT("disp_size", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			TestDetailM68KOpMem, disp_size),
	CYAML_FIELD_END
};
#endif

typedef struct {
	uint64_t significand;
	uint16_t sign_exp;
	uint16_t reserved;
} TestDetailM68KOpFpExtended;

#ifdef CSTEST_DEFINE_RUNNER_DATA
static const cyaml_schema_field_t
	test_detail_m68k_op_fp_extended_mapping_schema[] = {
		CYAML_FIELD_UINT("significand", CYAML_FLAG_OPTIONAL,
				 TestDetailM68KOpFpExtended, significand),
		CYAML_FIELD_UINT("sign_exp", CYAML_FLAG_OPTIONAL,
				 TestDetailM68KOpFpExtended, sign_exp),
		CYAML_FIELD_UINT("reserved", CYAML_FLAG_OPTIONAL,
				 TestDetailM68KOpFpExtended, reserved),
		CYAML_FIELD_END
	};
#endif

typedef struct {
	uint32_t header;
	uint64_t fraction;
} TestDetailM68KOpFpPacked;

#ifdef CSTEST_DEFINE_RUNNER_DATA
static const cyaml_schema_field_t
	test_detail_m68k_op_fp_packed_mapping_schema[] = {
		CYAML_FIELD_UINT("header", CYAML_FLAG_OPTIONAL,
				 TestDetailM68KOpFpPacked, header),
		CYAML_FIELD_UINT("fraction", CYAML_FLAG_OPTIONAL,
				 TestDetailM68KOpFpPacked, fraction),
		CYAML_FIELD_END
	};
#endif

typedef struct {
	char *type;
	char *address_mode;

	char *reg;
	char *reg_pair_0;
	char *reg_pair_1;

	uint64_t imm;
	int32_t br_disp;
	uint8_t br_disp_size;

	uint32_t register_bits;

	double dimm;
	float simm;

	TestDetailM68KOpFpExtended *fp_extended;
	TestDetailM68KOpFpPacked *fp_packed;
	TestDetailM68KOpMem *mem;
	char **flags;
	size_t flags_count;
} TestDetailM68KOp;

#ifdef CSTEST_DEFINE_RUNNER_DATA
static const cyaml_schema_value_t test_detail_m68k_op_flag_schema = {
	CYAML_VALUE_STRING(CYAML_FLAG_POINTER, char, 0, CYAML_UNLIMITED),
};

static const cyaml_schema_field_t test_detail_m68k_op_mapping_schema[] = {
	CYAML_FIELD_STRING_PTR("type", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			       TestDetailM68KOp, type, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR(
		"address_mode", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOp, address_mode, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR("reg", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			       TestDetailM68KOp, reg, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR(
		"reg_pair_0", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOp, reg_pair_0, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR(
		"reg_pair_1", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68KOp, reg_pair_1, 0, CYAML_UNLIMITED),
	CYAML_FIELD_INT("imm", CYAML_FLAG_OPTIONAL, TestDetailM68KOp, imm),
	CYAML_FIELD_INT("br_disp", CYAML_FLAG_OPTIONAL, TestDetailM68KOp,
			br_disp),
	CYAML_FIELD_UINT("br_disp_size", CYAML_FLAG_OPTIONAL, TestDetailM68KOp,
			 br_disp_size),
	CYAML_FIELD_UINT("register_bits", CYAML_FLAG_OPTIONAL, TestDetailM68KOp,
			 register_bits),
	CYAML_FIELD_FLOAT("dimm", CYAML_FLAG_OPTIONAL, TestDetailM68KOp, dimm),
	CYAML_FIELD_FLOAT("simm", CYAML_FLAG_OPTIONAL, TestDetailM68KOp, simm),
	CYAML_FIELD_MAPPING_PTR("fp_extended", CYAML_FLAG_OPTIONAL,
				TestDetailM68KOp, fp_extended,
				test_detail_m68k_op_fp_extended_mapping_schema),
	CYAML_FIELD_MAPPING_PTR("fp_packed", CYAML_FLAG_OPTIONAL,
				TestDetailM68KOp, fp_packed,
				test_detail_m68k_op_fp_packed_mapping_schema),
	CYAML_FIELD_MAPPING_PTR("mem", CYAML_FLAG_OPTIONAL, TestDetailM68KOp,
				mem, test_detail_m68k_op_mem_mapping_schema),
	CYAML_FIELD_SEQUENCE("flags", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			     TestDetailM68KOp, flags,
			     &test_detail_m68k_op_flag_schema, 0,
			     CYAML_UNLIMITED),
	CYAML_FIELD_END
};

static const cyaml_schema_value_t test_detail_m68k_op_schema = {
	CYAML_VALUE_MAPPING(CYAML_FLAG_POINTER, TestDetailM68KOp,
			    test_detail_m68k_op_mapping_schema),
};
#endif

typedef struct {
	char *op_size_type;
	char *op_size_fpu;
	char *op_size_cpu;

	TestDetailM68KOp **operands;
	uint32_t operands_count;
} TestDetailM68K;

#ifdef CSTEST_DEFINE_RUNNER_DATA
static const cyaml_schema_field_t test_detail_m68k_mapping_schema[] = {
	CYAML_FIELD_STRING_PTR(
		"op_size_type", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68K, op_size_type, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR("op_size_fpu",
			       CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			       TestDetailM68K, op_size_fpu, 0, CYAML_UNLIMITED),
	CYAML_FIELD_STRING_PTR("op_size_cpu",
			       CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
			       TestDetailM68K, op_size_cpu, 0, CYAML_UNLIMITED),
	CYAML_FIELD_SEQUENCE(
		"operands", CYAML_FLAG_POINTER | CYAML_FLAG_OPTIONAL,
		TestDetailM68K, operands, &test_detail_m68k_op_schema, 0,
		CYAML_UNLIMITED), // 0-MAX options
	CYAML_FIELD_END
};
#endif

TestDetailM68K *test_detail_m68k_new();
TestDetailM68K *test_detail_m68k_clone(TestDetailM68K *detail);
void test_detail_m68k_free(TestDetailM68K *detail);

TestDetailM68KOp *test_detail_m68k_op_new();
TestDetailM68KOp *test_detail_m68k_op_clone(TestDetailM68KOp *detail);
void test_detail_m68k_op_free(TestDetailM68KOp *detail);

TestDetailM68KOpMem *test_detail_m68k_op_mem_new();
TestDetailM68KOpMem *test_detail_m68k_op_mem_clone(TestDetailM68KOpMem *detail);
void test_detail_m68k_op_mem_free(TestDetailM68KOpMem *detail);

bool test_expected_m68k(csh *handle, cs_m68k *actual, TestDetailM68K *expected);

#endif // TEST_DETAIL_M68K_H
