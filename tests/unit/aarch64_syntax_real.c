#include "unit_test.h"
#include <capstone/capstone.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool test_aarch64_syntax_real(void)
{
	printf("Test test_aarch64_syntax_real\n");
	static const struct {
		uint8_t bytes[4];
		const char *alias_mnem;
		const char *real_mnem;
		uint64_t alias_id;
		uint8_t real_ops;
		uint8_t alias_ops;
	} cases[] = {
		{ { 0x1f, 0x00, 0x01, 0xeb },
		  "cmp",
		  "subs",
		  AARCH64_INS_ALIAS_CMP,
		  3,
		  2 },
		{ { 0xe0, 0x03, 0x01, 0xaa },
		  "mov",
		  "orr",
		  AARCH64_INS_ALIAS_MOV,
		  3,
		  2 },
		{ { 0x1f, 0x20, 0x03, 0xd5 },
		  "nop",
		  "hint",
		  AARCH64_INS_ALIAS_NOP,
		  1,
		  0 },
		{ { 0x20, 0x00, 0x80, 0xd2 },
		  "mov",
		  "movz",
		  AARCH64_INS_ALIAS_MOV,
		  2,
		  2 },
		{ { 0xfd, 0x03, 0x00, 0x91 },
		  "mov",
		  "add",
		  AARCH64_INS_ALIAS_MOV,
		  3,
		  2 },
		{ { 0x20, 0x04, 0x02, 0x8b }, "add", "add", 0, 3, 3 },
	};

	csh h_def = 0, h_real_nodet = 0, h_real_det = 0, h_real_adet = 0;
	bool ok = false;
	if (cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &h_def) !=
		    CS_ERR_OK ||
	    cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &h_real_nodet) !=
		    CS_ERR_OK ||
	    cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &h_real_det) !=
		    CS_ERR_OK ||
	    cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &h_real_adet) !=
		    CS_ERR_OK) {
		goto cleanup;
	}
	if (cs_option(h_def, CS_OPT_DETAIL, CS_OPT_ON | CS_OPT_DETAIL_REAL) !=
		    CS_ERR_OK ||
	    cs_option(h_real_nodet, CS_OPT_SYNTAX, CS_OPT_SYNTAX_REAL) !=
		    CS_ERR_OK ||
	    cs_option(h_real_det, CS_OPT_SYNTAX, CS_OPT_SYNTAX_REAL) !=
		    CS_ERR_OK ||
	    cs_option(h_real_det, CS_OPT_DETAIL,
		      CS_OPT_ON | CS_OPT_DETAIL_REAL) != CS_ERR_OK ||
	    cs_option(h_real_adet, CS_OPT_SYNTAX, CS_OPT_SYNTAX_REAL) !=
		    CS_ERR_OK ||
	    cs_option(h_real_adet, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		goto cleanup;
	}

	ok = true;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		cs_insn *i_def = NULL, *i_rn = NULL, *i_rd = NULL, *i_ra = NULL;
		bool expect_alias = cases[i].alias_id != 0;
		if (cs_disasm(h_def, cases[i].bytes, 4, 0x1000, 1, &i_def) !=
			    1 ||
		    cs_disasm(h_real_nodet, cases[i].bytes, 4, 0x1000, 1,
			      &i_rn) != 1 ||
		    cs_disasm(h_real_det, cases[i].bytes, 4, 0x1000, 1,
			      &i_rd) != 1 ||
		    cs_disasm(h_real_adet, cases[i].bytes, 4, 0x1000, 1,
			      &i_ra) != 1) {
			ok = false;
			goto next;
		}
		if (strcmp(i_def->mnemonic, cases[i].alias_mnem) != 0 ||
		    strcmp(i_rn->mnemonic, cases[i].real_mnem) != 0 ||
		    i_rn->is_alias || i_rn->alias_id != 0 ||
		    strcmp(i_rd->mnemonic, cases[i].real_mnem) != 0 ||
		    i_rd->is_alias || i_rd->alias_id != 0 ||
		    i_rd->detail->aarch64.op_count != cases[i].real_ops ||
		    i_rd->id != i_def->id ||
		    strcmp(i_ra->mnemonic, cases[i].real_mnem) != 0 ||
		    i_ra->is_alias != expect_alias || !i_ra->usesAliasDetails ||
		    i_ra->alias_id != cases[i].alias_id ||
		    i_ra->detail->aarch64.op_count != cases[i].alias_ops) {
			fprintf(stderr,
				"case %zu mismatch: def=%s rn=%s(a=%d) rd=%s(a=%d,ops=%u,id=%u/%u) ra=%s(a=%d,aid=%" PRIu64
				"/%" PRIu64 ",ops=%u)\n",
				i, i_def->mnemonic, i_rn->mnemonic,
				i_rn->is_alias, i_rd->mnemonic, i_rd->is_alias,
				i_rd->detail->aarch64.op_count, i_rd->id,
				i_def->id, i_ra->mnemonic, i_ra->is_alias,
				i_ra->alias_id, cases[i].alias_id,
				i_ra->detail->aarch64.op_count);
			ok = false;
		}
next:
		if (i_def)
			cs_free(i_def, 1);
		if (i_rn)
			cs_free(i_rn, 1);
		if (i_rd)
			cs_free(i_rd, 1);
		if (i_ra)
			cs_free(i_ra, 1);
	}

	// Verify CS_OPT_SYNTAX_CS_REG_ALIAS applies to real output in both
	// DETAIL_REAL and alias-detail modes (mov x29, sp -> add fp, sp, #0).
	static const uint8_t mov_fp_sp[4] = { 0xfd, 0x03, 0x00, 0x91 };
	if (cs_option(h_real_det, CS_OPT_SYNTAX, CS_OPT_SYNTAX_CS_REG_ALIAS) !=
		    CS_ERR_OK ||
	    cs_option(h_real_adet, CS_OPT_SYNTAX, CS_OPT_SYNTAX_CS_REG_ALIAS) !=
		    CS_ERR_OK) {
		ok = false;
		goto cleanup;
	}
	cs_insn *i_rd_fp = NULL, *i_ra_fp = NULL;
	if (cs_disasm(h_real_det, mov_fp_sp, 4, 0x1000, 1, &i_rd_fp) != 1 ||
	    cs_disasm(h_real_adet, mov_fp_sp, 4, 0x1000, 1, &i_ra_fp) != 1 ||
	    strcmp(i_rd_fp->mnemonic, "add") != 0 ||
	    strstr(i_rd_fp->op_str, "fp") == NULL ||
	    strcmp(i_ra_fp->mnemonic, "add") != 0 ||
	    strstr(i_ra_fp->op_str, "fp") == NULL) {
		fprintf(stderr, "reg alias mismatch: rd=%s %s | ra=%s %s\n",
			i_rd_fp ? i_rd_fp->mnemonic : "<null>",
			i_rd_fp ? i_rd_fp->op_str : "<null>",
			i_ra_fp ? i_ra_fp->mnemonic : "<null>",
			i_ra_fp ? i_ra_fp->op_str : "<null>");
		ok = false;
	}
	if (i_rd_fp)
		cs_free(i_rd_fp, 1);
	if (i_ra_fp)
		cs_free(i_ra_fp, 1);

cleanup:
	if (h_def)
		cs_close(&h_def);
	if (h_real_nodet)
		cs_close(&h_real_nodet);
	if (h_real_det)
		cs_close(&h_real_det);
	if (h_real_adet)
		cs_close(&h_real_adet);
	return ok;
}

int main(void)
{
	return test_aarch64_syntax_real() ? 0 : -1;
}
