#include <stdio.h>

#include "../../arch/M68K/M68KDisassembler.h"
#include "../../cs_priv.h"

static cs_m68k scratch_ext;
static cs_detail detail;

static bool decode(const uint8_t *code, size_t len, m68k_insn opcode,
		   uint16_t expected_size)
{
	cs_struct handle = { .mode = CS_MODE_M68K_CF_ISA_B,
			     .detail_opt = CS_OPT_ON,
			     .printer_info = &scratch_ext };
	cs_insn flat = { .detail = &detail };
	MCInst inst = { .csh = &handle, .flat_insn = &flat };
	uint16_t size;
	bool ok = M68K_getInstruction(0, code, len, &inst, &size, 0, NULL);
	if (!expected_size)
		return !ok;
	return ok && size == expected_size && inst.Opcode == opcode;
}

#define DECODE(bytes, opcode, size) \
	decode((const uint8_t *)(bytes), sizeof(bytes) - 1, opcode, size)
#define CHECK(expr) \
	do { \
		if (!(expr)) { \
			fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
			return 1; \
		} \
	} while (0)

int main(void)
{
	CHECK(DECODE("\x4e\x71", M68K_INS_NOP, 2));
	CHECK(detail.m68k.operands[0].imm == UINT32_MAX);
	CHECK(detail.m68k.operands[1].imm == 0x10000);
	CHECK(DECODE("\x70\x01", M68K_INS_NOP, 2));
	CHECK(detail.m68k.operands[0].imm == 1);
	CHECK(DECODE("\xff\xfe", M68K_INS_INVALID, 0));
	CHECK(DECODE("\xff\xff", M68K_INS_INVALID, 0));

	CHECK(DECODE("\xf5\x07", M68K_INS_NOP, 2));
	CHECK(detail.m68k.operands[0].reg == M68K_REG_D7);
	CHECK(DECODE("\xf5\x08", M68K_INS_NOP, 2));
	CHECK(detail.m68k.operands[0].reg == M68K_REG_A0);
	CHECK(DECODE("\xf5\x3c", M68K_INS_INVALID, 0));
	CHECK(DECODE("\xf5\x3c\x12\x34", M68K_INS_NOP, 4));
	CHECK(detail.m68k.operands[0].imm == 0x1234);

	CHECK(DECODE("\x10\x3c\x12\x34", M68K_INS_ADD, 4));
	CHECK(detail.m68k.operands[0].imm == 0x1234 &&
	      detail.m68k.operands[1].reg == M68K_REG_D2);
	CHECK(DECODE("\x8e\x3c\x12\x34\x56\x78", M68K_INS_MOVE, 6));
	CHECK(detail.m68k.operands[0].imm == 0x1234 &&
	      detail.m68k.operands[1].mem.address == 0x5678);
	CHECK(DECODE("\x8e\x3c\x12\x34", M68K_INS_INVALID, 0));
	CHECK(DECODE("\x8e\x30\x01\x00\x56\x78", M68K_INS_INVALID, 0));
	CHECK(detail.m68k.operands[1].type == M68K_OP_INVALID);

	CHECK(DECODE("\xf2\x00\x20\x00\x00\x01", M68K_INS_NOP, 6));
	CHECK(DECODE("\xf2\x00\x20\x00\x00\x02", M68K_INS_BRA, 6));
#ifdef CAPSTONE_DIET
	CHECK(detail.groups_count == 0);
#else
	CHECK(detail.groups_count == 2 && detail.groups[0] == M68K_GRP_JUMP &&
	      detail.groups[1] == M68K_GRP_BRANCH_RELATIVE);
#endif
	CHECK(DECODE("\xf2\x00\x20\x00\x4e\x71", M68K_INS_RTS, 4));
#ifdef CAPSTONE_DIET
	CHECK(detail.groups_count == 0);
	CHECK(detail.regs_read_count == 0 && detail.regs_write_count == 0);
#else
	CHECK(detail.groups_count == 1 && detail.groups[0] == M68K_GRP_JUMP);
#endif
	CHECK(DECODE("\xf2\x00\x20\x00", M68K_INS_RTS, 4));
	CHECK(DECODE("\xf4\x00\x24\x00\x4e\x71", M68K_INS_INVALID, 0));
	CHECK(DECODE("\xf4\x01\x01\x01", M68K_INS_INVALID, 0));
	CHECK(DECODE("\xf4\x01\x00\x00", M68K_INS_INVALID, 0));
	CHECK(detail.groups_count == 0);
	CHECK(DECODE("\xf4\x01\x00\x01", M68K_INS_NOP, 4));

	CHECK(DECODE("\xf2\x00\x40\x01\x00\x00", M68K_INS_NOP, 6));
	CHECK(detail.m68k.operands[0].imm == 2);
	CHECK(DECODE("\xf2\x00\x40\x01\x00\x01", M68K_INS_RTS, 4));
	CHECK(DECODE("\xf2\x20\xe0\x12", M68K_INS_NOP, 4));
	CHECK(detail.m68k.operands[0].imm == 1 &&
	      detail.m68k.operands[1].imm == 2);
	CHECK(DECODE("\xf2\x00\xe0\x12", M68K_INS_RTS, 4));
	CHECK(DECODE("\xf3\x00\x00\x00\x00\x01", M68K_INS_NOP, 6));
	CHECK(DECODE("\xf3\x00\x00\x00\x00\x02", M68K_INS_INVALID, 0));

	/* Data-driven SwitchNode + field_check (fmt3 in {1, 2, 5}) */
	CHECK(DECODE("\xf6\x00\x05\x04", M68K_INS_NOP, 4));
	CHECK(detail.m68k.operands[0].imm == 5 &&
	      detail.m68k.operands[1].imm == 4);
	CHECK(DECODE("\xf6\x00\x03\x04", M68K_INS_RTS, 4));
	CHECK(DECODE("\xf6\x00\x05\x07", M68K_INS_RTS, 4));

	/* Non-detail fast path populates scratch printer_info */
	{
		cs_struct handle = { .mode = CS_MODE_M68K_CF_ISA_B,
				     .printer_info = &scratch_ext };
		cs_insn flat = { 0 };
		MCInst inst = { .csh = &handle, .flat_insn = &flat };
		uint16_t size = 0;
		const uint8_t bytes[2] = { 0x70, 0x09 };
		CHECK(M68K_getInstruction(0, bytes, sizeof(bytes), &inst, &size,
					  0x1000, NULL));
		CHECK(size == 2 && inst.address == 0x1000 &&
		      scratch_ext.operands[0].imm == 9);

		/* A reused slot may still have storage after detail is disabled. */
		const uint8_t branch[] = { 0xf2, 0x00, 0x20, 0x00, 0x00, 0x02 };
		flat.detail = &detail;
		detail.groups_count = 0;
		detail.m68k.op_count = 1;
		CHECK(M68K_getInstruction(0, branch, sizeof(branch), &inst,
					  &size, 0x1002, NULL));
		CHECK(inst.Opcode == M68K_INS_BRA && scratch_ext.op_count == 0);
		CHECK(detail.groups_count == 0 && detail.m68k.op_count == 1);
	}
	return 0;
}
