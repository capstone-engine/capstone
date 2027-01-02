/* Capstone Disassembly Engine */
/* M68K Backend by Daniel Collin <daniel@collin.com> 2015 */

#ifndef CS_M68KINSTPRINTER_H
#define CS_M68KINSTPRINTER_H

#include "capstone/capstone.h"
#include "../../MCInst.h"

struct SStream;

void M68K_printInst(MCInst *MI, struct SStream *O, void *Info);
const char *M68K_reg_name(csh handle, unsigned int reg);
void M68K_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id);
const char *M68K_insn_name(csh handle, unsigned int id);
const char *M68K_group_name(csh handle, unsigned int id);
#ifndef CAPSTONE_DIET
void M68K_reg_access(const cs_insn *insn, cs_regs regs_read,
		     uint8_t *regs_read_count, cs_regs regs_write,
		     uint8_t *regs_write_count);
#endif

#endif
