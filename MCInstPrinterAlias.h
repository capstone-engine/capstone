// SPDX-License-Identifier: BSD-3

#ifndef CS_MCINSTPRINTERALIAS_H
#define CS_MCINSTPRINTERALIAS_H

#include "MCInst.h"
#include "SStream.h"

// The generated alias printer always returns false in Diet builds.
// Skip its unused operand printers and predicates as well.
#ifdef CAPSTONE_DIET
static bool printAliasInstr(MCInst *MI, uint64_t Address, SStream *OS)
{
	return false;
}
#else
#define PRINT_ALIAS_INSTR
static void printCustomAliasOperand(MCInst *MI, uint64_t Address,
				    unsigned OpIdx, unsigned PrintMethodIdx,
				    SStream *OS);
#endif

#endif
