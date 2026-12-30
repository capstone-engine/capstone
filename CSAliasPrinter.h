// Copyright © 2026 Wu ChenXu <kabeor00@gmail.com>
// SPDX-License-Identifier: BSD-3

/// \file
/// \brief Configure alias printing for Capstone's generated assembly writers.
///
/// Include this header before the target's GenAsmWriter.inc. In Diet builds,
/// printAliasInstr() always reports no match, so we can omit the generated
/// alias tables, operand printers and predicates.

#ifndef CS_ALIAS_PRINTER_H
#define CS_ALIAS_PRINTER_H

#include "MCInst.h"
#include "SStream.h"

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

#endif // CS_ALIAS_PRINTER_H
