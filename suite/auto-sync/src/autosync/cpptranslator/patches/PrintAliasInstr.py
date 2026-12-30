# Copyright © 2026 Wu ChenXu <kabeor00@gmail.com>
# SPDX-License-Identifier: BSD-3

from tree_sitter import Node

from autosync.cpptranslator.patches.Patch import Patch


class PrintAliasInstr(Patch):
    """Let Capstone select the alias printer for the current build."""

    def get_search_pattern(self) -> str:
        return (
            "((preproc_def name: (identifier) @name !value) @print_alias_instr "
            '(#eq? @name "PRINT_ALIAS_INSTR"))'
        )

    def get_main_capture_name(self) -> str:
        return "print_alias_instr"

    def get_patch(self, captures: [(Node, str)], src: bytes, **kwargs) -> bytes:
        # Includes drops AArch64's second writer. Drop its macro too.
        writer = captures[0][0].next_named_sibling
        if writer is None or writer.type != "preproc_include":
            return b""
        return b'#include "../../CSAliasPrinter.h"\n'
