"""CLI entry point for the ISA-generic disassembler compiler."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .codegen_c import emit_disassembler_inc, emit_print_tables_inc
from .spec import load_arch_spec
from .verify import build_and_verify


def _check_or_write(path: Path, content: str, check: bool) -> bool:
    if check:
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            print(
                f"ERROR: {path} is out of date. Run suite/disagen.",
                file=sys.stderr,
            )
            return False
        print(f"OK: {path} is up to date.")
        return True
    path.write_text(content, encoding="utf-8")
    return True


def add_spec_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", type=Path, required=True, help="Path to arch.json")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate C99 disassembler tables and dispatch from JSON specs."
    )
    add_spec_arguments(parser)
    parser.add_argument(
        "--output", type=Path, required=True, help="Output .inc disassembler path"
    )
    parser.add_argument(
        "--print-output",
        type=Path,
        default=None,
        help="Optional output .inc print tables path",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated files are up to date without modifying them",
    )
    args = parser.parse_args()

    if args.print_output is not None and (
        args.output.resolve() == args.print_output.resolve()
        or (
            args.output.exists()
            and args.print_output.exists()
            and args.output.samefile(args.print_output)
        )
    ):
        parser.error("--output and --print-output must be different files")

    spec = load_arch_spec(args.spec.resolve(), args.root.resolve())
    verified = build_and_verify(spec)
    disasm_src, num_shapes = emit_disassembler_inc(spec, verified)

    ok = _check_or_write(args.output, disasm_src, args.check)
    print_src = ""
    if args.print_output is not None:
        print_src = emit_print_tables_inc(spec)
        ok = _check_or_write(args.print_output, print_src, args.check) and ok

    if args.check:
        return 0 if ok else 1

    print(
        f"Generated {args.output}: "
        f"{len(verified.sorted_rules)} rules, "
        f"{len(verified.nodes)} switch nodes, "
        f"{len(verified.sub_refs)} sub-refs, "
        f"{len(spec.operand_types)} operand types, "
        f"{num_shapes} unique shapes, "
        f"{len(verified.tail_pool)} tail checks, "
        f"{len(verified.chains)} chain words, "
        f"{len(verified.unique_pages)} unique pages, "
        f"{args.output.stat().st_size} bytes"
    )
    if args.print_output is not None:
        summary = ", ".join(
            f"{len(spec.enums.get(k, []))} {k}" for k in spec.enum_names
        )
        fmt_info = (
            f", {len(spec.print_formats)} print formats" if spec.print_formats else ""
        )
        print(
            f"Generated {args.print_output}: "
            f"{summary}{fmt_info}, "
            f"{args.print_output.stat().st_size} bytes"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
