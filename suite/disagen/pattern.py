"""Bit-pattern, named/split bitfield, and field-set parsing utilities."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

_LIT_RE = re.compile(r"^[01.x_]+$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|-?\d+)$")
_FIELD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):(\d+)$")
_SLICE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\[(\d+)(?::(\d+))?\]$")
_CALL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$")
_OPERAND_RE = re.compile(
    r"^(?:(R|W|RW|NONE):)?([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?(?:\((.*)\))?$"
)
_RESERVED_PARAM_NAMES = frozenset({"ctx", "op", "raw", "val"})


def parse_operand_str(
    op_str: str, context: str = "operand"
) -> tuple[str | None, str, str | None, tuple[str, ...]]:
    """Parse '[R|W|RW|NONE:]<type>[.<subset>][(arg0, ...)]' into (access, base, subset, args)."""

    if not isinstance(op_str, str):
        raise ValueError(f"{context}: expected operand string, got {op_str!r}")
    m = _OPERAND_RE.match(op_str.strip())
    if not m:
        raise ValueError(f"{context}: invalid operand syntax '{op_str}'")
    access = m.group(1)
    base = m.group(2)
    subset = m.group(3)
    raw_args = m.group(4)
    if raw_args is None or not raw_args.strip():
        return access, base, subset, ()
    args: list[str] = []
    for part in raw_args.split(","):
        tok = part.strip()
        if not tok or "(" in tok or ")" in tok:
            raise ValueError(
                f"{context}: invalid operand argument '{part}' in '{op_str}'"
            )
        args.append(tok)
    return access, base, subset, tuple(args)


def parse_call_str(call_str: str, context: str = "call") -> tuple[str, tuple[str, ...]]:
    """Parse a call string like 'func(a, b)' or 'func()' into (name, args)."""

    if not isinstance(call_str, str):
        raise ValueError(f"{context}: expected call string, got {call_str!r}")
    m = _CALL_RE.match(call_str.strip())
    if not m:
        raise ValueError(f"{context}: invalid call syntax '{call_str}'")
    fn_name = m.group(1)
    raw_args = m.group(2).strip()
    if not raw_args:
        return fn_name, ()
    args: list[str] = []
    for part in raw_args.split(","):
        tok = part.strip()
        if not tok or "(" in tok or ")" in tok:
            raise ValueError(
                f"{context}: invalid call argument '{part}' in '{call_str}'"
            )
        args.append(tok)
    return fn_name, tuple(args)


@dataclass(frozen=True)
class FieldSegment:
    """One contiguous slice of a field inside a single encoding unit."""

    unit_idx: int
    src_lo: int
    dst_lo: int
    width: int


@dataclass(frozen=True)
class FieldSpec:
    """Named field assembled from one or more segments."""

    name: str
    width: int
    segments: tuple[FieldSegment, ...]


@dataclass(frozen=True)
class UnitPattern:
    """Bitmask/match constraint for a single fixed-width encoding unit."""

    bits: int
    byte_offset: int
    mask: int
    match: int


@dataclass(frozen=True)
class ParsedMatch:
    """Parsed sequence of encoding units and extracted named fields."""

    units: tuple[UnitPattern, ...]
    fields: dict[str, FieldSpec]


@dataclass(frozen=True)
class FieldSet:
    """Resolved set of legal integer values for a fixed-width field."""

    name: str
    width: int
    values: frozenset[int]
    complete: bool = True

    def require_complete(self, context: str) -> None:
        if not self.complete:
            raise ValueError(f"{context}: unexpanded field domain '{self.name}'")


@dataclass(frozen=True)
class OperandParam:
    """Typed extra parameter passed into a generated operand-type decoder."""

    name: str
    c_type: str


@dataclass(frozen=True)
class OperandCase:
    """One pattern-matched decoding case inside an operand type."""

    name: str
    unit: UnitPattern
    fields: dict[str, FieldSpec]
    call_fn: str
    call_args: tuple[str, ...]
    values: frozenset[int]


@dataclass(frozen=True)
class OperandTypeSpec:
    """ISA-generic composite operand type: pattern cases plus named subsets."""

    name: str
    bits: int
    params: tuple[OperandParam, ...]
    cases: tuple[OperandCase, ...]
    all_set: FieldSet
    subsets: dict[str, FieldSet]


@dataclass(frozen=True)
class AtomicOperandTypeSpec:
    """ISA-generic atomic operand type mapped directly to a C leaf function."""

    name: str
    call_fn: str
    arg_template: tuple[tuple[str, int | str], ...]
    arity: int


def _finalize_fields(
    raw_segments: dict[str, list[FieldSegment]], context: str
) -> dict[str, FieldSpec]:
    fields: dict[str, FieldSpec] = {}
    for name, segs in raw_segments.items():
        if not segs:
            continue
        covered: set[int] = set()
        max_bit = -1
        for seg in segs:
            if seg.dst_lo + seg.width > 32:
                raise ValueError(f"{context}: field '{name}' exceeds 32 bits")
            for bit in range(seg.dst_lo, seg.dst_lo + seg.width):
                if bit in covered:
                    raise ValueError(f"{context}: field '{name}' overlaps at bit {bit}")
                covered.add(bit)
                if bit > max_bit:
                    max_bit = bit
        expected = set(range(max_bit + 1))
        if covered != expected:
            missing = sorted(expected - covered)
            raise ValueError(f"{context}: field '{name}' has missing bit(s) {missing}")
        ordered = tuple(sorted(segs, key=lambda s: (s.dst_lo, s.unit_idx, s.src_lo)))
        fields[name] = FieldSpec(name=name, width=max_bit + 1, segments=ordered)
    return fields


def parse_unit_tokens(
    pattern_str: str,
    unit_idx: int,
    byte_offset: int,
    fields_acc: dict[str, list[FieldSegment]],
    context: str = "pattern",
    allowed_widths: tuple[int, ...] = (8, 16, 32),
) -> UnitPattern:
    """Parse one whitespace-tokenized encoding unit pattern."""

    tokens = pattern_str.strip().split()
    if not tokens:
        raise ValueError(f"{context}: empty unit pattern")

    total_bits = 0
    bit_entries: list[tuple[str, int, int, int | None, str | None]] = []
    # Entry types:
    #   ("lit", bit_count, mask, match, None)
    #   ("seg", width, dst_lo, None, field_name)
    for tok in tokens:
        if _LIT_RE.match(tok):
            raw = tok.replace("_", "")
            if not raw:
                continue
            m = 0
            v = 0
            for ch in raw:
                m <<= 1
                v <<= 1
                if ch == "0":
                    m |= 1
                elif ch == "1":
                    m |= 1
                    v |= 1
            bit_entries.append(("lit", len(raw), m, v, None))
            total_bits += len(raw)
            continue

        mf = _FIELD_RE.match(tok)
        if mf:
            fname = mf.group(1)
            width = int(mf.group(2))
            if width <= 0:
                raise ValueError(f"{context}: field '{fname}' must have positive width")
            bit_entries.append(("seg", width, 0, None, fname))
            total_bits += width
            continue

        ms = _SLICE_RE.match(tok)
        if ms:
            fname = ms.group(1)
            hi = int(ms.group(2))
            lo = int(ms.group(3)) if ms.group(3) is not None else hi
            if lo > hi:
                raise ValueError(f"{context}: invalid slice '{tok}' (lo > hi)")
            width = hi - lo + 1
            bit_entries.append(("seg", width, lo, None, fname))
            total_bits += width
            continue

        raise ValueError(f"{context}: unrecognized pattern token '{tok}'")

    if total_bits not in allowed_widths:
        raise ValueError(
            f"{context}: unit[{unit_idx}] '{pattern_str}' width {total_bits} "
            f"not in allowed widths {allowed_widths}"
        )

    mask = 0
    match = 0
    cursor = total_bits
    for kind, width, a, b, fname in bit_entries:
        cursor -= width
        if kind == "lit":
            assert b is not None
            mask |= a << cursor
            match |= b << cursor
        else:
            assert fname is not None
            fields_acc.setdefault(fname, []).append(
                FieldSegment(
                    unit_idx=unit_idx,
                    src_lo=cursor,
                    dst_lo=a,
                    width=width,
                )
            )

    return UnitPattern(
        bits=total_bits,
        byte_offset=byte_offset,
        mask=mask,
        match=match,
    )


def parse_match_units(
    unit_strings: list[str],
    expected_first_bits: int | None = None,
    base_unit_idx: int = 0,
    base_byte_offset: int = 0,
    context: str = "match",
) -> ParsedMatch:
    """Parse a list of unit patterns and validate all named/split fields."""

    if not unit_strings:
        raise ValueError(f"{context}: units list must be non-empty")

    units: list[UnitPattern] = []
    fields_acc: dict[str, list[FieldSegment]] = {}
    offset = base_byte_offset

    for local_idx, pat in enumerate(unit_strings):
        up = parse_unit_tokens(
            pat,
            unit_idx=base_unit_idx + local_idx,
            byte_offset=offset,
            fields_acc=fields_acc,
            context=context,
        )
        if (
            local_idx == 0
            and expected_first_bits is not None
            and up.bits != expected_first_bits
        ):
            raise ValueError(
                f"{context}: units[0] width {up.bits} != expected {expected_first_bits}"
            )
        units.append(up)
        offset += up.bits // 8

    return ParsedMatch(
        units=tuple(units),
        fields=_finalize_fields(fields_acc, context),
    )


def merge_fields(
    *field_maps: dict[str, FieldSpec], context: str = "fields"
) -> dict[str, FieldSpec]:
    """Merge multiple disjoint field maps."""

    merged: dict[str, FieldSpec] = {}
    for fmap in field_maps:
        for name, spec in fmap.items():
            if name in merged:
                raise ValueError(f"{context}: duplicate field name '{name}'")
            merged[name] = spec
    return merged


def extract_field_py(
    field: FieldSpec, unit_vals: Mapping[int, int] | Sequence[int]
) -> int:
    """Evaluate a field from a mapping of unit_idx -> unit integer value."""

    val = 0
    for seg in field.segments:
        raw = unit_vals[seg.unit_idx]
        mask = (1 << seg.width) - 1
        chunk = (raw >> seg.src_lo) & mask
        val |= chunk << seg.dst_lo
    return val


def field_extract_key(
    field: FieldSpec, unit_slot_map: dict[int, str]
) -> tuple[tuple[str, int, int, int], ...]:
    """Canonical hashable representation of a field extraction for shape dedup."""

    return tuple(
        (unit_slot_map[s.unit_idx], s.src_lo, s.dst_lo, s.width) for s in field.segments
    )


def emit_field_extract_c(field: FieldSpec, unit_vars: dict[int, str]) -> str:
    """Compile a field extraction into a parenthesized unsigned C99 expression."""

    parts: list[str] = []
    for seg in field.segments:
        var = unit_vars[seg.unit_idx]
        mask = (1 << seg.width) - 1
        if seg.src_lo == 0:
            term = f"({var} & 0x{mask:x}u)"
        else:
            term = f"(({var} >> {seg.src_lo}u) & 0x{mask:x}u)"
        if seg.dst_lo > 0:
            term = f"({term} << {seg.dst_lo}u)"
        parts.append(term)
    if len(parts) == 1:
        return parts[0]
    return "(" + " | ".join(parts) + ")"


def _expand_unit_values(unit: UnitPattern, bits: int) -> frozenset[int]:
    wild_bits = [b for b in range(bits) if not ((unit.mask >> b) & 1)]
    if len(wild_bits) > 12:
        return frozenset()
    vals: set[int] = set()
    for combo in range(1 << len(wild_bits)):
        v = unit.match
        for idx, bpos in enumerate(wild_bits):
            if (combo >> idx) & 1:
                v |= 1 << bpos
        vals.add(v)
    return frozenset(vals)


def _resolve_subsets(
    owner_name: str,
    bits: int,
    base_vals: dict[str, frozenset[int]],
    all_vals: frozenset[int],
    raw_subsets: dict,
    ctx: str,
) -> dict[str, FieldSet]:
    resolved: dict[str, FieldSet] = {}
    visiting: set[str] = set()

    incomplete: set[str] = set()

    def eval_ref(item: str, sctx: str, current_subset: str) -> frozenset[int]:
        if item in raw_subsets and not (item == current_subset and item in base_vals):
            subset = resolve_subset(item)
            if not subset.complete:
                incomplete.add(current_subset)
            return subset.values
        if item not in base_vals:
            raise ValueError(f"{sctx}: unknown value or subset '{item}'")
        # A single pattern always has a witness. An empty expansion means
        # _expand_unit_values hit its wildcard limit, not the empty domain.
        if not base_vals[item]:
            incomplete.add(current_subset)
        return base_vals[item]

    def resolve_subset(sname: str) -> FieldSet:
        if sname in resolved:
            return resolved[sname]
        if sname in visiting:
            raise ValueError(f"{ctx}: circular subset reference '{sname}'")
        visiting.add(sname)
        sctx = f"{ctx}.subsets.{sname}"
        sdef = raw_subsets[sname]
        if isinstance(sdef, list):
            if not sdef:
                raise ValueError(f"{sctx}: empty subset list")
            vals: set[int] = set()
            for item in sdef:
                vals.update(eval_ref(item, sctx, sname))
        elif isinstance(sdef, dict):
            base = sdef.get("from")
            if base is None:
                vals = set(all_vals)
                if not all(base_vals.values()):
                    incomplete.add(sname)
            elif base == "*":
                if bits > 12:
                    raise ValueError(
                        f"{sctx}: wildcard base '*' not supported for bits > 12"
                    )
                vals = set(range(1 << bits))
            else:
                vals = set(eval_ref(base, f"{sctx}.from", sname))
            for item in sdef.get("include", ()):
                vals.update(eval_ref(item, f"{sctx}.include", sname))
            for item in sdef.get("exclude", ()):
                vals.difference_update(eval_ref(item, f"{sctx}.exclude", sname))
        else:
            raise ValueError(f"{sctx}: expected list or dict")
        visiting.remove(sname)
        fset = FieldSet(
            name=f"{owner_name}.{sname}",
            width=bits,
            values=frozenset(vals),
            complete=sname not in incomplete,
        )
        resolved[sname] = fset
        return fset

    for sname in raw_subsets:
        resolve_subset(sname)
    return resolved


def _declare_field_sets(
    type_sets: dict[str, FieldSet],
    base: FieldSet,
    subsets: dict[str, FieldSet],
    raw: dict[str, object],
    context: str,
) -> None:
    type_sets[base.name] = base
    for fset in subsets.values():
        if fset.name in raw or fset.name in type_sets:
            raise ValueError(f"{context}: duplicate field set name '{fset.name}'")
        type_sets[fset.name] = fset


def _field_set_width(cfg: dict[str, object], context: str) -> int:
    bits = cfg.get("bits")
    if type(bits) is not int or not 1 <= bits <= 32:
        raise ValueError(f"{context}: bits must be an integer in 1..32 (got {bits!r})")
    return bits


def resolve_bit_sets(raw: dict) -> dict[str, FieldSet]:
    """Resolve raw bit_sets into named FieldSets (and subsets) for match.constrain."""

    type_sets: dict[str, FieldSet] = {}
    for bs_name, cfg in raw.items():
        ctx = f"bit_sets.{bs_name}"
        if not isinstance(cfg, dict):
            raise ValueError(f"{ctx}: expected mapping")
        unknown_keys = set(cfg) - {"bits", "values", "subsets"}
        if unknown_keys:
            raise ValueError(f"{ctx}: unknown key(s) {sorted(unknown_keys)}")
        bits = _field_set_width(cfg, ctx)

        raw_values = cfg.get("values")
        if not isinstance(raw_values, dict) or not raw_values:
            raise ValueError(f"{ctx}: values must be a non-empty mapping")

        prev_units: list[tuple[str, UnitPattern]] = []
        val_map: dict[str, frozenset[int]] = {}
        for vname, pat_str in raw_values.items():
            vctx = f"{ctx}.values.{vname}"
            if not isinstance(pat_str, str):
                raise ValueError(f"{vctx}: expected pattern string")
            acc: dict[str, list[FieldSegment]] = {}
            unit = parse_unit_tokens(
                pat_str,
                unit_idx=0,
                byte_offset=0,
                fields_acc=acc,
                context=vctx,
                allowed_widths=(bits,),
            )
            if acc:
                raise ValueError(f"{vctx}: bit_set value pattern cannot define fields")
            for prev_name, prev_unit in prev_units:
                common = unit.mask & prev_unit.mask
                if (unit.match & common) == (prev_unit.match & common):
                    raise ValueError(
                        f"{ctx}: values '{prev_name}' and '{vname}' overlap"
                    )
            prev_units.append((vname, unit))
            val_map[vname] = _expand_unit_values(unit, bits)

        all_vals = frozenset().union(*val_map.values())
        all_set = FieldSet(bs_name, bits, all_vals, complete=all(val_map.values()))
        resolved_subsets = _resolve_subsets(
            bs_name, bits, val_map, all_vals, cfg.get("subsets", {}), ctx
        )
        _declare_field_sets(type_sets, all_set, resolved_subsets, raw, ctx)

    return type_sets


def resolve_operand_types(
    raw: dict,
    enum_symbols: set[str] | frozenset[str] = frozenset(),
) -> tuple[
    dict[str, OperandTypeSpec],
    dict[str, AtomicOperandTypeSpec],
    dict[str, FieldSet],
]:
    """Resolve raw operand_types into composite specs, atomic specs, and FieldSets."""

    operand_types: dict[str, OperandTypeSpec] = {}
    atomic_types: dict[str, AtomicOperandTypeSpec] = {}
    type_sets: dict[str, FieldSet] = {}

    for ot_name, cfg in raw.items():
        ctx = f"operand_types.{ot_name}"
        if not isinstance(cfg, dict):
            raise ValueError(f"{ctx}: expected mapping")
        if "call" in cfg:
            if set(cfg) - {"call"}:
                raise ValueError(f"{ctx}: atomic operand type may only specify 'call'")
            call_fn, call_args = parse_call_str(cfg["call"], ctx)
            param_indices: dict[str, int] = {}
            arg_template: list[tuple[str, int | str]] = []
            for tok in call_args:
                if _INT_RE.match(tok) or tok in enum_symbols:
                    arg_template.append(("const", tok))
                elif _IDENT_RE.match(tok):
                    pidx = param_indices.setdefault(tok, len(param_indices))
                    arg_template.append(("param", pidx))
                else:
                    raise ValueError(
                        f"{ctx}: invalid call argument '{tok}' in '{cfg['call']}'"
                    )
            atomic_types[ot_name] = AtomicOperandTypeSpec(
                name=ot_name,
                call_fn=call_fn,
                arg_template=tuple(arg_template),
                arity=len(param_indices),
            )
            continue
        bits = _field_set_width(cfg, ctx)

        params: list[OperandParam] = []
        seen_params: set[str] = set()
        for pdef in cfg.get("params", ()):
            pname = pdef["name"]
            ptype = pdef["c_type"]
            if pname in _RESERVED_PARAM_NAMES:
                raise ValueError(f"{ctx}: param name '{pname}' is reserved")
            if pname in seen_params:
                raise ValueError(f"{ctx}: duplicate param name '{pname}'")
            seen_params.add(pname)
            params.append(OperandParam(name=pname, c_type=ptype))

        raw_cases = cfg.get("cases")
        if not isinstance(raw_cases, dict) or not raw_cases:
            raise ValueError(f"{ctx}: cases must be a non-empty mapping")

        cases: list[OperandCase] = []
        case_vals: dict[str, frozenset[int]] = {}
        for cname, cdef in raw_cases.items():
            cctx = f"{ctx}.cases.{cname}"
            if (
                not isinstance(cdef, dict)
                or "pattern" not in cdef
                or "call" not in cdef
            ):
                raise ValueError(f"{cctx}: requires 'pattern' and 'call'")
            acc: dict[str, list[FieldSegment]] = {}
            unit = parse_unit_tokens(
                cdef["pattern"],
                unit_idx=0,
                byte_offset=0,
                fields_acc=acc,
                context=cctx,
                allowed_widths=(bits,),
            )
            fields = _finalize_fields(acc, cctx)
            call_fn, call_args = parse_call_str(cdef["call"], cctx)
            for prev in cases:
                common = unit.mask & prev.unit.mask
                if (unit.match & common) == (prev.unit.match & common):
                    raise ValueError(
                        f"{ctx}: cases '{prev.name}' and '{cname}' overlap"
                    )
            values = _expand_unit_values(unit, bits)
            cases.append(
                OperandCase(
                    name=cname,
                    unit=unit,
                    fields=fields,
                    call_fn=call_fn,
                    call_args=call_args,
                    values=values,
                )
            )
            case_vals[cname] = values

        all_vals = frozenset().union(*(c.values for c in cases))
        all_set = FieldSet(ot_name, bits, all_vals, complete=all(case_vals.values()))
        resolved_subsets = _resolve_subsets(
            ot_name, bits, case_vals, all_vals, cfg.get("subsets", {}), ctx
        )

        operand_types[ot_name] = OperandTypeSpec(
            name=ot_name,
            bits=bits,
            params=tuple(params),
            cases=tuple(cases),
            all_set=all_set,
            subsets=resolved_subsets,
        )
        _declare_field_sets(type_sets, all_set, resolved_subsets, raw, ctx)

    return operand_types, atomic_types, type_sets


def emit_field_set_check_c(fset: FieldSet, var_expr: str) -> str:
    """Emit a compact C99 boolean expression testing membership in fset."""

    fset.require_complete("C field set check")
    domain_size = 1 << fset.width
    if len(fset.values) == domain_size:
        return "true"
    if not fset.values:
        return "false"
    if fset.width <= 6:
        bitmask = 0
        for v in fset.values:
            bitmask |= 1 << v
        return f"(((0x{bitmask:016x}ull >> ({var_expr})) & 1u) != 0)"
    # Fallback for wider field sets: compact equality chain over values or complement.
    if len(fset.values) * 2 > domain_size:
        checks = " && ".join(
            f"(({var_expr}) != 0x{v:x}u)"
            for v in range(domain_size)
            if v not in fset.values
        )
        return f"({checks})"
    checks = " || ".join(f"(({var_expr}) == 0x{v:x}u)" for v in sorted(fset.values))
    return f"({checks})"
