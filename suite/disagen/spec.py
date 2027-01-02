"""Generic architecture spec loader and validator for disagen."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .pattern import (
    AtomicOperandTypeSpec,
    FieldSet,
    FieldSpec,
    OperandTypeSpec,
    UnitPattern,
    merge_fields,
    parse_call_str,
    parse_match_units,
    parse_operand_str,
    resolve_bit_sets,
    resolve_operand_types,
)

_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|-?\d+)$")
_C_ENUM_DECL_RE = re.compile(r"([A-Za-z_][A-Za-z_0-9]*)(?:\s*=\s*(.*))?", re.S)
_C_INT_RE = re.compile(
    r"([+-]?)\s*(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)"
    r"([uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?"
)
_C_QUOTED = r'"(?:\\.|[^"\\])*"' + r"|'(?:\\.|[^'\\])*'"
_C_COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*|" + _C_QUOTED, re.S)
_C_ENUM_DELIM_RE = re.compile(_C_QUOTED + r"|[(){}\[\],]", re.S)
_PRINT_OP_RE = re.compile(r"\$(\d+)(?::([A-Za-z_][A-Za-z0-9_]*))?")
_ACCESS_VAL = {"NONE": 0, "R": 1, "W": 2, "RW": 3}
_MAX_PACKED_OPERANDS = 8  # Two access bits per operand in a uint16_t.
_MAX_INSN_ID = 0xFFFF  # The generated descriptor and opcode use uint16_t.


@dataclass(frozen=True)
class CallSpec:
    decoder: str
    args: tuple[str, ...]
    access: str | None = None


@dataclass(frozen=True)
class InsnExpr:
    kind: str  # "fixed", "table", "enum_offset"
    value: str
    index: str | None = None


@dataclass(frozen=True)
class PrintToken:
    kind: str  # "lit" or "op"
    text: str = ""
    op_idx: int = 0
    formatter: str | None = None


@dataclass(frozen=True)
class PrintFormatSpec:
    fmt_id: int
    tokens: tuple[PrintToken, ...]


@dataclass(frozen=True)
class PrintConfig:
    operand_fn: str | None
    separator: str
    tables: dict[str, tuple[str, ...]]
    formatters: dict[str, str]


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    source_file: str
    units: tuple[UnitPattern, ...]
    ext_units: tuple[UnitPattern, ...]
    fields: dict[str, FieldSpec]
    constrain: tuple[tuple[FieldSpec, str], ...]
    tail_mode: str  # "NONE", "HARD", "HARD_FIRST", "SOFT"
    req_features: tuple[str, ...]
    exc_features: tuple[str, ...]
    refines: tuple[str, ...]
    exclusive: bool
    fallback: bool
    invalid_action: str  # "FALLBACK", "UNDECODED"
    action_kind: str  # "operands", "fallback", "none"
    op_calls: tuple[CallSpec, ...]
    post_call: CallSpec | None
    insn_expr: InsnExpr | None
    size: int
    op_count: int
    op_access: int
    groups: tuple[str, ...]
    print_fmt: int = 0


@dataclass(frozen=True)
class TableSpec:
    name: str
    kind: str  # "array_scalar", "map"
    c_name: str
    c_type: str
    raw: dict


@dataclass(frozen=True)
class EnumNameSpec:
    enum_key: str
    c_name: str
    kind: str  # "array" or "name_map"
    strip_prefix: str
    invalid: str | None


@dataclass
class ArchSpec:
    target: dict
    encoding: dict
    enums: dict[str, list[str]]
    enum_values: dict[str, int]
    enum_sets: dict[str, set[str]]
    all_enum_symbols: set[str]
    feature_bits: dict[str, str]
    feature_implies: dict[str, list[str]]
    feature_groups: dict[str, list[str]]
    profiles: dict[str, list[str]]
    groups: dict[str, str]
    group_bits: dict[str, tuple[str, int]]
    operand_types: dict[str, OperandTypeSpec]
    atomic_operand_types: dict[str, AtomicOperandTypeSpec]
    bit_sets: set[str]
    type_sets: dict[str, FieldSet]
    tables: dict[str, TableSpec]
    rules: list[RuleSpec]
    enum_names: dict[str, EnumNameSpec]
    print_cfg: PrintConfig | None
    print_formats: list[PrintFormatSpec]


def _c_enum_items(body: str) -> Iterator[str]:
    start = depth = 0
    for match in _C_ENUM_DELIM_RE.finditer(body):
        token = match[0]
        if token in ("(", "{", "["):
            depth += 1
        elif token in (")", "}", "]"):
            depth -= 1
        elif token == "," and depth == 0:
            yield body[start : match.start()].strip()
            start = match.end()
    yield body[start:].strip()


def _c_enum_literal(expr: str) -> int | None:
    match = _C_INT_RE.fullmatch(expr.strip())
    if match is None:
        return None
    sign, literal, suffix = match.groups()
    radix = 16 if literal.lower().startswith("0x") else 8 if literal[0] == "0" else 10
    value = int(literal, radix)
    if sign == "-":
        # Negating an unsigned constant wraps at its C type's width. Unsuffixed
        # hex/octal constants may also be unsigned depending on the target.
        if "u" in (suffix or "").lower() or (radix != 10 and value > 0x7FFF):
            return None
        return -value
    return value


def _parse_header_enums(
    header_path: Path, enum_specs: dict[str, str]
) -> tuple[dict[str, list[str]], dict[str, int]]:
    text = _C_COMMENT_RE.sub(
        lambda m: " " if m[0].startswith("/") else m[0],
        header_path.read_text(encoding="utf-8"),
    )
    out: dict[str, list[str]] = {}
    values: dict[str, int] = {}
    for key, c_name in enum_specs.items():
        m = re.search(
            rf"typedef\s+enum\s+{re.escape(c_name)}\s*\{{(.*?)\}}\s*{re.escape(c_name)}\s*;",
            text,
            re.S,
        )
        if not m:
            raise ValueError(
                f"Could not locate enum '{c_name}' in header '{header_path}'"
            )
        items: list[str] = []
        next_value: int | None = 0
        for tok in _c_enum_items(m.group(1)):
            if not tok:
                continue
            decl = _C_ENUM_DECL_RE.fullmatch(tok)
            if decl is None:
                raise ValueError(
                    f"{header_path}: invalid declaration in enum '{c_name}': {tok!r}"
                )
            ident, initializer = decl.groups()
            value = next_value if initializer is None else _c_enum_literal(initializer)
            next_value = None if value is None else value + 1
            if ident.endswith("_ENDING"):
                continue
            items.append(ident)
            if value is not None:
                values[ident] = value
        out[key] = items
    return out, values


def parse_header_enums(
    header_path: Path, enum_specs: dict[str, str]
) -> dict[str, list[str]]:
    return _parse_header_enums(header_path, enum_specs)[0]


def _enum_offset_limits(symbols: list[str], values: dict[str, int]) -> dict[str, int]:
    # The oracle indexes the declaration-order names. Only a proven consecutive
    # run can use that position as an offset from a C enum value.
    limits: dict[str, int] = {}
    next_value: int | None = None
    count = 0
    for symbol in reversed(symbols):
        value = values.get(symbol)
        if value is None:
            count = 0
        elif next_value == value + 1:
            count += 1
        else:
            count = 1
        limits[symbol] = count
        next_value = value
    return limits


def _validate_insn_id(symbol: str, values: dict[str, int], context: str) -> None:
    value = values.get(symbol)
    if value is None:
        raise ValueError(
            f"{context}: cannot prove numeric value for insn enum '{symbol}'"
        )
    if not 0 <= value <= _MAX_INSN_ID:
        raise ValueError(
            f"{context}: insn enum '{symbol}' value {value} out of range for uint16_t"
        )


def expand_feature_expr(
    names: list[str], groups: dict[str, list[str]], valid_bits: set[str]
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for name in names:
        items = groups.get(name, [name])
        for item in items:
            if item not in valid_bits:
                raise ValueError(f"Unknown feature name '{item}' (from '{name}')")
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def expand_feature_closure(names: list[str], implies: dict[str, list[str]]) -> set[str]:
    result = set(names)
    changed = True
    while changed:
        changed = False
        for name in list(result):
            for imp in implies.get(name, []):
                if imp not in result:
                    result.add(imp)
                    changed = True
    return result


def _normalize_feature_implies(
    implies: dict[str, list[str]], valid_bits: set[str]
) -> dict[str, list[str]]:
    for source, targets in implies.items():
        if source not in valid_bits:
            raise ValueError(f"features.implies: unknown source feature '{source}'")
        for target in targets:
            if target not in valid_bits:
                raise ValueError(
                    f"features.implies.{source}: unknown implied feature '{target}'"
                )

    normalized: dict[str, list[str]] = {}
    for source in implies:
        # Keep direct implications in declaration order, then follow indirect edges.
        reachable = [source]
        seen = {source}
        for feature in reachable:
            for implied in implies.get(feature, ()):
                if implied not in seen:
                    seen.add(implied)
                    reachable.append(implied)
        if len(reachable) > 1:
            normalized[source] = reachable[1:]
    return normalized


def _validate_operand_count(count: int, capacity: int, context: str) -> int:
    if type(count) is not int or count < 0:
        raise ValueError(f"{context}: op_count must be a non-negative integer")
    if count > capacity:
        raise ValueError(
            f"{context}: op_count {count} exceeds operand capacity {capacity}"
        )
    if count > _MAX_PACKED_OPERANDS:
        raise ValueError(
            f"{context}: op_count {count} exceeds packed access capacity "
            f"{_MAX_PACKED_OPERANDS}"
        )
    return count


def _encode_access(
    items: list[str] | tuple[str, ...], context: str, *, op_count: int | None = None
) -> int:
    if not isinstance(items, (list, tuple)):
        raise ValueError(f"{context}: access must be a list")
    if op_count is not None and len(items) != op_count:
        raise ValueError(
            f"{context}: access list length {len(items)} does not match op_count {op_count}"
        )
    if len(items) > _MAX_PACKED_OPERANDS:
        raise ValueError(
            f"{context}: access list exceeds packed access capacity {_MAX_PACKED_OPERANDS}"
        )
    val = 0
    for idx, acc in enumerate(items):
        if not isinstance(acc, str) or acc not in _ACCESS_VAL:
            raise ValueError(f"{context}: invalid access '{acc}'")
        val |= _ACCESS_VAL[acc] << (idx * 2)
    return val


def _is_int_literal(tok: str) -> bool:
    return bool(_INT_RE.match(tok))


def _validate_arg(
    tok: str,
    fields: dict[str, FieldSpec],
    all_enum_symbols: set[str],
    allow_size: bool,
    context: str,
) -> None:
    if tok in fields or tok in all_enum_symbols:
        return
    if allow_size and tok == "size":
        return
    if _is_int_literal(tok):
        return
    raise ValueError(f"{context}: unknown argument symbol '{tok}'")


def _parse_tables(
    raw_tables: dict,
    enum_sets: dict[str, set[str]],
    enum_c_types: dict[str, str],
) -> dict[str, TableSpec]:
    tables: dict[str, TableSpec] = {}
    for name, cfg in raw_tables.items():
        if not isinstance(cfg, dict):
            raise ValueError(f"table '{name}': expected mapping")
        kind = cfg.get("kind")
        if kind == "array":
            unknown = set(cfg) - {"kind", "c_name", "value_type", "c_type", "entries"}
            if unknown:
                raise ValueError(f"table '{name}': unknown key(s) {sorted(unknown)}")
            for req in ("c_name", "value_type", "entries"):
                if req not in cfg:
                    raise ValueError(f"table '{name}': missing required key '{req}'")
            vtype = cfg["value_type"]
            entries = cfg["entries"]
            if not isinstance(entries, list):
                raise ValueError(f"table '{name}': entries must be an array")
            if vtype == "insn" and vtype not in enum_sets:
                raise ValueError(f"table '{name}': no insn enum is declared")
            for idx, val in enumerate(entries):
                if vtype in enum_sets and (
                    not isinstance(val, str) or val not in enum_sets[vtype]
                ):
                    raise ValueError(f"table '{name}[{idx}]': unknown enum '{val}'")
            c_type = cfg.get("c_type") or enum_c_types.get(vtype, "uint16_t")
            tables[name] = TableSpec(
                name=name,
                kind="array_scalar",
                c_name=cfg["c_name"],
                c_type=c_type,
                raw=cfg,
            )
        elif kind == "map":
            unknown = set(cfg) - {
                "kind",
                "c_name",
                "value_type",
                "c_type",
                "key_type",
                "default",
                "entries",
            }
            if unknown:
                raise ValueError(f"table '{name}': unknown key(s) {sorted(unknown)}")
            for req in ("c_name", "value_type", "default", "entries"):
                if req not in cfg:
                    raise ValueError(f"table '{name}': missing required key '{req}'")
            vtype = cfg["value_type"]
            default_val = cfg["default"]
            if vtype in enum_sets and (
                not isinstance(default_val, str) or default_val not in enum_sets[vtype]
            ):
                raise ValueError(
                    f"table '{name}.default': unknown enum '{default_val}'"
                )
            entries = cfg["entries"]
            if not isinstance(entries, dict):
                raise ValueError(f"table '{name}': entries must be a mapping")
            key_type = cfg.get("key_type", "uint16_t")
            if not isinstance(key_type, str):
                raise ValueError(f"table '{name}': key_type must be a C type name")
            key_type_match = re.fullmatch(r"(u?)int(8|16|32|64)_t", key_type)
            key_bits = (
                int(key_type_match[2]) - (not key_type_match[1])
                if key_type_match
                else 64
            )
            normalized_entries = {}
            for k, val in entries.items():
                try:
                    key = int(k, 0)
                except ValueError as exc:
                    raise ValueError(
                        f"table '{name}': invalid integer key '{k}'"
                    ) from exc
                if not 0 <= key < 1 << key_bits:
                    raise ValueError(
                        f"table '{name}': key '{k}' out of range for {key_type}"
                    )
                # Keep the entry keys as strings for raw table consumers.
                normalized_key = str(key)
                if normalized_key in normalized_entries:
                    raise ValueError(f"table '{name}': duplicate integer key '{k}'")
                if vtype in enum_sets and (
                    not isinstance(val, str) or val not in enum_sets[vtype]
                ):
                    raise ValueError(f"table '{name}[{k}]': unknown enum '{val}'")
                normalized_entries[normalized_key] = val
            c_type = cfg.get("c_type") or enum_c_types.get(vtype, "int")
            tables[name] = TableSpec(
                name=name,
                kind="map",
                c_name=cfg["c_name"],
                c_type=c_type,
                raw={**cfg, "entries": normalized_entries},
            )
        else:
            raise ValueError(f"table '{name}': unsupported kind '{kind}'")
    return tables


def _parse_print_template(
    tmpl: str,
    op_count: int,
    print_cfg: PrintConfig | None,
    context: str,
) -> tuple[PrintToken, ...]:
    if not isinstance(tmpl, str):
        raise ValueError(f"{context}: expected print template string")
    if print_cfg is None or not print_cfg.operand_fn:
        raise ValueError(
            f"{context}: rule specifies 'print' but arch.print.operand_fn is not configured"
        )
    tokens: list[PrintToken] = []
    lit_buf: list[str] = []
    i = 0
    n = len(tmpl)
    while i < n:
        if tmpl[i] == "$":
            if i + 1 < n and tmpl[i + 1] == "$":
                lit_buf.append("$")
                i += 2
                continue
            m = _PRINT_OP_RE.match(tmpl, i)
            if not m:
                raise ValueError(
                    f"{context}: invalid print placeholder near '{tmpl[i:]}'"
                )
            if lit_buf:
                tokens.append(PrintToken(kind="lit", text="".join(lit_buf)))
                lit_buf.clear()
            op_idx = int(m.group(1))
            fmt_name = m.group(2)
            if op_idx >= op_count:
                raise ValueError(
                    f"{context}: operand '${op_idx}' out of range for op_count {op_count}"
                )
            if fmt_name is not None and fmt_name not in print_cfg.formatters:
                raise ValueError(f"{context}: unknown print formatter '{fmt_name}'")
            tokens.append(PrintToken(kind="op", op_idx=op_idx, formatter=fmt_name))
            i = m.end()
        else:
            lit_buf.append(tmpl[i])
            i += 1
    if lit_buf:
        tokens.append(PrintToken(kind="lit", text="".join(lit_buf)))
    return tuple(tokens)


def _subst_template(val, mapping: dict):
    """Recursively replace {key} placeholders in strings using mapping."""

    if isinstance(val, str):
        for k, v in mapping.items():
            if not isinstance(v, (dict, list)):
                val = val.replace("{" + k + "}", str(v))
        return val
    if isinstance(val, list):
        return [_subst_template(x, mapping) for x in val]
    if isinstance(val, dict):
        return {k: _subst_template(v, mapping) for k, v in val.items()}
    return val


def _expand_rule_groups(data: dict, fname: str) -> list[dict]:
    """Expand load-time rule_groups (with optional prefix_units/variants) into flat rules."""

    out: list[dict] = list(data.get("instructions", []))
    for gidx, grp in enumerate(data.get("rule_groups", [])):
        gctx = f"{fname}:rule_groups[{gidx}]"
        prefix_units = list(grp.get("prefix_units", []))
        default_constrain = grp.get("constrain")
        default_tail = grp.get("tail_mode", "SOFT")
        default_features = grp.get("features")
        default_operands = grp.get("operands")
        default_post = grp.get("post")
        default_size = grp.get("size")
        default_groups = grp.get("groups")
        default_print = grp.get("print")
        variants = grp.get("variants")
        rule_templates = grp.get("rules", [])

        pairs: list[tuple[dict | None, dict]] = []
        if variants is not None:
            for var in variants:
                for tmpl in rule_templates:
                    pairs.append((var, tmpl))
        else:
            for tmpl in rule_templates:
                pairs.append((None, tmpl))

        for var, tmpl in pairs:
            item = _subst_template(tmpl, var) if var is not None else dict(tmpl)
            if var is not None:
                if "features" in var and "features" not in item:
                    item["features"] = var["features"]
                if "operands" in var and "operands" not in item:
                    item["operands"] = list(var["operands"])
                if "post" in var and "post" not in item:
                    item["post"] = var["post"]
                if "size" in var and "size" not in item:
                    item["size"] = var["size"]
                if "groups" in var and "groups" not in item:
                    item["groups"] = list(var["groups"])
                if "print" in var and "print" not in item:
                    item["print"] = var["print"]
            if default_features is not None and "features" not in item:
                item["features"] = (
                    _subst_template(default_features, var)
                    if var is not None
                    else default_features
                )
            if default_operands is not None and "operands" not in item:
                ops_def = (
                    _subst_template(default_operands, var)
                    if var is not None
                    else default_operands
                )
                item["operands"] = list(ops_def)
            if default_post is not None and "post" not in item:
                item["post"] = (
                    _subst_template(default_post, var)
                    if var is not None
                    else default_post
                )
            if default_size is not None and "size" not in item:
                item["size"] = default_size
            if default_groups is not None and "groups" not in item:
                item["groups"] = list(default_groups)
            if default_print is not None and "print" not in item:
                item["print"] = (
                    _subst_template(default_print, var)
                    if var is not None
                    else default_print
                )
            if var is not None and "access" in var and "operands" in item:
                accs = var["access"]
                if len(accs) != len(item["operands"]):
                    raise ValueError(
                        f"{gctx}: variant access length {len(accs)} != operands length {len(item['operands'])}"
                    )
                item["operands"] = [
                    (f"{a}:{op}" if (":" not in op and a) else op)
                    for a, op in zip(accs, item["operands"])
                ]
            raw_match = item["match"]
            if isinstance(raw_match, str):
                match = {"units": [raw_match]}
            else:
                match = dict(raw_match)
            child_units = list(match["units"])
            pref = (
                _subst_template(prefix_units, var)
                if var is not None
                else list(prefix_units)
            )
            match["units"] = list(pref) + child_units
            merged_constrain: dict[str, str] = {}
            if default_constrain:
                merged_constrain.update(
                    _subst_template(default_constrain, var)
                    if var is not None
                    else default_constrain
                )
            if var is not None and "constrain" in var:
                merged_constrain.update(var["constrain"])
            if "constrain" in match:
                merged_constrain.update(match["constrain"])
            if merged_constrain:
                match["constrain"] = merged_constrain
            if len(match["units"]) > 1 and "tail_mode" not in match:
                match["tail_mode"] = default_tail
            item["match"] = match
            out.append(item)
    return out


def _parse_rule(
    item: dict,
    fname: str,
    expected_first_bits: int,
    operand_types: dict[str, OperandTypeSpec],
    atomic_operand_types: dict[str, AtomicOperandTypeSpec],
    bit_set_names: set[str],
    type_sets: dict[str, FieldSet],
    c_prefix: str,
    tables: dict[str, TableSpec],
    operand_capacity: int,
    insn_offset_limits: dict[str, int],
    enum_values: dict[str, int],
    all_enum_symbols: set[str],
    feature_groups: dict[str, list[str]],
    valid_feature_bits: set[str],
    group_map: dict[str, str],
    print_cfg: PrintConfig | None,
    print_formats: list[PrintFormatSpec],
    print_format_map: dict[tuple[PrintToken, ...], int],
) -> RuleSpec:
    rid = item["id"]
    ctx = f"{fname}:{rid}"
    if "handler" in item:
        raise ValueError(
            f"{ctx}: 'handler' is not supported; express the rule with declarative operands"
        )
    raw_match = item["match"]
    match = {"units": [raw_match]} if isinstance(raw_match, str) else raw_match

    parsed_units = parse_match_units(
        match["units"],
        expected_first_bits=expected_first_bits,
        base_unit_idx=0,
        base_byte_offset=0,
        context=f"{ctx}.match",
    )

    ext_units: tuple[UnitPattern, ...] = ()
    ext_fields: dict[str, FieldSpec] = {}
    if "ext" in item:
        ext_parsed = parse_match_units(
            item["ext"],
            expected_first_bits=None,
            base_unit_idx=len(parsed_units.units),
            base_byte_offset=sum(u.bits // 8 for u in parsed_units.units),
            context=f"{ctx}.ext",
        )
        ext_units = ext_parsed.units
        ext_fields = ext_parsed.fields

    merged_fields = merge_fields(parsed_units.fields, ext_fields, context=ctx)

    constrain_pairs: list[tuple[FieldSpec, str]] = []
    explicit_constrain_fields: set[str] = set()
    for field_name, set_name in match.get("constrain", {}).items():
        if field_name not in parsed_units.fields:
            raise ValueError(
                f"{ctx}: constrain references unknown match field '{field_name}'"
            )
        if set_name not in type_sets:
            raise ValueError(
                f"{ctx}: constrain references unknown operand type '{set_name}'"
            )
        fs = type_sets[set_name]
        fspec = parsed_units.fields[field_name]
        if fs.width != fspec.width:
            raise ValueError(
                f"{ctx}: field '{field_name}' width {fspec.width} != type '{set_name}' width {fs.width}"
            )
        fs.require_complete(ctx)
        constrain_pairs.append((fspec, set_name))
        explicit_constrain_fields.add(field_name)

    n_units = len(parsed_units.units)
    # bs_fetch_unit uses an 8-bit byte offset for multi-unit matches.
    if parsed_units.units[-1].byte_offset > 0xFF:
        raise ValueError(f"{ctx}: match exceeds 8-bit stream offset")
    tail_mode = match.get("tail_mode", "HARD" if n_units > 1 else "NONE")
    if tail_mode not in ("NONE", "HARD", "HARD_FIRST", "SOFT"):
        raise ValueError(f"{ctx}: invalid tail_mode '{tail_mode}'")
    if tail_mode == "HARD_FIRST" and n_units < 3:
        raise ValueError(f"{ctx}: HARD_FIRST requires >= 3 match units")
    if n_units > 1 and tail_mode == "NONE":
        raise ValueError(f"{ctx}: multi-unit match requires tail_mode")
    if n_units == 1 and tail_mode != "NONE":
        raise ValueError(f"{ctx}: single-unit match must use tail_mode NONE")

    feats = item.get("features", {})
    for predicate in feats:
        if predicate not in ("any", "exclude"):
            raise ValueError(f"{ctx}: unknown feature predicate '{predicate}'")
    req = tuple(
        expand_feature_expr(feats.get("any", []), feature_groups, valid_feature_bits)
    )
    exc = tuple(
        expand_feature_expr(
            feats.get("exclude", []), feature_groups, valid_feature_bits
        )
    )
    refines = item.get("refines", [])
    if isinstance(refines, str):
        refines = [refines]
    inv_action = item.get("invalid_action", "UNDECODED")
    if inv_action not in ("FALLBACK", "UNDECODED"):
        raise ValueError(f"{ctx}: invalid invalid_action '{inv_action}'")
    exclusive = bool(item.get("exclusive", False))
    fallback = bool(item.get("fallback", False))
    if exclusive and n_units != 1:
        raise ValueError(f"{ctx}: exclusive rule must have exactly 1 match unit")
    if exclusive and expected_first_bits == 32:
        raise ValueError(f"{ctx}: exclusive rule is not supported for 32-bit units")

    groups = tuple(item.get("groups", ()))
    for g in groups:
        if g not in group_map:
            raise ValueError(f"{ctx}: unknown group '{g}'")

    # Action parsing
    if "action" in item:
        act = item["action"]
        if act not in ("FALLBACK", "UNDECODED"):
            raise ValueError(f"{ctx}: invalid action '{act}'")
        if "print" in item:
            raise ValueError(f"{ctx}: 'print' is not valid on '{act}' action rules")
        eff_inv = "UNDECODED" if act == "UNDECODED" else inv_action
        return RuleSpec(
            rule_id=rid,
            source_file=fname,
            units=parsed_units.units,
            ext_units=ext_units,
            fields=merged_fields,
            constrain=tuple(constrain_pairs),
            tail_mode=tail_mode,
            req_features=req,
            exc_features=exc,
            refines=tuple(refines),
            exclusive=exclusive,
            fallback=fallback,
            invalid_action=eff_inv,
            action_kind="fallback" if act == "FALLBACK" else "none",
            op_calls=(),
            post_call=None,
            insn_expr=None,
            size=0,
            op_count=0,
            op_access=0,
            groups=groups,
        )

    if fallback and inv_action == "UNDECODED" and "insn" not in item:
        return RuleSpec(
            rule_id=rid,
            source_file=fname,
            units=parsed_units.units,
            ext_units=ext_units,
            fields=merged_fields,
            constrain=tuple(constrain_pairs),
            tail_mode=tail_mode,
            req_features=req,
            exc_features=exc,
            refines=tuple(refines),
            exclusive=exclusive,
            fallback=fallback,
            invalid_action=inv_action,
            action_kind="none",
            op_calls=(),
            post_call=None,
            insn_expr=None,
            size=0,
            op_count=0,
            op_access=0,
            groups=groups,
        )

    # Parse operands first so auto-added constraints apply to insn checks.
    size_raw = item.get("size", 0)
    if type(size_raw) is not int or not (0 <= size_raw <= 0xFF):
        raise ValueError(f"{ctx}: invalid size value {size_raw!r}")

    post_call: CallSpec | None = None
    if "post" in item:
        fn_name, args = parse_call_str(item["post"], f"{ctx}.post")
        for a in args:
            _validate_arg(a, merged_fields, all_enum_symbols, True, ctx)
        post_call = CallSpec(decoder=fn_name, args=args)

    action_kind = "operands"
    op_calls: list[CallSpec] = []
    ops_raw = item.get("operands", [])
    op_count = _validate_operand_count(len(ops_raw), operand_capacity, ctx)
    acc_list: list[str] = []
    auto_constraints: dict[str, FieldSet] = {}
    for idx, od in enumerate(ops_raw):
        octx = f"{ctx}.operands[{idx}]"
        acc, base, subset, args = parse_operand_str(od, octx)
        if acc is None:
            raise ValueError(
                f"{octx}: explicit operand access prefix (R:/W:/RW:/NONE:) is required"
            )
        acc_list.append(acc)
        if base in operand_types:
            type_ref = f"{base}.{subset}" if subset else base
            if type_ref not in type_sets:
                raise ValueError(f"{octx}: unknown operand type '{type_ref}'")
            ot = operand_types[base]
            if not args:
                raise ValueError(
                    f"{octx}: composite operand type '{type_ref}' requires at least 1 argument"
                )
            field_tok, extra_args = args[0], args[1:]
            if len(extra_args) != len(ot.params):
                raise ValueError(
                    f"{octx}: operand type '{type_ref}' expects {len(ot.params)} extra arg(s), "
                    f"got {len(extra_args)}"
                )
            for a in extra_args:
                _validate_arg(a, merged_fields, all_enum_symbols, True, octx)
            operand_field = merged_fields.get(field_tok)
            if operand_field is None:
                raise ValueError(f"{octx}: unknown operand field '{field_tok}'")
            if operand_field.width != ot.bits:
                raise ValueError(
                    f"{octx}: field '{field_tok}' width {operand_field.width} != "
                    f"type '{type_ref}' width {ot.bits}"
                )
            in_match = field_tok in parsed_units.fields
            if in_match or subset is not None:
                fset = type_sets[type_ref]
                fset.require_complete(octx)
                if len(fset.values) != (1 << ot.bits):
                    if not in_match:
                        raise ValueError(
                            f"{octx}: typed operand subset '{type_ref}' cannot constrain "
                            f"non-match field '{field_tok}'; use base type '{base}' or universal subset"
                        )
                    if field_tok in explicit_constrain_fields:
                        raise ValueError(
                            f"{octx}: field '{field_tok}' is constrained in both "
                            f"match.constrain and operand type '{type_ref}'"
                        )
                    previous = auto_constraints.get(field_tok)
                    if previous is None:
                        auto_constraints[field_tok] = fset
                        constrain_pairs.append((operand_field, type_ref))
                    elif previous.values != fset.values:
                        raise ValueError(
                            f"{octx}: field '{field_tok}' has conflicting operand type "
                            f"constraints '{previous.name}' and '{type_ref}'"
                        )
            op_calls.append(
                CallSpec(
                    decoder=f"{c_prefix}_decode_{base}",
                    args=(field_tok, *extra_args),
                    access=acc,
                )
            )
        elif base in atomic_operand_types:
            if subset is not None:
                raise ValueError(
                    f"{octx}: atomic operand type '{base}' does not have subsets"
                )
            aot = atomic_operand_types[base]
            if len(args) != aot.arity:
                raise ValueError(
                    f"{octx}: operand type '{base}' expects {aot.arity} arg(s), "
                    f"got {len(args)}"
                )
            for a in args:
                _validate_arg(a, merged_fields, all_enum_symbols, True, octx)
            expanded_args = tuple(
                args[val] if kind == "param" else str(val)
                for kind, val in aot.arg_template
            )
            op_calls.append(
                CallSpec(decoder=aot.call_fn, args=expanded_args, access=acc)
            )
        elif base in bit_set_names:
            raise ValueError(
                f"{octx}: bit_set '{base}' cannot be used as an operand; use match.constrain"
            )
        else:
            raise ValueError(f"{octx}: unknown operand type '{base}'")

    op_access = _encode_access(acc_list, ctx, op_count=op_count)

    # Optional declarative print template
    print_fmt = 0
    if "print" in item:
        ptokens = _parse_print_template(
            item["print"], op_count, print_cfg, f"{ctx}.print"
        )
        fmt_id = print_format_map.get(ptokens)
        if fmt_id is None:
            fmt_id = len(print_formats) + 1
            if fmt_id > 0xFF:
                raise ValueError(f"{ctx}: print format count exceeds 8-bit range")
            print_formats.append(PrintFormatSpec(fmt_id=fmt_id, tokens=ptokens))
            print_format_map[ptokens] = fmt_id
        print_fmt = fmt_id

    # Declarative insn expression
    insn_raw = item["insn"]
    if isinstance(insn_raw, str):
        if insn_raw not in insn_offset_limits:
            raise ValueError(f"{ctx}: unknown insn enum '{insn_raw}'")
        _validate_insn_id(insn_raw, enum_values, ctx)
        insn_expr = InsnExpr(kind="fixed", value=insn_raw)
    elif isinstance(insn_raw, dict):
        if "table" in insn_raw or "enum_offset" in insn_raw:
            if "table" in insn_raw:
                kind = "table"
                value = insn_raw[kind]
                table = tables.get(value)
                if table is None or table.kind != "array_scalar":
                    raise ValueError(f"{ctx}: invalid scalar table '{value}'")
                if table.raw["value_type"] != "insn":
                    raise ValueError(
                        f"{ctx}: scalar table '{value}' must contain insn elements"
                    )
                entries: list[str] | None = table.raw["entries"]
                limit = len(entries)
            else:
                entries = None
                kind = "enum_offset"
                value = insn_raw[kind]
                if value not in insn_offset_limits:
                    raise ValueError(f"{ctx}: insn enum_offset base '{value}' unknown")
                _validate_insn_id(value, enum_values, ctx)
                limit = insn_offset_limits[value]

            idx = insn_raw["index"]
            field = merged_fields.get(idx)
            if field is None:
                raise ValueError(f"{ctx}: insn {kind} index '{idx}' is not a field")
            for bound_field, set_name in constrain_pairs:
                if field == bound_field:
                    indices: frozenset[int] | range = type_sets[set_name].values
                    max_index = max(indices, default=-1)
                    break
            else:
                indices = range(1 << field.width)
                max_index = indices.stop - 1
            if max_index >= limit:
                qualifier = "contiguous " if kind == "enum_offset" else ""
                raise ValueError(
                    f"{ctx}: insn {kind} '{value}' index '{idx}' can reach {max_index}, "
                    f"out of bounds for {limit} {qualifier}values"
                )
            if entries is not None:
                for index in indices:
                    _validate_insn_id(
                        entries[index], enum_values, f"{ctx}: table '{value}[{index}]'"
                    )
            else:
                max_id = enum_values[value] + max_index
                if max_id > _MAX_INSN_ID:
                    raise ValueError(
                        f"{ctx}: insn enum_offset '{value}' index '{idx}' can reach {max_index}, "
                        f"giving ID {max_id} out of range for uint16_t"
                    )
            insn_expr = InsnExpr(kind=kind, value=value, index=idx)
        else:
            raise ValueError(f"{ctx}: unrecognized insn dict {insn_raw}")
    else:
        raise ValueError(f"{ctx}: invalid insn value {insn_raw!r}")

    return RuleSpec(
        rule_id=rid,
        source_file=fname,
        units=parsed_units.units,
        ext_units=ext_units,
        fields=merged_fields,
        constrain=tuple(constrain_pairs),
        tail_mode=tail_mode,
        req_features=req,
        exc_features=exc,
        refines=tuple(refines),
        exclusive=exclusive,
        fallback=fallback,
        invalid_action=inv_action,
        action_kind=action_kind,
        op_calls=tuple(op_calls),
        post_call=post_call,
        insn_expr=insn_expr,
        size=size_raw,
        op_count=op_count,
        op_access=op_access,
        groups=groups,
        print_fmt=print_fmt,
    )


def _load_json(path: Path) -> dict:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{path}: duplicate JSON key '{key}'")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def load_arch_spec(arch_json_path: Path, repo_root: Path) -> ArchSpec:
    spec_dir = arch_json_path.parent
    arch = _load_json(arch_json_path)

    target = arch["target"]
    for legacy_key in ("validate_insn_fn", "op_at_fn"):
        if legacy_key in target:
            raise ValueError(f"target.{legacy_key} is no longer supported")
    operand_capacity = target.get("operand_capacity")
    if type(operand_capacity) is not int or operand_capacity < 0:
        raise ValueError("target.operand_capacity must be a non-negative integer")
    encoding = arch["encoding"]
    if "oob_fill" in encoding:
        raise ValueError("encoding.oob_fill is no longer supported")
    unit_bits = encoding["unit_bits"]
    if type(unit_bits) is not int or unit_bits not in (8, 16, 32):
        raise ValueError(f"Unsupported encoding.unit_bits: {unit_bits!r}")
    root_split_bits = encoding.get("root_split_bits", 0)
    if type(root_split_bits) is not int or not 0 <= root_split_bits <= unit_bits:
        raise ValueError(f"Unsupported encoding.root_split_bits: {root_split_bits!r}")
    if encoding["endian"] not in ("big", "little", "bi"):
        raise ValueError(f"Unsupported encoding.endian: {encoding['endian']}")

    header_path = repo_root / arch["header"]
    enum_c_types: dict[str, str] = arch["enums"]
    enums, enum_values = _parse_header_enums(header_path, enum_c_types)
    enum_sets = {k: set(v) for k, v in enums.items()}
    insn_offset_limits = _enum_offset_limits(enums.get("insn", []), enum_values)
    all_enum_symbols: set[str] = set()
    for vals in enum_sets.values():
        all_enum_symbols.update(vals)

    feats = arch["features"]
    if "emit_group_macros" in feats:
        raise ValueError("features.emit_group_macros is no longer supported")
    feature_bits: dict[str, str] = feats["bits"]
    valid_feature_bits = set(feature_bits)
    feature_implies = _normalize_feature_implies(
        feats.get("implies", {}), valid_feature_bits
    )
    feature_groups: dict[str, list[str]] = feats.get("groups", {})
    profiles: dict[str, list[str]] = feats.get("profiles", {})

    groups: dict[str, str] = arch.get("groups", {})
    if len(groups) > 8:
        raise ValueError("groups: at most 8 instruction groups supported")
    group_enum_set = enum_sets.get("group", set())
    prefix = target["prefix"]
    group_bits: dict[str, tuple[str, int]] = {}
    for idx, (gname, genum) in enumerate(groups.items()):
        if genum not in group_enum_set:
            raise ValueError(f"group '{gname}' references unknown enum '{genum}'")
        group_bits[gname] = (f"{prefix}_GRP_BIT_{gname}", 1 << idx)

    print_cfg: PrintConfig | None = None
    if "print" in arch:
        pcfg = arch["print"]
        if not isinstance(pcfg, dict):
            raise ValueError("print: expected mapping")
        unknown_p = set(pcfg) - {"operand_fn", "separator", "tables", "formatters"}
        if unknown_p:
            raise ValueError(f"print: unknown key(s) {sorted(unknown_p)}")
        raw_ptables = pcfg.get("tables", {})
        if not isinstance(raw_ptables, dict):
            raise ValueError("print.tables: expected mapping")
        ptables: dict[str, tuple[str, ...]] = {}
        for tname, entries in raw_ptables.items():
            if not isinstance(entries, list) or not all(
                isinstance(e, str) for e in entries
            ):
                raise ValueError(f"print.tables.{tname}: expected list of strings")
            ptables[tname] = tuple(entries)
        raw_pfmt = pcfg.get("formatters", {})
        if not isinstance(raw_pfmt, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_pfmt.items()
        ):
            raise ValueError("print.formatters: expected string mapping")
        print_cfg = PrintConfig(
            operand_fn=pcfg.get("operand_fn"),
            separator=pcfg.get("separator", ", "),
            tables=ptables,
            formatters=dict(raw_pfmt),
        )

    c_prefix = target["c_prefix"]
    raw_operand_types: dict = {}
    raw_bit_sets: dict = {}
    raw_tables: dict = {}
    raw_root_items: list[tuple[str, dict]] = []

    for inc_name in arch.get("includes", []):
        inc_path = spec_dir / inc_name
        data = _load_json(inc_path)
        for k, v in data.get("operand_types", {}).items():
            if k in raw_operand_types:
                raise ValueError(f"Duplicate operand_type '{k}' in {inc_name}")
            raw_operand_types[k] = v
        for k, v in data.get("bit_sets", {}).items():
            if k in raw_bit_sets:
                raise ValueError(f"Duplicate bit_set '{k}' in {inc_name}")
            raw_bit_sets[k] = v
        for k, v in data.get("tables", {}).items():
            if k in raw_tables:
                raise ValueError(f"Duplicate table '{k}' in {inc_name}")
            raw_tables[k] = v
        for item in _expand_rule_groups(data, inc_name):
            raw_root_items.append((inc_name, item))

    overlap = set(raw_bit_sets) & set(raw_operand_types)
    if overlap:
        dup_name = sorted(overlap)[0]
        raise ValueError(
            f"'{dup_name}' cannot be defined in both bit_sets and operand_types"
        )

    operand_types, atomic_operand_types, type_sets = resolve_operand_types(
        raw_operand_types, enum_symbols=all_enum_symbols
    )
    bit_set_names = set(raw_bit_sets)
    for name, field_set in resolve_bit_sets(raw_bit_sets).items():
        if name in type_sets or name in atomic_operand_types:
            raise ValueError(
                f"'{name}' cannot be defined in both bit_sets and operand_types"
            )
        type_sets[name] = field_set
    for ot in operand_types.values():
        param_names = {p.name for p in ot.params}
        for case in ot.cases:
            valid_syms = set(case.fields) | param_names | all_enum_symbols
            for arg in case.call_args:
                if arg not in valid_syms and not _is_int_literal(arg):
                    raise ValueError(
                        f"operand_types.{ot.name}.cases.{case.name}: "
                        f"unknown argument symbol '{arg}'"
                    )
    tables = _parse_tables(raw_tables, enum_sets, enum_c_types)

    seen_root_ids: set[str] = set()
    root_rules: list[RuleSpec] = []
    print_formats: list[PrintFormatSpec] = []
    print_format_map: dict[tuple[PrintToken, ...], int] = {}

    for fname, item in raw_root_items:
        rid = item["id"]
        if rid in seen_root_ids:
            raise ValueError(f"Duplicate instruction id '{rid}' in {fname}")
        seen_root_ids.add(rid)
        rule = _parse_rule(
            item=item,
            fname=fname,
            expected_first_bits=unit_bits,
            operand_types=operand_types,
            atomic_operand_types=atomic_operand_types,
            bit_set_names=bit_set_names,
            type_sets=type_sets,
            c_prefix=c_prefix,
            tables=tables,
            operand_capacity=operand_capacity,
            insn_offset_limits=insn_offset_limits,
            enum_values=enum_values,
            all_enum_symbols=all_enum_symbols,
            feature_groups=feature_groups,
            valid_feature_bits=valid_feature_bits,
            group_map=groups,
            print_cfg=print_cfg,
            print_formats=print_formats,
            print_format_map=print_format_map,
        )
        root_rules.append(rule)

    enum_names: dict[str, EnumNameSpec] = {}
    for ekey, ecfg in arch.get("enum_names", {}).items():
        if ekey not in enums:
            raise ValueError(f"enum_names.{ekey}: unknown enum key")
        unknown_e = set(ecfg) - {"c_name", "kind", "strip_prefix", "invalid"}
        if unknown_e:
            raise ValueError(f"enum_names.{ekey}: unknown key(s) {sorted(unknown_e)}")
        ekind = ecfg.get("kind", "array")
        if ekind not in ("array", "name_map"):
            raise ValueError(f"enum_names.{ekey}: invalid kind '{ekind}'")
        if ekind == "array":
            for index, symbol in enumerate(enums[ekey]):
                value = enum_values.get(symbol)
                if value != index:
                    actual = "unknown" if value is None else str(value)
                    raise ValueError(
                        f"enum_names.{ekey}: positional array requires '{symbol}' to be "
                        f"{index}, got {actual}; use kind 'name_map' for sparse enums"
                    )
        invalid_sym = ecfg.get("invalid")
        if invalid_sym is not None and invalid_sym not in enum_sets[ekey]:
            raise ValueError(f"enum_names.{ekey}: unknown invalid enum '{invalid_sym}'")
        enum_names[ekey] = EnumNameSpec(
            enum_key=ekey,
            c_name=ecfg["c_name"],
            kind=ekind,
            strip_prefix=ecfg.get("strip_prefix", ""),
            invalid=invalid_sym,
        )

    return ArchSpec(
        target=target,
        encoding=encoding,
        enums=enums,
        enum_values=enum_values,
        enum_sets=enum_sets,
        all_enum_symbols=all_enum_symbols,
        feature_bits=feature_bits,
        feature_implies=feature_implies,
        feature_groups=feature_groups,
        profiles=profiles,
        groups=groups,
        group_bits=group_bits,
        operand_types=operand_types,
        atomic_operand_types=atomic_operand_types,
        bit_sets=bit_set_names,
        type_sets=type_sets,
        tables=tables,
        rules=root_rules,
        enum_names=enum_names,
        print_cfg=print_cfg,
        print_formats=print_formats,
    )
