"""C99 code generator with data-driven decode tables and shape deduplication."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .pattern import (
    FieldSet,
    FieldSpec,
    OperandTypeSpec,
    emit_field_extract_c,
    emit_field_set_check_c,
    field_extract_key,
)
from .spec import ArchSpec, RuleSpec
from .tree import CHAIN_BIT, INDEX_MASK, NODE_BIT
from .verify import VerifiedSpec, is_foldable_single_val


@dataclass(frozen=True)
class _FieldCheck:
    allowed: int
    byte_offset: int
    unit_bits: int
    shift: int
    mask: int


@dataclass(frozen=True)
class _PredSpec:
    needed_units: tuple[tuple[int, int, int], ...]  # (unit_idx, byte_offset, bits)
    checks: tuple[tuple[FieldSpec, FieldSet], ...]


def _format_c_features(names: tuple[str, ...] | list[str], bits: dict[str, str]) -> str:
    if not names:
        return "0"
    return " | ".join(bits[n] for n in names)


def _format_c_groups(
    groups: tuple[str, ...], group_bits: dict[str, tuple[str, int]]
) -> str:
    if not groups:
        return "0"
    return " | ".join(group_bits[g][0] for g in groups)


def _is_constant_arg(tok: str, spec: ArchSpec) -> bool:
    if tok in spec.all_enum_symbols:
        return True
    try:
        int(tok, 0)
        return True
    except ValueError:
        return False


def _const_arg_c(tok: str) -> str:
    if tok.startswith("0x") or tok.startswith("0X"):
        return f"{tok}u"
    try:
        return f"{int(tok, 0)}u"
    except ValueError:
        return tok


def _op_ptr_expr(t: dict, idx: int) -> str:
    operands_f = t.get("operands_field", "operands")
    return f"&ext->{operands_f}[{idx}]"


def _c_string_literal(text: str) -> str:
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _used_operand_types(spec: ArchSpec) -> list[OperandTypeSpec]:
    cp = spec.target["c_prefix"]
    decoders = {f"{cp}_decode_{ot.name}": ot for ot in spec.operand_types.values()}
    used = {oc.decoder for r in spec.rules for oc in r.op_calls}
    pending = list(used.intersection(decoders))
    while pending:
        for case in decoders[pending.pop()].cases:
            if case.call_fn in decoders and case.call_fn not in used:
                used.add(case.call_fn)
                pending.append(case.call_fn)
    return [ot for name, ot in decoders.items() if name in used]


def _emit_prelude(spec: ArchSpec, operand_types: list[OperandTypeSpec]) -> list[str]:
    t = spec.target
    enc = spec.encoding
    prefix = t["prefix"]
    cp = t["c_prefix"]
    ctx_type = f"{cp}_disasm_ctx"
    detail_type = t["detail_type"]
    ftype = t["feature_type"]

    lines: list[str] = []

    if enc.get("endian") == "big":
        lines.append(f"#define {prefix}_STREAM_BIG_ENDIAN 1")
        lines.append("")
    elif enc.get("endian") == "little":
        lines.append(f"#define {prefix}_STREAM_BIG_ENDIAN 0")
        lines.append("")

    lines.append(f"typedef struct {ctx_type} {{")
    lines.append("\tcs_bstream stream;")
    lines.append("\tMCInst *inst;")
    lines.append(f"\t{detail_type} *detail;")
    lines.append(f"\t{ftype} features;")
    lines.append("\tuint16_t op_access;")
    lines.append(f"}} {ctx_type};")
    lines.append("")

    lines.append(f"static inline {ftype} {cp}_expand_features({ftype} available)")
    lines.append("{")
    for src_name, imps in spec.feature_implies.items():
        src_bit = spec.feature_bits[src_name]
        imp_bits = " | ".join(spec.feature_bits[i] for i in imps)
        lines.append(f"\tif (available & {src_bit})")
        lines.append(f"\t\tavailable |= {imp_bits};")
    lines.append("\treturn available;")
    lines.append("}")
    lines.append("")

    lines.append(
        f"static inline bool {cp}_has_feature(const {ctx_type} *ctx, {ftype} features)"
    )
    lines.append("{")
    lines.append("\treturn (ctx->features & features) != 0;")
    lines.append("}")
    lines.append("")

    lines.append("enum {")
    lines.append(f"\t{prefix}_ACC_NONE = 0,")
    lines.append(f"\t{prefix}_ACC_R = 1,")
    lines.append(f"\t{prefix}_ACC_W = 2,")
    lines.append(f"\t{prefix}_ACC_RW = 3,")
    lines.append("};")
    lines.append("")

    for tbl in spec.tables.values():
        if tbl.kind == "array_scalar":
            entries = tbl.raw["entries"]
            lines.append(f"static const {tbl.c_type} {tbl.c_name}[{len(entries)}] = {{")
            for i in range(0, len(entries), 4):
                chunk = ", ".join(str(x) for x in entries[i : i + 4])
                lines.append(f"\t{chunk},")
            lines.append("};")
            lines.append("")
        elif tbl.kind == "map":
            raw = tbl.raw
            ktype = raw.get("key_type", "uint16_t")
            default_val = raw["default"]
            lines.append(f"static {tbl.c_type} {tbl.c_name}({ktype} code)")
            lines.append("{")
            lines.append("\tswitch (code) {")
            for k, v in sorted(
                raw["entries"].items(), key=lambda kv: int(str(kv[0]), 0)
            ):
                lines.append(f"\tcase 0x{int(str(k), 0):03x}u:")
                lines.append(f"\t\treturn {v};")
            lines.append("\tdefault:")
            lines.append(f"\t\treturn {default_val};")
            lines.append("\t}")
            lines.append("}")
            lines.append("")

    if spec.operand_types:
        op_type = t.get("op_type")
        if not op_type:
            raise ValueError(
                "target.op_type is required when operand_types are defined"
            )
        for ot in operand_types:
            p_decls = "".join(f", {p.c_type} {p.name}" for p in ot.params)
            lines.append(
                f"static bool {cp}_decode_{ot.name}({ctx_type} *ctx, {op_type} *op, "
                f"uint32_t raw{p_decls});"
            )
        lines.append("")

    return lines


@dataclass
class _RuleShapeInfo:
    shape_key: tuple
    imm_arg0: str
    imm_arg1: str


def _canonicalize_arg(
    tok: str,
    rule: RuleSpec,
    spec: ArchSpec,
    unit_slot_map: dict[int, str],
    imm_slots: list[str],
) -> tuple:
    if tok in rule.fields:
        return ("field", field_extract_key(rule.fields[tok], unit_slot_map))
    if tok == "size":
        return ("size",)
    if _is_constant_arg(tok, spec):
        cval = _const_arg_c(tok)
        value = (
            spec.enum_values.get(tok) if tok in spec.all_enum_symbols else int(tok, 0)
        )
        if value is not None and 0 <= value <= 0xFFFF:
            if cval in imm_slots:
                return ("imm", imm_slots.index(cval))
            if len(imm_slots) < 2:
                idx = len(imm_slots)
                imm_slots.append(cval)
                return ("imm", idx)
        return ("const", cval)
    return ("const", tok)


def _compute_rule_shape(rule: RuleSpec, spec: ArchSpec) -> _RuleShapeInfo:
    unit_slot_map: dict[int, str] = {0: "u0"}
    tail_widths: list[int] = []
    for i in range(1, len(rule.units)):
        unit_slot_map[i] = f"u{i}"
        tail_widths.append(rule.units[i].bits)
    ext_widths: list[int] = []
    for i, eu in enumerate(rule.ext_units):
        unit_slot_map[len(rule.units) + i] = f"e{i}"
        ext_widths.append(eu.bits)

    imm_slots: list[str] = []

    if rule.action_kind == "fallback":
        return _RuleShapeInfo(
            shape_key=("fallback", tuple(ext_widths)), imm_arg0="0", imm_arg1="0"
        )

    assert rule.insn_expr is not None
    if rule.insn_expr.kind == "fixed":
        insn_k: tuple = ("fixed",)
    elif rule.insn_expr.kind == "table":
        assert rule.insn_expr.index is not None
        insn_k = (
            "table",
            rule.insn_expr.value,
            field_extract_key(rule.fields[rule.insn_expr.index], unit_slot_map),
        )
    else:
        assert rule.insn_expr.index is not None
        insn_k = (
            "enum_offset",
            field_extract_key(rule.fields[rule.insn_expr.index], unit_slot_map),
        )

    op_ks = []
    for oc in rule.op_calls:
        oc_args_k = tuple(
            _canonicalize_arg(a, rule, spec, unit_slot_map, imm_slots) for a in oc.args
        )
        op_ks.append((oc.decoder, oc_args_k))
    body_k: tuple = ("ops", tuple(op_ks))

    post_k: tuple | None = None
    if rule.post_call is not None:
        p_args_k = tuple(
            _canonicalize_arg(a, rule, spec, unit_slot_map, imm_slots)
            for a in rule.post_call.args
        )
        post_k = (rule.post_call.decoder, p_args_k)

    key = (
        rule.action_kind,
        tuple(tail_widths),
        tuple(ext_widths),
        insn_k,
        body_k,
        post_k,
    )
    return _RuleShapeInfo(
        shape_key=key,
        imm_arg0=imm_slots[0] if len(imm_slots) > 0 else "0",
        imm_arg1=imm_slots[1] if len(imm_slots) > 1 else "0",
    )


def _collect_used_unit_vars(
    insn_k: tuple, body_k: tuple, post_k: tuple | None
) -> set[str]:
    used: set[str] = set()

    def add_segs(segs: tuple) -> None:
        for var, _, _, _ in segs:
            used.add(var)

    if insn_k[0] == "table":
        add_segs(insn_k[2])
    elif insn_k[0] == "enum_offset":
        add_segs(insn_k[1])

    for _, oc_args_k in body_k[1]:
        for ak in oc_args_k:
            if ak[0] == "field":
                add_segs(ak[1])

    if post_k is not None:
        for ak in post_k[1]:
            if ak[0] == "field":
                add_segs(ak[1])

    return used


def _render_arg_c(arg_key: tuple, size_expr: str) -> str:
    kind = arg_key[0]
    if kind == "size":
        return size_expr
    if kind == "imm":
        return f"desc->imm_arg{arg_key[1]}"
    if kind == "const":
        return arg_key[1]
    if kind == "field":
        segs = arg_key[1]
        parts: list[str] = []
        for var, src_lo, dst_lo, width in segs:
            mask = (1 << width) - 1
            if src_lo == 0:
                term = f"({var} & 0x{mask:x}u)"
            else:
                term = f"(({var} >> {src_lo}u) & 0x{mask:x}u)"
            if dst_lo > 0:
                term = f"({term} << {dst_lo}u)"
            parts.append(term)
        return parts[0] if len(parts) == 1 else "(" + " | ".join(parts) + ")"
    raise ValueError(f"Unknown arg key: {arg_key}")


def _init_insn_c(target: dict, opcode: str) -> str:
    return (
        f"\t\t{target['detail_type']} *ext = {target['init_fn']}(ctx, {opcode}, "
        "desc->op_count, desc->op_size);"
    )


def _operand_call_c(target: dict, index: int, call: tuple) -> str:
    decoder, args = call
    params = ["ctx", _op_ptr_expr(target, index)]
    params.extend(_render_arg_c(arg, "desc->op_size") for arg in args)
    return f"{decoder}({', '.join(params)})"


def _emit_shared_operands(
    lines: list[str],
    target: dict,
    root_refs: list[int],
    descs: list[dict],
    shape_samples: list[tuple[tuple, RuleSpec]],
) -> set[int]:
    # Use first-word coverage as a static frequency estimate. Keep rare
    # shapes in the switch rather than adding tests to every instruction.
    hits = Counter(descs[r]["shape_id"] for r in root_refs if 0 < r <= INDEX_MASK)
    groups: dict[tuple, list[tuple[int, tuple]]] = {}
    for sid, count in hits.most_common():
        if count * len(shape_samples) < len(root_refs):
            break
        if not sid:
            continue
        key, _ = shape_samples[sid - 1]
        if key[0] == "fallback":
            continue
        _, tail, ext, insn, (_, ops), post = key
        if tail or ext or insn != ("fixed",) or post or len(ops) != 2:
            continue
        groups.setdefault(ops[0], []).append((sid, ops[1]))

    emitted: set[int] = set()
    for first, choices in groups.items():
        if len(choices) < 2:
            continue
        ids = sorted(sid for sid, _ in choices)
        emitted.update(ids)
        condition = " || ".join(f"desc->shape_id == {sid}u" for sid in ids)
        lines.append(f"\tif ({condition}) {{")
        lines.append(_init_insn_c(target, "desc->insn_id"))
        lines.append(f"\t\tif (!{_operand_call_c(target, 0, first)})")
        lines.append("\t\t\treturn false;")
        for sid, second in choices[:-1]:
            lines.append(f"\t\tif (desc->shape_id == {sid}u)")
            lines.append(f"\t\t\treturn {_operand_call_c(target, 1, second)};")
        lines.append(f"\t\treturn {_operand_call_c(target, 1, choices[-1][1])};")
        lines.append("\t}")
    return emitted


def _emit_shape_case(
    shape_id: int, shape_key: tuple, sample_rule: RuleSpec, spec: ArchSpec
) -> list[str]:
    t = spec.target
    rej_fn = t["reject_invalid_fn"]

    lines: list[str] = [f"\tcase {shape_id}u: {{ /* e.g. {sample_rule.rule_id} */"]
    if shape_key[0] == "fallback":
        fb_fn = t.get("fallback_fn", rej_fn)
        for w in shape_key[1]:
            lines.append(f"\t\tbs_read_u{w}(&ctx->stream);")
        if "fallback_fn" in t:
            lines.append(f"\t\t{fb_fn}(ctx, u0);")
        else:
            lines.append(f"\t\t{fb_fn}(ctx);")
        lines.append("\t\treturn true;")
        lines.append("\t}")
        return lines

    tail_widths = shape_key[1]
    ext_widths = shape_key[2]
    insn_k = shape_key[3]
    body_k = shape_key[4]
    post_k = shape_key[5]
    used_vars = _collect_used_unit_vars(insn_k, body_k, post_k)

    for i, w in enumerate(tail_widths, start=1):
        var = f"u{i}"
        if var in used_vars:
            lines.append(f"\t\tuint32_t {var} = bs_read_u{w}(&ctx->stream);")
        else:
            lines.append(f"\t\tbs_read_u{w}(&ctx->stream);")
    for i, w in enumerate(ext_widths):
        var = f"e{i}"
        if var in used_vars:
            lines.append(f"\t\tuint32_t {var} = bs_read_u{w}(&ctx->stream);")
        else:
            lines.append(f"\t\tbs_read_u{w}(&ctx->stream);")

    size_var = "desc->op_size"
    if insn_k[0] == "fixed":
        opcode_expr = "desc->insn_id"
    elif insn_k[0] == "table":
        tbl_c = spec.tables[insn_k[1]].c_name
        idx_expr = _render_arg_c(("field", insn_k[2]), size_var)
        opcode_expr = f"(uint16_t){tbl_c}[{idx_expr}]"
    else:
        idx_expr = _render_arg_c(("field", insn_k[1]), size_var)
        opcode_expr = f"(uint16_t)(desc->insn_id + {idx_expr})"

    lines.append(_init_insn_c(t, opcode_expr))
    op_exprs = [_operand_call_c(t, idx, op) for idx, op in enumerate(body_k[1])]
    if not op_exprs:
        if post_k is None:
            lines.append("\t\t(void)ext;")
        else:
            pname, p_args_k = post_k
            pargs = ["ctx", "ext"] + [_render_arg_c(ak, size_var) for ak in p_args_k]
            lines.append(f"\t\t{pname}({', '.join(pargs)});")
        lines.append("\t\treturn true;")
    elif post_k is None:
        lines.append(f"\t\treturn {' && '.join(op_exprs)};")
    else:
        lines.append(f"\t\tif (!({' && '.join(op_exprs)}))")
        lines.append("\t\t\treturn false;")
        pname, p_args_k = post_k
        pargs = ["ctx", "ext"] + [_render_arg_c(ak, size_var) for ak in p_args_k]
        lines.append(f"\t\t{pname}({', '.join(pargs)});")
        lines.append("\t\treturn true;")

    lines.append("\t}")
    return lines


def _collect_late_checks(
    sorted_rules: list[RuleSpec], spec: ArchSpec, tail_start_unit: int
) -> tuple[
    list[_FieldCheck],
    dict[str, tuple[int, int]],
    list[_PredSpec],
    dict[str, dict[str, int]],
]:
    fcheck_pool: list[_FieldCheck] = []
    fcheck_slice_map: dict[tuple[_FieldCheck, ...], int] = {}
    fcheck_by_rule: dict[str, tuple[int, int]] = {}
    pred_pool: list[_PredSpec] = []
    pred_map: dict[tuple, int] = {}
    pred_by_rule: dict[str, dict[str, int]] = {}

    for r in sorted_rules:
        r_fchecks: list[_FieldCheck] = []
        r_preds: dict[str, list[tuple[FieldSpec, FieldSet]]] = {}
        for field, sname in r.constrain:
            last_unit = max(s.unit_idx for s in field.segments)
            if last_unit < tail_start_unit:
                continue
            fset = spec.type_sets[sname]
            if len(fset.values) == (1 << field.width):
                continue
            if is_foldable_single_val(field, fset, tail_start_unit):
                continue
            if len(field.segments) == 1 and field.width <= 6:
                seg = field.segments[0]
                u = r.units[seg.unit_idx]
                allowed = 0
                for v in fset.values:
                    allowed |= 1 << v
                r_fchecks.append(
                    _FieldCheck(
                        allowed=allowed,
                        byte_offset=u.byte_offset,
                        unit_bits=u.bits,
                        shift=seg.src_lo,
                        mask=(1 << seg.width) - 1,
                    )
                )
            else:
                if last_unit == 0:
                    stage = "root_pred"
                elif last_unit == 1 and r.tail_mode == "HARD_FIRST":
                    stage = "first_pred"
                else:
                    stage = "tail_pred"
                r_preds.setdefault(stage, []).append((field, fset))

        if r_fchecks:
            if len(r_fchecks) > 0xFF:
                raise ValueError(
                    f"root: '{r.rule_id}' field-check count exceeds 8-bit range"
                )
            ftup = tuple(r_fchecks)
            idx = fcheck_slice_map.get(ftup)
            if idx is None:
                idx = len(fcheck_pool)
                if idx > 0xFFFF:
                    raise ValueError(
                        f"root: '{r.rule_id}' field-check index exceeds 16-bit range"
                    )
                fcheck_pool.extend(ftup)
                fcheck_slice_map[ftup] = idx
            fcheck_by_rule[r.rule_id] = (idx, len(ftup))
        else:
            fcheck_by_rule[r.rule_id] = (0, 0)

        pred_by_rule[r.rule_id] = {}
        for stage, checks in r_preds.items():
            needed_ids = sorted({s.unit_idx for f, _ in checks for s in f.segments})
            needed_units = tuple(
                (ui, r.units[ui].byte_offset, r.units[ui].bits) for ui in needed_ids
            )
            pkey = (
                needed_units,
                tuple((f.segments, fs.width, fs.values) for f, fs in checks),
            )
            pid = pred_map.get(pkey)
            if pid is None:
                pid = len(pred_pool) + 1
                if pid > 0xFF:
                    raise ValueError(
                        f"root: '{r.rule_id}' predicate count exceeds 8-bit range"
                    )
                pred_pool.append(
                    _PredSpec(needed_units=needed_units, checks=tuple(checks))
                )
                pred_map[pkey] = pid
            pred_by_rule[r.rule_id][stage] = pid

    return fcheck_pool, fcheck_by_rule, pred_pool, pred_by_rule


def _emit_pred_fn(pred_pool: list[_PredSpec], spec: ArchSpec) -> list[str]:
    if not pred_pool:
        return []
    cp = spec.target["c_prefix"]
    ctx_type = f"{cp}_disasm_ctx"
    lines: list[str] = [
        f"static bool {cp}_check_pred(const {ctx_type} *ctx, uint8_t pred_id)",
        "{",
        "\tswitch (pred_id) {",
    ]
    for pid, pspec in enumerate(pred_pool, start=1):
        lines.append(f"\tcase {pid}u: {{")
        unit_vars: dict[int, str] = {}
        for ui, boff, ubits in pspec.needed_units:
            uv = f"u{ui}"
            unit_vars[ui] = uv
            lines.append(f"\t\tuint32_t {uv} = 0;")
            lines.append(
                f"\t\tif (!bs_fetch_unit(&ctx->stream, {boff}u, {ubits}u, &{uv}))"
            )
            lines.append("\t\t\treturn false;")
        conds = [
            emit_field_set_check_c(fset, emit_field_extract_c(field, unit_vars))
            for field, fset in pspec.checks
        ]
        lines.append(f"\t\treturn {' && '.join(conds)};")
        lines.append("\t}")
    lines.append("\tdefault:")
    lines.append("\t\treturn false;")
    lines.append("\t}")
    lines.append("}")
    lines.append("")
    return lines


def emit_disassembler_inc(spec: ArchSpec, verified: VerifiedSpec) -> tuple[str, int]:
    t = spec.target
    enc = spec.encoding
    prefix = t["prefix"]
    cp = t["c_prefix"]
    ctx_type = f"{cp}_disasm_ctx"
    ftype = t["feature_type"]
    rej_fn = t["reject_invalid_fn"]
    fb_fn = t.get("fallback_fn")
    unit_bits = int(enc["unit_bits"])
    tail_start_unit = 0 if unit_bits == 32 else 1

    fcheck_pool, fcheck_by_rule, pred_pool, pred_by_rule = _collect_late_checks(
        verified.sorted_rules, spec, tail_start_unit
    )
    has_fchecks = bool(fcheck_pool)
    pred_fields = sorted({stage for preds in pred_by_rule.values() for stage in preds})
    has_nodes = bool(verified.nodes)
    has_groups = bool(spec.group_bits)
    has_print_fmts = bool(spec.print_formats)

    has_inv_fallback = any(
        r.invalid_action == "FALLBACK" for r in verified.sorted_rules
    )

    feat_gates: list[tuple[str, str]] = [("0", "0")]
    feat_gate_map: dict[tuple[str, str], int] = {("0", "0"): 0}

    shape_map: dict[tuple, int] = {}
    shape_samples: list[tuple[tuple, RuleSpec]] = []
    descs: list[dict] = [
        {
            "feat_id": 0,
            "tail_idx": 0,
            "fcheck_idx": 0,
            "shape_id": 0,
            "imm_arg0": "0",
            "imm_arg1": "0",
            "op_access": 0,
            "insn": "0",
            "tail_count": 0,
            "fcheck_count": 0,
            "preds": {},
            "op_count": 0,
            "op_size": 0,
            "groups": "0",
            "print_fmt": 0,
            "flags": "0",
            "comment": "invalid sentinel",
        }
    ]

    for r in verified.sorted_rules:
        t_idx, t_cnt = verified.tail_slice_by_rule[r.rule_id]
        fc_idx, fc_cnt = fcheck_by_rule[r.rule_id]

        req_c = _format_c_features(r.req_features, spec.feature_bits)
        exc_c = _format_c_features(r.exc_features, spec.feature_bits)
        fkey = (req_c, exc_c)
        fid = feat_gate_map.get(fkey)
        if fid is None:
            fid = len(feat_gates)
            if fid > 0xFF:
                raise ValueError("Unique feature gate count exceeds 8-bit range")
            feat_gates.append(fkey)
            feat_gate_map[fkey] = fid

        flags: list[str] = []
        if r.tail_mode == "HARD":
            flags.append(f"{prefix}_DESC_TAIL_HARD")
        elif r.tail_mode == "HARD_FIRST":
            flags.append(f"{prefix}_DESC_TAIL_HARD_FIRST")
        elif r.tail_mode == "SOFT" or (unit_bits == 32 and r.tail_mode == "NONE"):
            flags.append(f"{prefix}_DESC_TAIL_SOFT")
        if r.invalid_action == "FALLBACK":
            flags.append(f"{prefix}_DESC_INV_FALLBACK")
        if has_inv_fallback and r.fallback and r.action_kind == "none":
            flags.append(f"{prefix}_DESC_FALLBACK")

        sid = 0
        imm_arg0 = imm_arg1 = "0"
        if r.action_kind != "none":
            sinfo = _compute_rule_shape(r, spec)
            if sinfo.shape_key not in shape_map:
                shape_map[sinfo.shape_key] = len(shape_samples) + 1
                shape_samples.append((sinfo.shape_key, r))
            sid = shape_map[sinfo.shape_key]
            imm_arg0, imm_arg1 = sinfo.imm_arg0, sinfo.imm_arg1

        insn_c = "0"
        if r.insn_expr is not None and r.insn_expr.kind in ("fixed", "enum_offset"):
            insn_c = r.insn_expr.value

        descs.append(
            {
                "feat_id": fid,
                "tail_idx": t_idx,
                "fcheck_idx": fc_idx,
                "shape_id": sid,
                "imm_arg0": imm_arg0,
                "imm_arg1": imm_arg1,
                "op_access": r.op_access,
                "insn": insn_c,
                "tail_count": t_cnt,
                "fcheck_count": fc_cnt,
                "preds": pred_by_rule[r.rule_id],
                "op_count": r.op_count,
                "op_size": r.size,
                "groups": _format_c_groups(r.groups, spec.group_bits),
                "print_fmt": r.print_fmt,
                "flags": " | ".join(flags) if flags else "0",
                "comment": r.rule_id,
            }
        )

    has_feat_gates = len(feat_gates) > 1

    lines: list[str] = []
    lines.append("/* This file is auto-generated by suite/disagen.")
    lines.append(" * DO NOT MANUALLY EDIT! Edit the architecture spec instead. */")
    lines.append("")
    lines.append(f"#ifdef {prefix}_GEN_PRELUDE")
    lines.append("")
    operand_types = _used_operand_types(spec)
    lines.extend(_emit_prelude(spec, operand_types))
    lines.append("#else")
    lines.append("")

    lines.append("enum {")
    lines.append(f"\t{prefix}_DESC_TAIL_HARD = 1 << 0,")
    lines.append(f"\t{prefix}_DESC_TAIL_SOFT = 1 << 1,")
    lines.append(f"\t{prefix}_DESC_INV_FALLBACK = 1 << 2,")
    lines.append(f"\t{prefix}_DESC_TAIL_HARD_FIRST = 1 << 3,")
    lines.append(f"\t{prefix}_DESC_FALLBACK = 1 << 4,")
    lines.append("};")
    lines.append("")

    if has_groups:
        lines.append("enum {")
        for bit_name, bit_val in spec.group_bits.values():
            lines.append(f"\t{bit_name} = 0x{bit_val:x}u,")
        lines.append("};")
        lines.append("")

    lines.append(f"#define {prefix}_REF_NODE_BIT 0x{NODE_BIT:x}u")
    lines.append(f"#define {prefix}_REF_CHAIN_BIT 0x{CHAIN_BIT:x}u")
    lines.append(f"#define {prefix}_REF_INDEX_MASK 0x{INDEX_MASK:x}u")
    tag_roots = unit_bits <= 16 and has_feat_gates and not has_inv_fallback
    if tag_roots:
        lines.append(f"#define {prefix}_REF_CHECK 0x{NODE_BIT | CHAIN_BIT:x}u")
    lines.append("")

    if has_feat_gates:
        lines.append("typedef struct {")
        lines.append(f"\t{ftype} req;")
        lines.append(f"\t{ftype} exc;")
        lines.append(f"}} {cp}_feat_gate;")
        lines.append("")

    lines.append("typedef struct {")
    lines.append("\tuint8_t byte_offset;")
    lines.append("\tuint8_t unit_bits;")
    lines.append("\tuint32_t mask;")
    lines.append("\tuint32_t match;")
    lines.append(f"}} {cp}_unit_check;")
    lines.append("")

    if has_fchecks:
        lines.append("typedef struct {")
        lines.append("\tuint64_t allowed;")
        lines.append("\tuint8_t byte_offset;")
        lines.append("\tuint8_t unit_bits;")
        lines.append("\tuint8_t shift;")
        lines.append("\tuint8_t mask;")
        lines.append(f"}} {cp}_field_check;")
        lines.append("")

    if has_nodes:
        lines.append("typedef struct {")
        lines.append("\tuint16_t table_idx;")
        lines.append("\tuint16_t fallback_ref;")
        lines.append("\tuint8_t byte_offset;")
        lines.append("\tuint8_t unit_bits;")
        lines.append("\tuint8_t shift;")
        lines.append("\tuint8_t mask;")
        lines.append(f"}} {cp}_switch_node;")
        lines.append("")

    lines.append("typedef struct {")
    lines.append("\tuint16_t tail_idx;")
    if has_fchecks:
        lines.append("\tuint16_t fcheck_idx;")
    lines.append("\tuint16_t shape_id;")
    lines.append("\tuint16_t imm_arg0;")
    lines.append("\tuint16_t imm_arg1;")
    lines.append("\tuint16_t op_access;")
    lines.append("\tuint16_t insn_id;")
    if has_feat_gates:
        lines.append("\tuint8_t feat_id;")
    lines.append("\tuint8_t tail_count;")
    if has_fchecks:
        lines.append("\tuint8_t fcheck_count;")
    for stage in pred_fields:
        lines.append(f"\tuint8_t {stage};")
    lines.append("\tuint8_t op_count;")
    lines.append("\tuint8_t op_size;")
    if has_groups:
        lines.append("\tuint8_t groups;")
    if has_print_fmts:
        lines.append("\tuint8_t print_fmt;")
    lines.append("\tuint8_t flags;")
    lines.append(f"}} {cp}_insn_desc;")
    lines.append("")

    if has_feat_gates:
        lines.append(f"static const {cp}_feat_gate g_{cp}_feat_gates[] = {{")
        for req_c, exc_c in feat_gates:
            lines.append(f"\t{{ {req_c}, {exc_c} }},")
        lines.append("};")
        lines.append("")

    lines.append(f"static const {cp}_unit_check g_{cp}_tail_checks[] = {{")
    if not verified.tail_pool:
        lines.append("\t{ 0 },")
    for u in verified.tail_pool:
        w = u.bits // 4
        lines.append(
            f"\t{{ {u.byte_offset}u, {u.bits}u, 0x{u.mask:0{w}x}u, 0x{u.match:0{w}x}u }},"
        )
    lines.append("};")
    lines.append("")

    if has_fchecks:
        lines.append(f"static const {cp}_field_check g_{cp}_field_checks[] = {{")
        for fc in fcheck_pool:
            lines.append(
                f"\t{{ 0x{fc.allowed:016x}ull, {fc.byte_offset}u, {fc.unit_bits}u, "
                f"{fc.shift}u, 0x{fc.mask:02x}u }},"
            )
        lines.append("};")
        lines.append("")

    lines.append(f"static const {cp}_insn_desc g_{cp}_descs[] = {{")
    for idx, d in enumerate(descs):
        fields_c = [f"{d['tail_idx']}u"]
        if has_fchecks:
            fields_c.append(f"{d['fcheck_idx']}u")
        fields_c.extend(
            [
                f"{d['shape_id']}u",
                d["imm_arg0"],
                d["imm_arg1"],
                f"0x{d['op_access']:04x}u",
                d["insn"],
            ]
        )
        if has_feat_gates:
            fields_c.append(f"{d['feat_id']}u")
        fields_c.append(f"{d['tail_count']}u")
        if has_fchecks:
            fields_c.append(f"{d['fcheck_count']}u")
        for stage in pred_fields:
            fields_c.append(f"{d['preds'].get(stage, 0)}u")
        fields_c.extend(
            [
                f"{d['op_count']}u",
                f"{d['op_size']}u",
            ]
        )
        if has_groups:
            fields_c.append(d["groups"])
        if has_print_fmts:
            fields_c.append(f"{d['print_fmt']}u")
        fields_c.append(d["flags"])
        lines.append(f"\t{{ {', '.join(fields_c)} }}, /* {idx:3d}: {d['comment']} */")
    lines.append("};")
    lines.append("")

    lines.append(f"static const uint16_t g_{cp}_chains[] = {{")
    chains = verified.chains
    for i in range(0, len(chains), 12):
        lines.append("\t" + ", ".join(str(x) for x in chains[i : i + 12]) + ",")
    lines.append("};")
    lines.append("")

    if has_nodes:
        lines.append(f"static const {cp}_switch_node g_{cp}_nodes[] = {{")
        lines.append("\t{ 0 },")
        for n in verified.nodes:
            lines.append(
                f"\t{{ {n.table_idx}u, 0x{n.fallback_ref:04x}u, "
                f"{n.byte_offset}u, {n.unit_bits}u, {n.shift}u, 0x{n.mask:02x}u }},"
            )
        lines.append("};")
        lines.append("")

        lines.append(f"static const uint16_t g_{cp}_sub_refs[] = {{")
        srefs = verified.sub_refs
        for i in range(0, len(srefs), 12):
            lines.append(
                "\t" + ", ".join(f"0x{x:04x}" for x in srefs[i : i + 12]) + ","
            )
        lines.append("};")
        lines.append("")

    # Only root tables use the fourth tag. A single descriptor has already
    # matched its first unit and may need just a feature or tail check.
    def root_entry(ref: int) -> int:
        if tag_roots and 0 < ref <= INDEX_MASK:
            d = descs[ref]
            if d["tail_count"] or d["feat_id"]:
                return ref | NODE_BIT | CHAIN_BIT
        return ref

    root_split_bits = int(enc.get("root_split_bits", 0))
    use_paged = unit_bits == 16 and root_split_bits > 0
    if unit_bits == 32:
        lines.append(f"#define {prefix}_ROOT_REF 0x{verified.root_ref:04x}u")
    elif use_paged:
        page_size = 1 << root_split_bits
        dir_type = "uint8_t" if len(verified.unique_pages) <= 255 else "uint16_t"
        lines.append(f"#define {prefix}_PAGE_SHIFT {root_split_bits}u")
        lines.append(f"#define {prefix}_PAGE_MASK 0x{page_size - 1:x}u")
        lines.append(f"#define {prefix}_UNIQUE_PAGES {len(verified.unique_pages)}u")
        lines.append("")
        lines.append(
            f"static const {dir_type} g_{cp}_page_dir[{len(verified.page_dir)}] = {{"
        )
        for i in range(0, len(verified.page_dir), 16):
            lines.append(
                "\t" + ", ".join(f"{x:3d}" for x in verified.page_dir[i : i + 16]) + ","
            )
        lines.append("};")
        lines.append("")
        lines.append(
            f"static const uint16_t g_{cp}_page_pool[{prefix}_UNIQUE_PAGES][{page_size}] = {{"
        )
        for pid, page in enumerate(verified.unique_pages):
            lines.append(f"\t{{ /* page {pid} */")
            for i in range(0, len(page), 16):
                lines.append(
                    "\t\t"
                    + ", ".join(f"0x{root_entry(x):04x}" for x in page[i : i + 16])
                    + ","
                )
            lines.append("\t},")
        lines.append("};")
    else:
        lines.append(
            f"static const uint16_t g_{cp}_root_table[{len(verified.root_refs)}] = {{"
        )
        for i in range(0, len(verified.root_refs), 12):
            lines.append(
                "\t"
                + ", ".join(
                    f"0x{root_entry(x):04x}" for x in verified.root_refs[i : i + 12]
                )
                + ","
            )
        lines.append("};")
    lines.append("")

    for ot in operand_types:
        lines.extend(_emit_operand_type_impl(ot, spec))

    lines.append(
        f"static bool {cp}_exec_shape({ctx_type} *ctx, const {cp}_insn_desc *desc, uint32_t u0)"
    )
    lines.append("{")
    lines.append("\t(void)u0;")
    shared = _emit_shared_operands(lines, t, verified.root_refs, descs, shape_samples)
    lines.append("\tswitch (desc->shape_id) {")
    for idx, (skey, sample_rule) in enumerate(shape_samples, start=1):
        if idx not in shared:
            lines.extend(_emit_shape_case(idx, skey, sample_rule, spec))
    lines.append("\tdefault:")
    lines.append("\t\treturn false;")
    lines.append("\t}")
    lines.append("}")
    lines.append("")

    if has_feat_gates:
        lines.append(
            f"static inline bool {cp}_desc_has_features(const {ctx_type} *ctx, uint8_t feat_id)"
        )
        lines.append("{")
        lines.append(f"\tconst {cp}_feat_gate *g = &g_{cp}_feat_gates[feat_id];")
        lines.append(f"\tif (g->req && !{cp}_has_feature(ctx, g->req))")
        lines.append("\t\treturn false;")
        lines.append(f"\tif (g->exc && {cp}_has_feature(ctx, g->exc))")
        lines.append("\t\treturn false;")
        lines.append("\treturn true;")
        lines.append("}")
        lines.append("")

    lines.append(
        f"static inline bool {cp}_tail_range_matches(const {ctx_type} *ctx, "
        f"uint16_t start_idx, uint8_t count)"
    )
    lines.append("{")
    lines.append("\tuint8_t i;")
    lines.append("\tfor (i = 0; i < count; ++i) {")
    lines.append(
        f"\t\tconst {cp}_unit_check *chk = &g_{cp}_tail_checks[start_idx + i];"
    )
    lines.append("\t\tuint32_t val = 0;")
    lines.append(
        "\t\tif (!bs_fetch_unit(&ctx->stream, chk->byte_offset, chk->unit_bits, &val))"
    )
    lines.append("\t\t\treturn false;")
    lines.append("\t\tif ((val & chk->mask) != chk->match)")
    lines.append("\t\t\treturn false;")
    lines.append("\t}")
    lines.append("\treturn true;")
    lines.append("}")
    lines.append("")

    if has_fchecks:
        lines.append(
            f"static inline bool {cp}_fcheck_range_matches(const {ctx_type} *ctx, "
            f"uint16_t start_idx, uint8_t count, uint8_t min_off, uint8_t max_off)"
        )
        lines.append("{")
        lines.append("\tuint8_t i;")
        lines.append("\tfor (i = 0; i < count; ++i) {")
        lines.append(
            f"\t\tconst {cp}_field_check *fc = &g_{cp}_field_checks[start_idx + i];"
        )
        lines.append("\t\tuint32_t val = 0;")
        lines.append("\t\tif (fc->byte_offset < min_off || fc->byte_offset > max_off)")
        lines.append("\t\t\tcontinue;")
        lines.append(
            "\t\tif (!bs_fetch_unit(&ctx->stream, fc->byte_offset, fc->unit_bits, &val))"
        )
        lines.append("\t\t\treturn false;")
        lines.append(
            "\t\tif (((fc->allowed >> ((val >> fc->shift) & fc->mask)) & 1u) == 0)"
        )
        lines.append("\t\t\treturn false;")
        lines.append("\t}")
        lines.append("\treturn true;")
        lines.append("}")
        lines.append("")

    lines.extend(_emit_pred_fn(pred_pool, spec))

    if has_groups:
        lines.append("#ifndef CAPSTONE_DIET")
        lines.append(
            f"static inline void {cp}_apply_groups(cs_detail *detail, uint8_t group_bits)"
        )
        lines.append("{")
        for gname, genum in spec.groups.items():
            bit_name = spec.group_bits[gname][0]
            lines.append(f"\tif (group_bits & {bit_name})")
            lines.append(
                f"\t\tdetail->groups[detail->groups_count++] = (uint8_t){genum};"
            )
        lines.append("}")
        lines.append("#endif")
        lines.append("")

    # Unified descriptor evaluator:
    #   1  = matched
    #   0  = missed / continue
    #  -1  = hard abort
    #  -2  = HARD_FIRST post-feature abort with fallback (only when has_inv_fallback)
    hf_fail_expr = (
        f"(desc->flags & {prefix}_DESC_INV_FALLBACK) ? -2 : -1"
        if has_inv_fallback
        else "-1"
    )
    if has_inv_fallback:
        lines.append(
            f"static inline int {cp}_eval_desc(const {ctx_type} *ctx, "
            f"const {cp}_insn_desc *desc, bool *emit_fallback, bool soft_miss_fb)"
        )
    else:
        lines.append(
            f"static inline int {cp}_eval_desc(const {ctx_type} *ctx, "
            f"const {cp}_insn_desc *desc)"
        )
    lines.append("{")
    lines.append("\tuint16_t idx = desc->tail_idx;")
    lines.append("\tuint8_t count = desc->tail_count;")
    if has_inv_fallback:
        lines.append(f"\tif ((desc->flags & {prefix}_DESC_FALLBACK) && *emit_fallback)")
        lines.append("\t\treturn 0;")

    def mismatch(start: str, count: str, lo: int, hi: int, stage: str) -> str:
        checks = [f"!{cp}_tail_range_matches(ctx, {start}, {count})"]
        if has_fchecks:
            checks.append(
                f"(desc->fcheck_count && !{cp}_fcheck_range_matches(ctx, desc->fcheck_idx, "
                f"desc->fcheck_count, {lo}u, {hi}u))"
            )
        if stage in pred_fields:
            checks.append(f"(desc->{stage} && !{cp}_check_pred(ctx, desc->{stage}))")
        return " ||\n\t\t    ".join(checks)

    # Only the root is a soft filter for every tail mode. HARD_FIRST commits
    # to its first tail before the feature gate and to the rest afterwards.
    if unit_bits == 32:
        root_miss = mismatch("idx", "1u", 0, 0, "root_pred")
        lines.append(f"\tif ({root_miss})")
        lines.append("\t\treturn 0;")
        lines.append("\t++idx;")
        lines.append("\t--count;")
    off = unit_bits // 8
    first_miss = mismatch("idx", "1u", off, off, "first_pred")
    tail_miss = mismatch("idx", "count", off, 0xFF, "tail_pred")
    rest_miss = mismatch("idx + 1u", "count - 1u", off + 1, 0xFF, "tail_pred")
    lines.append(f"\tif (desc->flags & {prefix}_DESC_TAIL_HARD_FIRST) {{")
    lines.append(f"\t\tif ({first_miss})")
    lines.append("\t\t\treturn -1;")
    lines.append(f"\t}} else if (count && ({tail_miss})) {{")
    lines.append(f"\t\tif (desc->flags & {prefix}_DESC_TAIL_HARD)")
    lines.append("\t\t\treturn -1;")
    if has_inv_fallback:
        condition = f"soft_miss_fb && (desc->flags & {prefix}_DESC_INV_FALLBACK)"
        if has_feat_gates:
            condition += f" &&\n\t\t    (!desc->feat_id || {cp}_desc_has_features(ctx, desc->feat_id))"
        lines.append(f"\t\tif ({condition})")
        lines.append("\t\t\t*emit_fallback = true;")
    lines.append("\t\treturn 0;")
    lines.append("\t}")
    if has_feat_gates:
        lines.append(
            f"\tif (desc->feat_id && !{cp}_desc_has_features(ctx, desc->feat_id)) {{"
        )
        if has_inv_fallback:
            lines.append(f"\t\tif (desc->flags & {prefix}_DESC_INV_FALLBACK)")
            lines.append("\t\t\t*emit_fallback = true;")
        lines.append("\t\treturn 0;")
        lines.append("\t}")
    lines.append(f"\tif ((desc->flags & {prefix}_DESC_TAIL_HARD_FIRST) &&")
    lines.append(f"\t    ({rest_miss}))")
    lines.append(f"\t\treturn {hf_fail_expr};")
    lines.append("\treturn 1;")
    lines.append("}")
    lines.append("")

    # Positive descriptor IDs, zero misses and negative aborts have to survive
    # node boundaries. Only a miss may descend into the node's fallback.
    fb_params = ", bool *emit_fallback, bool soft_miss_fb" if has_inv_fallback else ""
    fb_args = ", emit_fallback, false" if has_inv_fallback else ""
    single_args = ", emit_fallback, soft_miss_fb" if has_inv_fallback else ""
    lines.append(
        f"static inline int {cp}_dispatch_ref(const {ctx_type} *ctx, uint16_t ref{fb_params})"
    )
    lines.append("{")
    if has_nodes:
        lines.append(f"\twhile (ref & {prefix}_REF_NODE_BIT) {{")
        lines.append(
            f"\t\tconst {cp}_switch_node *node = &g_{cp}_nodes[ref & {prefix}_REF_INDEX_MASK];"
        )
        lines.append("\t\tuint32_t val;")
        if has_inv_fallback:
            lines.append("\t\tsoft_miss_fb = false;")
        lines.append(
            "\t\tif (bs_fetch_unit(&ctx->stream, node->byte_offset, node->unit_bits, &val)) {"
        )
        lines.append(
            f"\t\t\tuint16_t sub = g_{cp}_sub_refs[node->table_idx + ((val >> node->shift) & node->mask)];"
        )
        lines.append("\t\t\tif (sub) {")
        lines.append(f"\t\t\t\tint rc = {cp}_dispatch_ref(ctx, sub{fb_args});")
        lines.append("\t\t\t\tif (rc)")
        lines.append("\t\t\t\t\treturn rc;")
        lines.append("\t\t\t}")
        lines.append("\t\t}")
        lines.append("\t\tref = node->fallback_ref;")
        lines.append("\t}")
    lines.append("\tif (!ref)")
    lines.append("\t\treturn 0;")
    lines.append(f"\tif (!(ref & {prefix}_REF_CHAIN_BIT)) {{")
    lines.append(f"\t\tint rc = {cp}_eval_desc(ctx, &g_{cp}_descs[ref]{single_args});")
    lines.append("\t\treturn rc > 0 ? (int)ref : rc;")
    lines.append("\t}")
    lines.append("\t{")
    lines.append(
        f"\t\tconst uint16_t *p = &g_{cp}_chains[ref & {prefix}_REF_INDEX_MASK];"
    )
    lines.append("\t\tfor (; *p; ++p) {")
    lines.append(f"\t\t\tint rc = {cp}_eval_desc(ctx, &g_{cp}_descs[*p]{fb_args});")
    lines.append("\t\t\tif (rc)")
    lines.append("\t\t\t\treturn rc > 0 ? (int)*p : rc;")
    lines.append("\t\t}")
    lines.append("\t}")
    lines.append("\treturn 0;")
    lines.append("}")
    lines.append("")

    lines.append(f"static void {cp}_gen_disassemble({ctx_type} *ctx)")
    lines.append("{")
    if has_inv_fallback:
        lines.append("\tbool emit_fallback = false;")
    lines.append("\tuint32_t u0;")
    lines.append("\tint id;")
    lines.append("\tctx->op_access = 0;")
    if has_print_fmts:
        lines.append("\tctx->inst->flags = 0;")
    lines.append(f"\tif (!bs_avail(&ctx->stream, {off}u))")
    lines.append("\t\treturn;")
    lines.append(f"\tctx->features = {cp}_expand_features(ctx->features);")
    if unit_bits == 32:
        ref = f"{prefix}_ROOT_REF"
    else:
        lines.append(f"\tu0 = bs_peek_u{unit_bits}(&ctx->stream);")
        if use_paged:
            ref = f"g_{cp}_page_pool[g_{cp}_page_dir[u0 >> {prefix}_PAGE_SHIFT]][u0 & {prefix}_PAGE_MASK]"
        else:
            ref = f"g_{cp}_root_table[u0]"
    root_args = ""
    if has_inv_fallback:
        root_args = ", &emit_fallback, " + ("false" if unit_bits == 32 else "true")
    if not tag_roots:
        lines.append(f"\tid = {cp}_dispatch_ref(ctx, {ref}{root_args});")
    else:
        lines.append(f"\tuint16_t ref = {ref};")
        lines.append("\tid = ref;")
        lines.append(f"\tif (ref > {prefix}_REF_INDEX_MASK) {{")
        lines.append(f"\t\tif (ref >= {prefix}_REF_CHECK)")
        lines.append(f"\t\t\tref &= {prefix}_REF_INDEX_MASK;")
        lines.append(f"\t\tid = {cp}_dispatch_ref(ctx, ref{root_args});")
        lines.append("\t}")
    lines.append("\tif (id > 0) {")
    lines.append(f"\t\tconst {cp}_insn_desc *desc = &g_{cp}_descs[id];")
    lines.append(f"\t\tu0 = bs_read_u{unit_bits}(&ctx->stream);")
    lines.append("\t\tctx->op_access = desc->op_access;")
    if has_print_fmts:
        lines.append("\t\tctx->inst->flags = desc->print_fmt;")
    lines.append(f"\t\tif (!{cp}_exec_shape(ctx, desc, u0) ||")
    lines.append("\t\t    ctx->stream.pos > ctx->stream.code_len)")
    lines.append(f"\t\t\t{rej_fn}(ctx);")
    if has_groups:
        lines.append("#ifndef CAPSTONE_DIET")
        lines.append("\t\tuint8_t groups = desc->groups;")
        lines.append(
            "\t\tif (groups && ctx->inst->Opcode != 0 && ctx->inst->flat_insn &&"
        )
        lines.append("\t\t    ctx->inst->flat_insn->detail)")
        lines.append(f"\t\t\t{cp}_apply_groups(ctx->inst->flat_insn->detail, groups);")
        lines.append("#endif")
    if has_inv_fallback and fb_fn:
        lines.append("\t} else if (id == -2 || (id == 0 && emit_fallback)) {")
        lines.append(f"\t\tu0 = bs_read_u{unit_bits}(&ctx->stream);")
        lines.append(f"\t\t{fb_fn}(ctx, u0);")
    lines.append("\t}")
    if has_inv_fallback and not fb_fn:
        lines.append("\t(void)emit_fallback;")
    lines.append("}")
    lines.append("")
    lines.append("#endif")
    lines.append("")

    return "\n".join(lines), len(shape_samples)


def _emit_operand_type_impl(ot: OperandTypeSpec, spec: ArchSpec) -> list[str]:
    t = spec.target
    cp = t["c_prefix"]
    ctx_type = f"{cp}_disasm_ctx"
    op_type = t["op_type"]
    p_decls = "".join(f", {p.c_type} {p.name}" for p in ot.params)
    param_names = {p.name for p in ot.params}
    val_expr = "raw" if ot.bits == 32 else f"raw & 0x{(1 << ot.bits) - 1:x}u"

    lines: list[str] = [
        f"static bool {cp}_decode_{ot.name}({ctx_type} *ctx, {op_type} *op, "
        f"uint32_t raw{p_decls})",
        "{",
        f"\tuint32_t val = {val_expr};",
    ]
    for p in ot.params:
        lines.append(f"\t(void){p.name};")

    def render_case_return(case) -> str:
        cargs = ["ctx", "op"]
        for tok in case.call_args:
            if tok in case.fields:
                cargs.append(emit_field_extract_c(case.fields[tok], {0: "val"}))
            elif tok in param_names:
                cargs.append(tok)
            else:
                cargs.append(_const_arg_c(tok))
        return f"return {case.call_fn}({', '.join(cargs)});"

    if ot.bits <= 6:
        # Peel contiguous ranges starting at zero. This avoids an indirect
        # branch for each register bank while keeping sparse values in a switch.
        start = 0
        in_switch = False
        for case in ot.cases:
            vals = sorted(case.values)
            if not in_switch:
                end = start + len(vals)
                if len(vals) > 1 and vals[0] == start and vals[-1] == end - 1:
                    lines.append(f"\tif (val < 0x{end:x}u) /* {case.name} */")
                    lines.append(f"\t\t{render_case_return(case)}")
                    start = end
                    continue
                lines.append("\tswitch (val) {")
                in_switch = True
            for i in range(0, len(vals), 4):
                chunk = " ".join(f"case 0x{v:02x}u:" for v in vals[i : i + 4])
                suffix = f" /* {case.name} */" if i == 0 else ""
                lines.append(f"\t{chunk}{suffix}")
            lines.append(f"\t\t{render_case_return(case)}")
        if in_switch:
            lines.append("\tdefault:")
            lines.append("\t\treturn false;")
            lines.append("\t}")
        else:
            lines.append("\treturn false;")
    else:
        for case in ot.cases:
            if case.unit.mask == 0:
                lines.append(f"\t{render_case_return(case)} /* {case.name} */")
            else:
                lines.append(
                    f"\tif ((val & 0x{case.unit.mask:x}u) == 0x{case.unit.match:x}u) "
                    f"/* {case.name} */"
                )
                lines.append(f"\t\t{render_case_return(case)}")
        lines.append("\treturn false;")

    lines.append("}")
    lines.append("")
    return lines


def emit_print_tables_inc(spec: ArchSpec) -> str:
    pcfg = spec.print_cfg
    has_print_ops = pcfg is not None and bool(pcfg.operand_fn)
    has_print_tables = pcfg is not None and bool(pcfg.tables)
    if not spec.enum_names and not has_print_ops and not has_print_tables:
        return ""

    t = spec.target
    prefix = t["prefix"]
    cp = t["c_prefix"]
    detail_type = t["detail_type"]
    operands_f = t.get("operands_field", "operands")

    lines: list[str] = [
        "/* This file is auto-generated by suite/disagen.",
        " * DO NOT MANUALLY EDIT! Edit the architecture spec instead. */",
        "",
    ]

    if has_print_ops:
        assert pcfg is not None and pcfg.operand_fn is not None
        lines.append(f"#ifdef {prefix}_GEN_PRINT_OPS")
        lines.append("")
        lines.append("#ifndef CAPSTONE_DIET")
        lines.append(
            f"static void {cp}_gen_print_operands(SStream *O, const MCInst *MI, "
            f"const {detail_type} *ext)"
        )
        lines.append("{")
        lines.append("\tuint8_t i;")
        lines.append("\tswitch (MI->flags) {")
        for pfmt in spec.print_formats:
            lines.append(f"\tcase {pfmt.fmt_id}u:")
            for tok in pfmt.tokens:
                if tok.kind == "lit":
                    lines.append(
                        f"\t\tSStream_concat0(O, {_c_string_literal(tok.text)});"
                    )
                else:
                    fn = (
                        pcfg.formatters[tok.formatter]
                        if tok.formatter is not None
                        else pcfg.operand_fn
                    )
                    lines.append(
                        f"\t\t{fn}(O, MI, ext, &ext->{operands_f}[{tok.op_idx}]);"
                    )
            lines.append("\t\treturn;")
        lines.append("\tdefault:")
        lines.append("\t\tfor (i = 0; i < ext->op_count; ++i) {")
        lines.append("\t\t\tif (i > 0)")
        lines.append(
            f"\t\t\t\tSStream_concat0(O, {_c_string_literal(pcfg.separator)});"
        )
        lines.append(f"\t\t\t{pcfg.operand_fn}(O, MI, ext, &ext->{operands_f}[i]);")
        lines.append("\t\t}")
        lines.append("\t\treturn;")
        lines.append("\t}")
        lines.append("}")
        lines.append("#endif")
        lines.append("")
        lines.append("#else")
        lines.append("")

    lines.append("#ifndef CAPSTONE_DIET")
    lines.append("")

    for en in spec.enum_names.values():
        syms = spec.enums.get(en.enum_key, [])
        if en.kind == "array":
            lines.append(f"static const char *const {en.c_name}[] = {{")
            rendered = [
                (
                    sym[len(en.strip_prefix) :].lower()
                    if en.strip_prefix and sym.startswith(en.strip_prefix)
                    else sym.lower()
                )
                for sym in syms
            ]
            step = 5 if len(rendered) > 100 else 6
            for i in range(0, len(rendered), step):
                lines.append(
                    "\t" + ", ".join(f'"{n}"' for n in rendered[i : i + step]) + ","
                )
            lines.append("};")
            lines.append("")
        elif en.kind == "name_map":
            lines.append(f"static const name_map {en.c_name}[] = {{")
            for sym in syms:
                if sym == en.invalid:
                    lines.append(f"\t{{ {sym}, NULL }},")
                else:
                    short = (
                        sym[len(en.strip_prefix) :].lower()
                        if en.strip_prefix and sym.startswith(en.strip_prefix)
                        else sym.lower()
                    )
                    lines.append(f'\t{{ {sym}, "{short}" }},')
            lines.append("};")
            lines.append("")

    if has_print_tables:
        assert pcfg is not None
        for tname, entries in pcfg.tables.items():
            lines.append(f"static const char *const {tname}[] = {{")
            for i in range(0, len(entries), 6):
                lines.append(
                    "\t"
                    + ", ".join(_c_string_literal(e) for e in entries[i : i + 6])
                    + ","
                )
            lines.append("};")
            lines.append("")

    lines.append("#endif")
    if has_print_ops:
        lines.append("")
        lines.append("#endif")
    lines.append("")
    return "\n".join(lines)
