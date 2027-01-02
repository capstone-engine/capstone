"""M68K operand layouts, extension choices and data representatives."""

from __future__ import annotations

import importlib
import struct
from functools import lru_cache
from typing import NamedTuple

from .pattern import extract_field_py
from .space import Adapter, Choice, Consumption, Variant, axis


class _Op(NamedTuple):
    form: str
    mode: str | None = None
    kind: str = ""
    width: int = 0
    error: str | None = None


# The key is the expanded CallSpec decoder, not the instruction mnemonic.
_FIXED = {
    "decode_dreg": "REG_DIRECT_DATA",
    "decode_areg": "REG_DIRECT_ADDR",
    "decode_areg_pd": "REGI_ADDR_PRE_DEC",
    "decode_areg_pi": "REGI_ADDR_POST_INC",
    "decode_ea_predec": "REGI_ADDR_PRE_DEC",
    "decode_mem_areg_pi": "REGI_ADDR_POST_INC",
    "decode_mem_areg_ind": "REGI_ADDR",
    "decode_imm_val": "IMMEDIATE",
    "decode_imm_mov3q": "IMMEDIATE",
    "decode_imm_qdata3": "IMMEDIATE",
    "decode_imm_cp_id": "IMMEDIATE",
    "decode_imm_s7": "IMMEDIATE",
    "decode_br_disp8": "BRANCH_DISPLACEMENT",
    **dict.fromkeys(
        (
            "decode_dreg_am_none",
            "decode_areg_am_none",
            "decode_da_reg",
            "decode_fixed_reg",
            "decode_dreg_pair",
            "decode_da_reg_pair",
            "decode_reg_bits",
            "decode_reg_bits_rev",
            "decode_fpreg",
            "decode_fpreg_pair",
            "decode_fmovem_list",
            "decode_cf_acc",
            "decode_cf_acc_mem",
            "decode_cf_primary_acc",
            "decode_cf_accext",
            "decode_cf_shift",
        )
    ),
}
_READS = {
    "decode_ea_disp16": ("REGI_ADDR_DISP", "disp", 2),
    "decode_ea_pc_disp16": ("PCI_DISP", "disp", 2),
    "decode_ea_abs16": ("ABSOLUTE_DATA_SHORT", "address", 2),
    "decode_mem_abs_long": ("ABSOLUTE_DATA_LONG", "address", 4),
    "decode_imm_8": ("IMMEDIATE", "byte", 2),
    "decode_imm_16": ("IMMEDIATE", "int", 2),
    "decode_imm_32": ("IMMEDIATE", "int", 4),
    "decode_simm_32": ("IMMEDIATE", "int", 4),
    "decode_br_disp16": ("BRANCH_DISPLACEMENT", "disp", 2),
    "decode_br_cp_disp16": ("BRANCH_DISPLACEMENT", "disp", 2),
    "decode_br_disp32": ("BRANCH_DISPLACEMENT", "disp", 4),
}
_SPECIAL = {
    "decode_ea_index",
    "decode_ea_imm",
    "decode_ea_bf",
    "decode_fpu_ea",
    "decode_ctrl_reg",
    "decode_cf_mac_ea",
    "decode_cf_da_reg",
    "decode_cf_mac_half_reg",
}
_POST = {"post_fpu_unary_collapse", "post_fpu_ext_size"}
_FPU_WIDTHS = (4, 4, 12, 12, 2, 8, 2)
_FPU_KINDS = ("int", "single", "extended", "packed", "int", "double", "byte")


def _mode(name):
    return "M68K_AM_" + name if name else None


def _arg(token, values):
    if token in values:
        return values[token]
    if token.startswith("M68K_"):
        return token
    return int(token, 0)


def _index(word, pc):
    if not word & 0x100:
        am = "PCI_INDEX_8_BIT_DISP" if pc else "AREGI_INDEX_8_BIT_DISP"
        return _mode(am), "brief", (2,), None
    iis = word & 7
    bd = (word >> 4) & 3
    reason = None
    if word & 8:
        reason = "index-reserved-bit"
    elif not bd:
        reason = "index-reserved-bd"
    elif iis == 4:
        reason = "index-reserved-iis"
    elif word & 0x40 and iis > 4:
        reason = "index-suppressed-post"
    if reason:
        return None, reason, (2,), reason
    if iis:
        am = ("PC_" if pc else "") + (
            "MEMI_PRE_INDEX" if iis < 4 else "MEMI_POST_INDEX"
        )
    else:
        am = "PCI_INDEX_BASE_DISP" if pc else "AREGI_INDEX_BASE_DISP"
    reads = [2]
    if bd > 1:
        reads.append(2 if bd == 2 else 4)
    if (iis & 3) > 1:
        reads.append(2 if (iis & 3) == 2 else 4)
    return _mode(am), f"full:{word & 0xff:02x}", tuple(reads), None


@lru_cache(maxsize=4)
def _indexed(pc, compact):
    if compact:
        words = [0, 0x110, 0x111, 0x115]
    else:
        words = [0]
        for suppression in (0, 0x40, 0x80, 0xC0):
            for bd in (0x10, 0x20, 0x30):
                for iis in (0, 1, 2, 3, 5, 6, 7):
                    if suppression & 0x40 and iis > 4:
                        continue
                    words.append(0x100 | suppression | bd | iis)
        words.extend((0x118, 0x100, 0x114, 0x155))
    result = []
    for word in words:
        mode, form, reads, reason = _index(word, pc)
        data = word.to_bytes(2, "big") + bytes(sum(reads) - 2)
        result.append(Variant(data, (mode,), (form,), reads, reason))
    return tuple(result)


@lru_cache(maxsize=512)
def _variants(ops, compact):
    choices = []
    for op in ops:
        if op.kind in ("index", "pc_index"):
            choices.append(
                tuple(
                    v._replace(forms=(op.form + ":" + v.forms[0],))
                    for v in _indexed(op.kind == "pc_index", compact)
                )
            )
        else:
            reads = (op.width,) if op.width else ()
            choices.append(
                (Variant(bytes(op.width), (op.mode,), (op.form,), reads, op.error),)
            )
        if op.error:
            break
    base = [c[0] for c in choices]
    rows = [base]
    indices = [i for i, c in enumerate(choices) if len(c) > 1]
    if compact:
        # Pair independent modes by position rather than taking their product.
        if indices:
            for j in range(1, len(choices[indices[0]])):
                rows.append([c[j] if len(c) > 1 else c[0] for c in choices])
    else:
        for i in indices:
            for v in choices[i][1:]:
                rows.append([*base[:i], v, *base[i + 1 :]])
        if len(indices) > 1:
            rows.append([max(c, key=lambda v: len(v.data)) for c in choices])
    result = []
    for row in rows:
        for i, item in enumerate(row):
            if item.reason:
                row = row[: i + 1]
                break
        result.append(
            Variant(
                b"".join(v.data for v in row),
                tuple(v.modes[0] for v in row),
                tuple(v.forms[0] for v in row),
                tuple(n for v in row for n in v.reads),
                row[-1].reason if row else None,
            )
        )
    return tuple(result)


@lru_cache(maxsize=64)
def _integers(bits, mask=False):
    sign = 1 << (bits - 1)
    limit = 2 * sign - 1
    values = [0, 1, sign - 1, sign, limit, 0x1122334455667788 & limit]
    if mask:
        values.extend((1, sign))
    return tuple(dict.fromkeys(values))


def _samples(kind, width):
    if kind in ("single", "double"):
        for number in (0.0, 1.0, -1.0):
            yield struct.pack(">f" if kind == "single" else ">d", number)
    elif kind in ("extended", "packed"):
        yield bytes(width)
        for sign in (0, 0x8000):
            if kind == "extended":
                yield struct.pack(">HHQ", sign | 0x3FFF, 0, 0x8000000000000000)
            else:
                yield struct.pack(">IQ", (sign << 16) | 1, 0)
    else:
        for value in _integers(8 if kind == "byte" else width * 8):
            yield value.to_bytes(width, "big")


class M68KAdapter(Adapter):
    def __init__(self, spec):
        self.composites = {}
        for name, operand in spec.operand_types.items():
            if not operand.all_set.complete:
                raise ValueError(f"unexpanded operand domain {name}")
            cases = {}
            for case in operand.cases:
                self._check_leaf(case.call_fn)
                for val in case.values:
                    args = {
                        k: extract_field_py(f, {0: val}) for k, f in case.fields.items()
                    }
                    cases[val] = case, args
            self.composites["m68k_decode_" + name] = operand, cases
        controls = spec.tables.get("control_regs")
        self.controls = (
            {int(k, 0) for k in controls.raw["entries"]} if controls else set()
        )
        super().__init__(spec)

    @staticmethod
    def _check_leaf(fn):
        if fn not in _FIXED and fn not in _READS and fn not in _SPECIAL:
            raise ValueError(f"unknown M68K operand decoder: {fn}")

    def validate(self, rule):
        for call in rule.op_calls:
            if call.decoder not in self.composites:
                self._check_leaf(call.decoder)
            if call.decoder == "decode_ctrl_reg" and not self.controls:
                raise ValueError("decode_ctrl_reg needs control_regs")
        if rule.post_call and rule.post_call.decoder not in _POST:
            raise ValueError(f"unknown M68K post action: {rule.post_call.decoder}")

    def root_classes(self, rule):
        for call in rule.op_calls:
            fn, args = call.decoder, call.args
            if fn in ("decode_ea_bf", "decode_cf_mac_ea", "decode_fpu_ea"):
                fn = "m68k_decode_ea"
            if fn in self.composites:
                operand, cases = self.composites[fn]
                yield rule.fields[args[0]], tuple(
                    cases[i][0].name if i in cases else None
                    for i in range(1 << operand.bits)
                )
            elif fn in ("decode_cf_da_reg", "decode_cf_mac_half_reg"):
                yield rule.fields[args[0]], tuple(i >> 3 for i in range(16))
            elif fn in ("decode_ctrl_reg", "decode_ea_imm", "decode_ea_index"):
                for name in args:
                    if name in rule.fields:
                        yield rule.fields[name], None
            for name in args[1:]:
                if name in rule.fields:
                    yield rule.fields[name], None
        if rule.post_call:
            for name in rule.post_call.args:
                yield rule.fields[name], None

    def axes(self, rule, compact):
        for call in rule.op_calls:
            fn, args = call.decoder, call.args
            if fn in self.composites:
                field = rule.fields[args[0]]
                if any(seg.unit_idx for seg in field.segments):
                    operand, _ = self.composites[fn]
                    yield tuple(
                        Choice(
                            case.name, ((field.name, case.unit.mask, case.unit.match),)
                        )
                        for case in operand.cases
                    )
            elif fn == "decode_ctrl_reg":
                keys = sorted(self.controls)
                if not compact:
                    keys.append(next(i for i in range(4096) if i not in self.controls))
                yield axis(rule.fields[args[0]], keys)
            elif fn == "decode_fpu_ea":
                if args[-1] in rule.fields:
                    yield axis(rule.fields[args[-1]])
            elif fn in ("decode_cf_da_reg", "decode_cf_mac_half_reg"):
                field = rule.fields[args[0]]
                if any(seg.unit_idx for seg in field.segments):
                    yield axis(field, (0, 8), 8)
                if not compact and fn == "decode_cf_mac_half_reg":
                    yield axis(rule.fields[args[1]])
            elif not compact and fn == "decode_ea_bf":
                for name in (args[1], args[3]):
                    yield axis(rule.fields[name])
            elif not compact and fn in ("decode_cf_mac_ea", "decode_cf_shift"):
                if args[-1] in rule.fields:
                    yield axis(rule.fields[args[-1]])
            elif not compact and fn in (
                "decode_dreg_pair",
                "decode_da_reg_pair",
                "decode_fpreg_pair",
            ):
                if all(
                    t in rule.fields
                    and all(s.unit_idx for s in rule.fields[t].segments)
                    for t in args
                ):
                    yield self._relation(rule, *args)
        if (
            not compact
            and rule.post_call
            and rule.post_call.decoder == "post_fpu_unary_collapse"
        ):
            yield self._relation(rule, *rule.post_call.args)

    @staticmethod
    def _relation(rule, left, right):
        mask = (1 << rule.fields[left].width) - 1
        return tuple(
            Choice(f"{left}{op}{right}", ((left, mask, val), (right, mask, 0)))
            for op, val in (("=", 0), ("!=", 1))
        )

    def _op(self, fn, args, profile, form=None):
        if fn in self.composites:
            operand, cases = self.composites[fn]
            if args[0] not in cases:
                return _Op(operand.name, error="operand-case")
            case, local = cases[args[0]]
            values = {**local, **{p.name: v for p, v in zip(operand.params, args[1:])}}
            subargs = tuple(_arg(t, values) for t in case.call_args)
            return self._op(
                case.call_fn, subargs, profile, f"{operand.name}:{case.name}"
            )
        form = form or fn.removeprefix("decode_")
        if fn == "decode_cf_primary_acc":
            form += ":acc0" if "CF_EMAC" in profile.features else ":acc"
        if fn in _FIXED:
            return _Op(form, _mode(_FIXED[fn]))
        if fn in _READS:
            mode, kind, width = _READS[fn]
            return _Op(form, _mode(mode), kind, width)
        if fn in ("decode_cf_da_reg", "decode_cf_mac_half_reg"):
            mode = "REG_DIRECT_ADDR" if args[0] & 8 else "REG_DIRECT_DATA"
            return _Op(form + ":" + mode, _mode(mode))
        if fn == "decode_ctrl_reg":
            return _Op(
                form, error=None if args[0] in self.controls else "control-register"
            )
        if fn == "decode_ea_index":
            return _Op(form, kind="pc_index" if args[1] else "index")
        if fn == "decode_ea_imm":
            size = args[0]
            width = 2 if size in (1, 2) else 4 if size == 4 else 8
            return _Op(form, _mode("IMMEDIATE"), "byte" if size == 1 else "int", width)
        if fn in ("decode_ea_bf", "decode_cf_mac_ea"):
            return self._op(
                "m68k_decode_ea",
                (args[0], 1 if fn == "decode_ea_bf" else args[1]),
                profile,
            )
        if fn == "decode_fpu_ea":
            ea, fmt = args
            if fmt >= len(_FPU_WIDTHS) or (
                "CF_FPU" in profile.features and fmt in (2, 3)
            ):
                return _Op(form, error="fpu-format")
            if ea >> 3 == 1 or (ea < 8 and fmt in (2, 3, 5)):
                return _Op(form, error="fpu-register")
            if ea == 0x3C:
                return _Op(
                    "ea:imm", _mode("IMMEDIATE"), _FPU_KINDS[fmt], _FPU_WIDTHS[fmt]
                )
            return self._op("m68k_decode_ea", (ea, _FPU_WIDTHS[fmt]), profile)
        raise ValueError(f"unclassified decoder {fn}")

    def _layout(self, rule, fields, profile):
        values = {"size": rule.size, **fields}
        ops = tuple(
            self._op(call.decoder, tuple(_arg(t, values) for t in call.args), profile)
            for call in rule.op_calls
        )
        if rule.post_call and rule.post_call.decoder == "post_fpu_unary_collapse":
            src, dst = rule.post_call.args
            if values[src] == values[dst]:
                return ops[:1]
        return ops

    def variants(self, rule, fields, profile, compact):
        return _variants(self._layout(rule, fields, profile), compact)

    def consume(self, rule, fields, profile, data, offset):
        modes, forms, reads = [], [], []
        for op in self._layout(rule, fields, profile):
            if op.error:
                return Consumption(offset, reason=op.error)
            form, mode = op.form, op.mode
            widths = (op.width,) if op.width else ()
            if op.kind in ("index", "pc_index"):
                if offset + 2 > len(data):
                    return Consumption(offset, reason="short-operand")
                word = int.from_bytes(data[offset : offset + 2], "big")
                mode, suffix, widths, reason = _index(word, op.kind == "pc_index")
                if reason:
                    return Consumption(offset, reason=reason)
                form += ":" + suffix
            for width in widths:
                if offset + width > len(data):
                    return Consumption(offset, reason="short-operand")
                offset += width
                reads.append(width)
            modes.append(mode)
            forms.append(form)
        return Consumption(offset, tuple(modes), tuple(forms), tuple(reads))

    def boundaries(self, rule, fields, variant, profile, seen):
        rid = rule.rule_id
        key = (rid, variant.forms, variant.reads, fields.get("fmt"))
        if key in seen:
            return
        seen.add(key)
        for pos, call in enumerate(rule.op_calls):
            for j, name in enumerate(call.args):
                field = rule.fields.get(name)
                if not field or any(not s.unit_idx for s in field.segments):
                    continue
                if call.decoder in ("decode_ctrl_reg", "decode_fpu_ea"):
                    continue
                kind = "reg"
                if call.decoder in (
                    "decode_reg_bits",
                    "decode_reg_bits_rev",
                    "decode_fmovem_list",
                ):
                    kind = "mask"
                elif (
                    call.decoder.startswith("decode_imm_")
                    or call.decoder == "decode_ea_bf"
                ):
                    kind = "integer"
                mark = (rid, pos, name, field.width)
                if mark in seen:
                    continue
                seen.add(mark)
                values = (
                    (0, (1 << field.width) - 1)
                    if kind == "reg"
                    else _integers(field.width, kind == "mask")
                )
                for value in values:
                    if value != fields[name]:
                        yield f"{kind}:{pos}:{j}={value}", name, value
        start = 0
        for pos, op in enumerate(self._layout(rule, fields, profile)):
            if op.kind in ("index", "pc_index"):
                word = int.from_bytes(variant.data[start : start + 2], "big")
                _, form, reads, _ = _index(word, op.kind == "pc_index")
                mark = (rid, pos, op.kind, "brief" if form == "brief" else "full")
                if mark not in seen and not word & 0x40:
                    seen.add(mark)
                    bits = [0x8000, 0x7000, 0x800, 0x200, 0x400, 0x600]
                    if form == "brief":
                        bits.extend(_integers(8))
                    for value in bits:
                        yield f"index:{pos}={value}", None, variant.data[:start] + (
                            word | value
                        ).to_bytes(2, "big") + variant.data[start + 2 :]
                start += 2
                parts = []
                for n in reads[1:]:
                    parts.append(("base" if not parts and word & 0x20 else "outer", n))
            elif op.width:
                parts = [(op.kind, op.width)]
            else:
                continue
            for kind, width in parts:
                mark = (rid, pos, kind, width)
                if mark not in seen:
                    seen.add(mark)
                    for sample in _samples(kind, width):
                        yield f"{kind}:{pos}={sample.hex()}", None, variant.data[
                            :start
                        ] + sample + variant.data[start + width :]
                start += width

    def frame(self, data):
        return bytes.fromhex("4e71"), bytes.fromhex("4e714e75")

    def details(self, insn):
        names = _detail_names()
        kind = names["SIZE_TYPE"][insn.op_size.type]
        result = {"op_size_type": kind}
        size = insn.op_size.size
        if size:
            category = kind.removeprefix("M68K_SIZE_TYPE_")
            result["op_size_" + category.lower()] = names[category + "_SIZE"][size]
        if insn.operands:
            result["operands"] = [
                _operand_detail(insn, op, names) for op in insn.operands
            ]
        return result


@lru_cache(maxsize=1)
def _detail_names():
    m68k_const = importlib.import_module("capstone.m68k_const")

    names = {}
    for kind in ("OP", "AM", "SIZE_TYPE", "CPU_SIZE", "FPU_SIZE", "OP_FLAG"):
        names[kind] = {
            value: key
            for key, value in vars(m68k_const).items()
            if key.startswith(f"M68K_{kind}_")
            and not (
                kind == "OP"
                and key.startswith(("M68K_OP_FLAG_", "M68K_OP_BR_DISP_SIZE_"))
            )
        }
    return names


def _operand_detail(insn, op, names):
    kind = names["OP"][op.type]
    result = {"type": kind}
    if op.address_mode:
        result["address_mode"] = names["AM"][op.address_mode]
    if op.flags:
        flags = names["OP_FLAG"]
        if op.flags & ~sum(flags):
            raise ValueError(f"unknown M68K operand flags: {op.flags:#x}")
        result["flags"] = [symbol for bit, symbol in flags.items() if op.flags & bit]
    if kind == "M68K_OP_REG":
        result["reg"] = insn.reg_name(op.reg)
    elif kind == "M68K_OP_REG_PAIR":
        result["reg_pair_0"] = insn.reg_name(op.reg_pair.reg_0)
        result["reg_pair_1"] = insn.reg_name(op.reg_pair.reg_1)
    elif kind == "M68K_OP_IMM":
        result["imm"] = op.imm
    elif kind == "M68K_OP_BR_DISP":
        result["br_disp"] = op.br_disp.disp
        result["br_disp_size"] = op.br_disp.disp_size
    elif kind == "M68K_OP_REG_BITS":
        result["register_bits"] = op.register_bits
    elif kind == "M68K_OP_FP_SINGLE":
        result["simm"] = op.simm
    elif kind == "M68K_OP_FP_DOUBLE":
        result["dimm"] = op.dimm
    elif kind == "M68K_OP_FP_EXTENDED":
        fp = op.fp_extended
        result["fp_extended"] = {
            "significand": fp.significand,
            "sign_exp": fp.sign_exp,
        }
        if fp.reserved:
            result["fp_extended"]["reserved"] = fp.reserved
    elif kind == "M68K_OP_FP_PACKED":
        result["fp_packed"] = {
            k: getattr(op.fp_packed, k) for k in ("header", "fraction")
        }
    elif kind == "M68K_OP_MEM":
        source = op.mem
        mem = {}
        for key in ("base_reg", "index_reg", "in_base_reg"):
            reg = getattr(source, key)
            if reg:
                mem[key] = insn.reg_name(reg)
        # cstest uses -1 for false; zero would leave the size unchecked.
        if source.index_reg:
            mem["index_size"] = source.index_size or -1
        mode = result["address_mode"]
        if mode in (
            "M68K_AM_REGI_ADDR_DISP",
            "M68K_AM_PCI_DISP",
            "M68K_AM_AREGI_INDEX_8_BIT_DISP",
            "M68K_AM_PCI_INDEX_8_BIT_DISP",
        ):
            mem["disp_size"] = source.disp_size or -1
        elif mode in ("M68K_AM_AREGI_INDEX_BASE_DISP", "M68K_AM_PCI_INDEX_BASE_DISP"):
            mem["in_disp_size"] = source.in_disp_size or -1
        elif mode in (
            "M68K_AM_MEMI_PRE_INDEX",
            "M68K_AM_MEMI_POST_INDEX",
            "M68K_AM_PC_MEMI_PRE_INDEX",
            "M68K_AM_PC_MEMI_POST_INDEX",
        ):
            mem["in_disp_size"] = source.in_disp_size or -1
            mem["out_disp_size"] = source.out_disp_size or -1
        for key in (
            "disp",
            "in_disp",
            "out_disp",
            "scale",
            "bitfield",
            "width",
            "offset",
            "pc_offset",
            "address",
        ):
            value = getattr(source, key)
            if value:
                mem[key] = value
        if mem:
            result["mem"] = mem
    elif kind != "M68K_OP_SHIFT":
        raise ValueError(f"unsupported M68K operand type: {kind}")
    return result
