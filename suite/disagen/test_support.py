import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .spec import ArchSpec, load_arch_spec

ROOT = Path(__file__).resolve().parents[2]
SPEC_DIR = ROOT / "arch/M68K/spec"


def pattern_type(bits: int, *patterns: str) -> dict:
    return {
        "bits": bits,
        "cases": {
            f"c{i}": {"pattern": pat, "call": "decode_imm_val(0)"}
            for i, pat in enumerate(patterns)
        },
    }


def rule(name, *units, **kwargs):
    raw_match = kwargs.pop("match", {})
    match = (
        raw_match
        if isinstance(raw_match, str)
        else {"units": list(units) or ["0100111001110001"], **raw_match}
    )
    if not {"action", "invalid_action"} & kwargs.keys():
        kwargs.setdefault("insn", "M68K_INS_NOP")
    return {"id": name, "match": match, **kwargs}


def load_spec(
    *rules,
    rule_groups=None,
    operand_types=None,
    bit_sets=None,
    tables=None,
    features=None,
    unit_bits=16,
    endian="big",
    enum_names=None,
    print_cfg=None,
    arch_patch=None,
) -> ArchSpec:
    arch = json.loads((SPEC_DIR / "arch.json").read_text(encoding="utf-8"))
    arch["encoding"].update(unit_bits=unit_bits, endian=endian)
    if features is not None:
        arch["features"] = features
    if enum_names is not None:
        arch["enum_names"] = enum_names
    if print_cfg is not None:
        arch["print"] = print_cfg
    if arch_patch is not None:
        for k, v in arch_patch.items():
            if isinstance(v, dict) and isinstance(arch.get(k), dict):
                arch[k].update(v)
            else:
                arch[k] = v
    arch["includes"] = ["rules.json"]
    definitions = {
        "instructions": rules,
        "rule_groups": rule_groups or [],
        "operand_types": operand_types or {},
        "bit_sets": bit_sets or {},
        "tables": tables or {},
    }
    with TemporaryDirectory() as temp:
        path = Path(temp) / "arch.json"
        path.write_text(json.dumps(arch), encoding="utf-8")
        (path.parent / "rules.json").write_text(
            json.dumps(definitions), encoding="utf-8"
        )
        return load_arch_spec(path, ROOT)
