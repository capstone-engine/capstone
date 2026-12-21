# Copyright © 2024 Peace-Maker <peacemakerctf@gmail.com>
# SPDX-License-Identifier: BSD-3
# Compatibility header with pre v6 API
import capstone
import capstone.aarch64_const

setattr(capstone, "CS_ARCH_ARM64", capstone.CS_ARCH_AARCH64)
setattr(capstone, "__all__", getattr(capstone, "__all__") + ["CS_ARCH_ARM64"])
globals().update(
    (name.replace("AARCH64", "ARM64"), getattr(capstone.aarch64_const, name))
    for name in capstone.aarch64_const.__dict__
    if name.startswith("AARCH64")
)
globals().update(
    (name.replace("AArch64CC", "ARM64_CC"), getattr(capstone.aarch64_const, name))
    for name in capstone.aarch64_const.__dict__
    if name.startswith("AArch64CC")
)
ARM64_CC_INVALID = capstone.aarch64_const.AArch64CC_Invalid

ARM64_VAS_INVALID = capstone.aarch64_const.AARCH64LAYOUT_INVALID
ARM64_VAS_16B = capstone.aarch64_const.AARCH64LAYOUT_VL_16B
ARM64_VAS_8B = capstone.aarch64_const.AARCH64LAYOUT_VL_8B
ARM64_VAS_4B = capstone.aarch64_const.AARCH64LAYOUT_VL_4B
ARM64_VAS_1B = capstone.aarch64_const.AARCH64LAYOUT_VL_B
ARM64_VAS_8H = capstone.aarch64_const.AARCH64LAYOUT_VL_8H
ARM64_VAS_4H = capstone.aarch64_const.AARCH64LAYOUT_VL_4H
ARM64_VAS_2H = capstone.aarch64_const.AARCH64LAYOUT_VL_2H
ARM64_VAS_1H = capstone.aarch64_const.AARCH64LAYOUT_VL_H
ARM64_VAS_4S = capstone.aarch64_const.AARCH64LAYOUT_VL_4S
ARM64_VAS_2S = capstone.aarch64_const.AARCH64LAYOUT_VL_2S
ARM64_VAS_1S = capstone.aarch64_const.AARCH64LAYOUT_VL_1S
ARM64_VAS_2D = capstone.aarch64_const.AARCH64LAYOUT_VL_2D
ARM64_VAS_1D = capstone.aarch64_const.AARCH64LAYOUT_VL_1D
ARM64_VAS_1Q = capstone.aarch64_const.AARCH64LAYOUT_VL_1Q
