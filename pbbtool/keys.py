"""
从 `libmupdf.so` 的运行时状态里还原 SM4 round-key。

pbb 把 32 个 round-key 拆成两份"碎片"存放，并在每次调用解密函数时重新随机化：

    real_i = (pDERK1[0x80] ^ pDERK1[i]) + (pDERK[i] << pDERK[0x80])   # 32 位回绕

其中 pDERK[0x80] 是移位量 shift，pDERK1[0x80] 是掩码字节 mask。
通过这个公式得到的 ``real`` 是**解密顺序**的 round-key，反过来才是标准加密顺序。
"""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

from .sm4 import CK, SBOX, _rol

SHARE_META_OFF = 0x80
SHARE_BYTES = 0x84  # 32 个 word + 1 个 meta word


def parse_shares(pderk_array: bytes, pderk1_array: bytes) -> Tuple[List[int], int, int]:
    """输入各 0x84 字节的 share 区，返回 (加密顺序 round-key, shift, mask)。"""
    if len(pderk_array) < SHARE_BYTES or len(pderk1_array) < SHARE_BYTES:
        raise ValueError("share 区长度不足 0x84 字节")
    a = struct.unpack_from("<32I", pderk_array, 0)
    b = struct.unpack_from("<32I", pderk1_array, 0)
    shift = struct.unpack_from("<I", pderk_array, SHARE_META_OFF)[0]
    mask = struct.unpack_from("<I", pderk1_array, SHARE_META_OFF)[0]
    if shift >= 32:
        raise ValueError(f"shift 异常: {shift}")
    real = [(((mask ^ b[i]) + ((a[i] << shift) & 0xFFFFFFFF)) & 0xFFFFFFFF) for i in range(32)]
    return real[::-1], shift, mask


def pderk3_to_roundkeys(page: bytes, page_off: int) -> List[int]:
    """第二把钥匙（secondMiYao）的 round-key 直接存在 pDERK3 里，顺序为解密顺序。"""
    vals = list(struct.unpack_from("<32I", page, page_off))
    return vals[::-1]


def _tp(x: int) -> int:
    tau = (
        SBOX[x & 0xFF]
        | (SBOX[(x >> 8) & 0xFF] << 8)
        | (SBOX[(x >> 16) & 0xFF] << 16)
        | (SBOX[(x >> 24) & 0xFF] << 24)
    )
    return (tau ^ _rol(tau, 13) ^ _rol(tau, 23)) & 0xFFFFFFFF


def validate_schedule(rk_enc: List[int]) -> List[int]:
    """检查 32 个 round-key 是否满足 SM4 密钥扩展的递推关系。

    返回不满足的轮号列表（空列表表示是一个合法的 SM4 schedule）。
    这是判断"抓到的 key 是否属于当前文档"的廉价自检。
    """
    bad = []
    for i in range(4, 32):
        if (rk_enc[i] ^ rk_enc[i - 4]) != _tp(rk_enc[i - 3] ^ rk_enc[i - 2] ^ rk_enc[i - 1] ^ CK[i]):
            bad.append(i)
    return bad


def rk_hex_to_list(value: str) -> List[int]:
    hx = "".join(value.split())
    if len(hx) != 256:
        raise ValueError(f"round-key 需要 256 个 hex 字符（32 个 word），实际 {len(hx)}")
    return [int(hx[i * 8:(i + 1) * 8], 16) for i in range(32)]


def rk_list_to_hex(rk: List[int]) -> str:
    return "".join(f"{x:08x}" for x in rk)


def summarize(rk_enc: List[int], shift: int, mask: int) -> Dict[str, object]:
    bad = validate_schedule(rk_enc)
    return {
        "shift": shift,
        "mask": mask,
        "schedule_ok": not bad,
        "bad_rounds": bad,
        "rk_hex": rk_list_to_hex(rk_enc),
    }
