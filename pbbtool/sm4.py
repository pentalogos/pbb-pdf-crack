"""
SM4 (GB/T 32907) 的一个变体实现，用于 pbb 文件。

与标准 SM4 的两点差异（均为 pbb App 的实际行为）：

1. S-box 不完全等于标准 SM4：只有 ``S[5]`` 被改成 ``0xe1``（标准是 ``0x1e``）。
   其余 255 个字节与标准一致。
2. 16 字节分组被当作 **小端** 4 个 32 位字解释（对应 aarch64 的 ``ldp w``），
   不是 SM4 规范的大端字。

密钥扩展（32 个 round-key）本身仍是标准算法（FK/CK + T' 变换），
只是同样使用上面这个改过的 S-box。pbb 的"主密钥"如何由授权 blob 得到
属于另一层逻辑，本模块不涉及；解密只需要 round-key。
"""

from __future__ import annotations

import struct
from typing import List, Sequence

# pbb 运行时的 SboxTable（注意 index 5 = 0xE1，不是标准的 0x1E）
SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb3948"
)

FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]

CK = [
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
]


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _build_tables() -> List[List[int]]:
    """把 T 变换拆成 4 张按字节位置的查表，纯 Python 下速度可接受（~1.5s / 2.7MB）。"""
    tables = []
    for pos in range(4):
        tab = []
        for i in range(256):
            b = (SBOX[i] << (8 * pos)) & 0xFFFFFFFF
            tab.append((b ^ _rol(b, 2) ^ _rol(b, 10) ^ _rol(b, 18) ^ _rol(b, 24)) & 0xFFFFFFFF)
        tables.append(tab)
    return tables


_T = _build_tables()


def _t_from_word(x: int) -> int:
    """标准 SM4 的 T 变换（用于密钥扩展的 T' 也基于它）。"""
    t0, t1, t2, t3 = _T
    return t0[x & 0xFF] ^ t1[(x >> 8) & 0xFF] ^ t2[(x >> 16) & 0xFF] ^ t3[(x >> 24) & 0xFF]


def _tp(x: int) -> int:
    """密钥扩展用的 T'：tau(x) ^ rol(tau(x),13) ^ rol(tau(x),23)。"""
    tau = (
        SBOX[x & 0xFF]
        | (SBOX[(x >> 8) & 0xFF] << 8)
        | (SBOX[(x >> 16) & 0xFF] << 16)
        | (SBOX[(x >> 24) & 0xFF] << 24)
    )
    return (tau ^ _rol(tau, 13) ^ _rol(tau, 23)) & 0xFFFFFFFF


def expand_key(master: bytes) -> List[int]:
    """由 16 字节主密钥生成 32 个 round-key（加密顺序）。"""
    if len(master) != 16:
        raise ValueError("master key 必须是 16 字节")
    k = list(struct.unpack(">4I", master))
    k = [k[i] ^ FK[i] for i in range(4)]
    rk = []
    for i in range(32):
        nxt = k[i] ^ _tp(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i])
        k.append(nxt)
        rk.append(nxt)
    return rk


def encrypt_block(block: bytes, rk: Sequence[int]) -> bytes:
    """加密一个 16 字节块。``rk`` 为加密顺序（round 0..31）。"""
    if len(block) != 16:
        raise ValueError("block 必须是 16 字节")
    x = list(struct.unpack("<4I", block))  # 小端字，与 App 的 ldp w 一致
    for i in range(32):
        v = x[1] ^ x[2] ^ x[3] ^ rk[i]
        x = [x[1], x[2], x[3], x[0] ^ _t_from_word(v)]
    return struct.pack("<4I", x[3], x[2], x[1], x[0])


def decrypt_block(block: bytes, rk: Sequence[int]) -> bytes:
    """解密一个 16 字节块。``rk`` 仍为加密顺序；内部自动逆序使用。"""
    if len(block) != 16:
        raise ValueError("block 必须是 16 字节")
    x = list(struct.unpack("<4I", block))
    for i in range(32):
        v = x[1] ^ x[2] ^ x[3] ^ rk[31 - i]
        x = [x[1], x[2], x[3], x[0] ^ _t_from_word(v)]
    return struct.pack("<4I", x[3], x[2], x[1], x[0])


def decrypt(data: bytes, rk: Sequence[int]) -> bytes:
    """解密任意长度数据（只处理完整的 16 字节块，尾部原样保留）。"""
    n = len(data) - len(data) % 16
    out = bytearray(data)
    for off in range(0, n, 16):
        out[off:off + 16] = decrypt_block(data[off:off + 16], rk)
    return bytes(out)


def encrypt(data: bytes, rk: Sequence[int]) -> bytes:
    n = len(data) - len(data) % 16
    out = bytearray(data)
    for off in range(0, n, 16):
        out[off:off + 16] = encrypt_block(data[off:off + 16], rk)
    return bytes(out)
