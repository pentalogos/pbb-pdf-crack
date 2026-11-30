import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pbbtool import sm4
from pbbtool.keys import (
    parse_shares,
    rk_hex_to_list,
    rk_list_to_hex,
    validate_schedule,
)


class TestSm4(unittest.TestCase):
    def test_sbox_vendor_quirk(self):
        self.assertEqual(len(sm4.SBOX), 256)
        self.assertEqual(sm4.SBOX[5], 0xE1)
        self.assertNotEqual(sm4.SBOX[5], 0x1E)

    def test_roundtrip(self):
        random.seed(1234)
        for _ in range(20):
            mk = bytes(random.randrange(256) for _ in range(16))
            rk = sm4.expand_key(mk)
            block = bytes(random.randrange(256) for _ in range(16))
            ct = sm4.encrypt_block(block, rk)
            self.assertNotEqual(ct, block)
            self.assertEqual(sm4.decrypt_block(ct, rk), block)

    def test_bulk_roundtrip_and_tail(self):
        mk = bytes(range(16))
        rk = sm4.expand_key(mk)
        data = bytes((i * 7) & 0xFF for i in range(16 * 9 + 5))
        ct = sm4.encrypt(data, rk)
        self.assertEqual(ct[-5:], data[-5:])  # 不足 16 的尾巴原样保留
        self.assertEqual(sm4.decrypt(ct, rk), data)


class TestKeys(unittest.TestCase):
    def _make_shares(self, real_dec, shift, mask):
        a = [x >> shift for x in real_dec]
        b = [((x & ((1 << shift) - 1)) ^ mask) for x in real_dec]
        pa = struct.pack("<32I", *a) + struct.pack("<I", shift)
        pb = struct.pack("<32I", *b) + struct.pack("<I", mask)
        return pa, pb

    def test_share_formula(self):
        mk = bytes(random.Random(7).randrange(256) for _ in range(16))
        rk_enc = sm4.expand_key(mk)
        real_dec = rk_enc[::-1]
        for shift, mask in [(1, 0x1F), (4, 0x24), (5, 254)]:
            pa, pb = self._make_shares(real_dec, shift, mask)
            rk_out, s, m = parse_shares(pa, pb)
            self.assertEqual((s, m), (shift, mask))
            self.assertEqual(rk_out, rk_enc)

    def test_validate_schedule(self):
        rk = sm4.expand_key(bytes(range(16)))
        self.assertEqual(validate_schedule(rk), [])
        bad = list(rk)
        bad[10] ^= 0xDEADBEEF
        self.assertIn(10, validate_schedule(bad))

    def test_hex_roundtrip(self):
        rk = sm4.expand_key(bytes(range(16)))
        self.assertEqual(rk_hex_to_list(rk_list_to_hex(rk)), rk)


if __name__ == "__main__":
    unittest.main()
