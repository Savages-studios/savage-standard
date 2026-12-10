"""Direct tests for the FIPS 204 ML-DSA-87 verifier (savage_standard.mldsa).

Ground truth is interop: the fixture receipt was signed by the CEROS
producer's ML-DSA-87 implementation, so a correct independent verifier
accepts it and rejects every mutation of message, key, or signature.
"""
import json
import os
import unittest

from savage_standard import canonical, mldsa

FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
_DIMS = ("identity", "build", "theatre", "triad", "newTests", "metrics")


def _core(receipt):
    return canonical.js_stringify_ordered([
        ("candidateId", receipt.get("candidateId")),
        ("verdict", receipt.get("verdict")),
        ("total", receipt.get("total")),
        ("dimensions", {d: receipt["dimensions"].get(d) for d in _DIMS}),
        ("evaluatedAt", receipt.get("evaluatedAt")),
    ]).encode("utf-8")


class TestMlDsa87(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(FIX, "ceros-receipt.json")) as fh:
            self.receipt = json.load(fh)
        self.pk = bytes.fromhex(self.receipt["falconSignature"]["publicKeyHex"])
        self.sig = bytes.fromhex(self.receipt["falconSignature"]["signatureHex"])
        self.msg = _core(self.receipt)

    def test_genuine_signature_verifies(self):
        self.assertTrue(mldsa.verify(self.pk, self.msg, self.sig))

    def test_edited_message_rejected(self):
        bad = dict(self.receipt, verdict="PROMOTE")
        self.assertFalse(mldsa.verify(self.pk, _core(bad), self.sig))

    def test_flipped_signature_byte_rejected(self):
        bad = bytearray(self.sig)
        bad[100] ^= 1
        self.assertFalse(mldsa.verify(self.pk, self.msg, bytes(bad)))

    def test_truncated_inputs_rejected(self):
        self.assertFalse(mldsa.verify(self.pk, self.msg, self.sig[:-1]))
        self.assertFalse(mldsa.verify(self.pk[:-1], self.msg, self.sig))
        self.assertFalse(mldsa.verify(b"", b"", b""))

    def test_ntt_roundtrip(self):
        a = [(i * 37) % mldsa.Q for i in range(256)]
        self.assertEqual(mldsa._intt(mldsa._ntt(a)), a)


if __name__ == "__main__":
    unittest.main()
