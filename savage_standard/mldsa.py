"""ML-DSA-87 signature verification (FIPS 204), clean-room, stdlib only.

Verify-only: this module exists so the CEROS dialect adapter can check
the cryptographic leg of a promotion receipt instead of declaring it
unverifiable forever. It implements the FIPS 204 verification
algorithm (Algorithm 3, ``ML-DSA.Verify``) for the ML-DSA-87 parameter
set, from the standard itself:

- q = 8380417, n = 256, d = 13, tau = 60, lambda = 256,
  gamma1 = 2**19, gamma2 = (q - 1) / 32, k = 8, l = 7, eta = 2,
  beta = tau * eta = 120, omega = 75.
- Hashing is SHAKE128 / SHAKE256 via :mod:`hashlib` (stdlib).
- The signed message is framed exactly as FIPS 204 external signing
  frames it: M' = 0x00 || len(ctx) || ctx || M, with the empty context
  the estate's producer (CEROS PromotionEngine, via its ML-DSA library)
  signs with.

No signing, no key generation: a verifier needs neither, and keeping
secret-key material out of this package is deliberate.
"""
from __future__ import annotations

import hashlib

Q = 8380417
N = 256
D = 13
TAU = 60
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
K = 8
L = 7
ETA = 2
BETA = TAU * ETA
OMEGA = 75
CTILDE_BYTES = 64          # lambda / 4
PK_BYTES = 2592            # 32 + 10 * 256 * 8 / 8
SIG_BYTES = 4627           # 64 + 7 * 640 + (75 + 8)
_ZETA = 1753
_INV256 = 8347681          # 256^-1 mod Q

# FIPS 204 NTT twiddle factors: zetas[i] = zeta^(bitrev8(i)) mod q.
_ZETAS = [pow(_ZETA, int(f"{i:08b}"[::-1], 2), Q) for i in range(256)]


def _ntt(a: list[int]) -> list[int]:
    """FIPS 204 Algorithm 42 (forward NTT, in the standard's order)."""
    a = list(a)
    k = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            k += 1
            zeta = _ZETAS[k]
            for j in range(start, start + length):
                t = zeta * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def _intt(a: list[int]) -> list[int]:
    """FIPS 204 Algorithm 43 (inverse NTT)."""
    a = list(a)
    k = 256
    length = 1
    while length < N:
        start = 0
        while start < N:
            k -= 1
            zeta = Q - _ZETAS[k]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (t - a[j + length]) * zeta % Q
            start += 2 * length
        length *= 2
    return [x * _INV256 % Q for x in a]


def _shake128(data: bytes, outlen: int) -> bytes:
    return hashlib.shake_128(data).digest(outlen)


def _shake256(data: bytes, outlen: int) -> bytes:
    return hashlib.shake_256(data).digest(outlen)


class _ShakeStream:
    """Incremental byte stream over a SHAKE digest, for samplers."""

    def __init__(self, shake, data: bytes):
        self._shake = shake(data)
        self._buf = b""
        self._pos = 0

    def read(self, n: int) -> bytes:
        if self._pos + n > len(self._buf):
            self._buf = self._shake.digest(max(1024, self._pos + n))
        out = self._buf[self._pos:self._pos + n]
        self._pos += n
        return out

    def byte(self) -> int:
        return self.read(1)[0]


def _rej_ntt_poly(seed: bytes) -> list[int]:
    """FIPS 204 Algorithm 30: sample a polynomial in NTT form."""
    stream = _ShakeStream(hashlib.shake_128, seed)
    coeffs = []
    while len(coeffs) < N:
        b = stream.read(3)
        t = b[0] | (b[1] << 8) | ((b[2] & 0x7F) << 16)
        if t < Q:
            coeffs.append(t)
    return coeffs


def _expand_a(rho: bytes) -> list[list[list[int]]]:
    """FIPS 204 Algorithm 32: A[i][j], i in [k], j in [l], NTT form."""
    return [[_rej_ntt_poly(rho + bytes([j, i])) for j in range(L)]
            for i in range(K)]


def _sample_in_ball(ctilde: bytes) -> list[int]:
    """FIPS 204 Algorithm 29: challenge polynomial, tau non-zero +-1."""
    stream = _ShakeStream(hashlib.shake_256, ctilde)
    signs = int.from_bytes(stream.read(8), "little")
    c = [0] * N
    for t in range(TAU):
        i = N - TAU + t
        j = stream.byte()
        while j > i:
            j = stream.byte()
        c[i] = c[j]
        c[j] = -1 if (signs >> t) & 1 else 1
    return c


def _bitpack_decode(data: bytes, bitlen: int, offset_fn) -> list[int]:
    """Decode N little-endian ``bitlen``-bit unsigned values."""
    out = []
    acc = int.from_bytes(data, "little")
    mask = (1 << bitlen) - 1
    for i in range(N):
        out.append(offset_fn((acc >> (i * bitlen)) & mask))
    return out


def _pk_decode(pk: bytes):
    rho = pk[:32]
    body = pk[32:]
    per = 320  # 10 bits * 256 / 8
    t1 = []
    for i in range(K):
        t1.append(_bitpack_decode(body[i * per:(i + 1) * per], 10,
                                  lambda v: v))
    return rho, t1


def _sig_decode(sig: bytes):
    ctilde = sig[:CTILDE_BYTES]
    zdata = sig[CTILDE_BYTES:CTILDE_BYTES + L * 640]
    hdata = sig[CTILDE_BYTES + L * 640:]
    z = []
    for i in range(L):
        z.append(_bitpack_decode(zdata[i * 640:(i + 1) * 640], 20,
                                 lambda v: GAMMA1 - v))
    # Hint: first OMEGA bytes are indices, last K bytes are per-poly
    # cumulative end offsets (FIPS 204 HintBitPack / SigDecode).
    offsets = list(hdata[OMEGA:OMEGA + K])
    if any(offsets[i] > offsets[i + 1] for i in range(K - 1)):
        return None
    if offsets[-1] > OMEGA:
        return None
    if any(b != 0 for b in hdata[offsets[-1]:OMEGA]):
        return None
    h = []
    prev = 0
    for i in range(K):
        end = offsets[i]
        idx = list(hdata[prev:end])
        if any(idx[t] >= idx[t + 1] for t in range(len(idx) - 1)):
            return None
        poly = [0] * N
        for ix in idx:
            if ix >= N:
                return None
            poly[ix] = 1
        h.append(poly)
        prev = end
    return ctilde, z, h


def _decompose(r: int):
    """FIPS 204 Algorithm 36: (r1, r0) with r = r1 * 2*gamma2 + r0."""
    r %= Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _use_hint(hint: int, r: int) -> int:
    """FIPS 204 Algorithm 40."""
    r1, r0 = _decompose(r)
    if hint == 0:
        return r1
    m = (Q - 1) // (2 * GAMMA2)  # 16 for ML-DSA-87
    return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m


def _w1_encode(w1: list[list[int]]) -> bytes:
    """SimpleBitPack of the high bits: 4 bits per coefficient."""
    out = bytearray()
    for poly in w1:
        acc = 0
        for i, v in enumerate(poly):
            acc |= (v & 0xF) << (4 * i)
        out += acc.to_bytes(128, "little")
    return bytes(out)


def verify(public_key: bytes, message: bytes, signature: bytes,
           context: bytes = b"") -> bool:
    """FIPS 204 ML-DSA-87 verification. Never raises; False on any
    malformed input, norm violation, or challenge mismatch."""
    try:
        if len(public_key) != PK_BYTES or len(signature) != SIG_BYTES:
            return False
        if len(context) > 255:
            return False
        decoded = _sig_decode(signature)
        if decoded is None:
            return False
        ctilde, z, h = decoded
        # ||z||_inf < gamma1 - beta (FIPS 204 verification step).
        if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
            return False
        rho, t1 = _pk_decode(public_key)
        tr = _shake256(public_key, 64)
        framed = bytes([0, len(context)]) + context + message
        mu = _shake256(tr + framed, 64)
        c = _sample_in_ball(ctilde)
        a = _expand_a(rho)
        z_ntt = [_ntt(poly) for poly in z]
        c_ntt = _ntt([x % Q for x in c])
        w1 = []
        for i in range(K):
            acc = [0] * N
            for j in range(L):
                zj = z_ntt[j]
                aij = a[i][j]
                for x in range(N):
                    acc[x] = (acc[x] + aij[x] * zj[x]) % Q
            t1_ntt = _ntt([(v << D) % Q for v in t1[i]])
            w = _intt([(acc[x] - c_ntt[x] * t1_ntt[x]) % Q
                       for x in range(N)])
            w1.append([_use_hint(h[i][x], w[x]) for x in range(N)])
        ctilde2 = _shake256(mu + _w1_encode(w1), CTILDE_BYTES)
        return ctilde2 == ctilde
    except Exception:
        return False
