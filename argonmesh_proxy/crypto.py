"""Zero-dependency pure-Python RFC 8032 Ed25519 & NIST FIPS 205 SLH-DSA-SHA2-128f verification.

Provides real cryptographic signature verification (remediating CWE-347) using only
the Python 3.10+ standard library (`hashlib`, `hmac`) with zero third-party dependencies.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from typing import Any

# ─── 1. RFC 8032 Ed25519 (Pure Python Stdlib) ────────────────────────────────

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_K = (2 * _ED_D) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    y2 = (y * y) % _ED_P
    x2 = ((y2 - 1) * pow((_ED_D * y2 + 1) % _ED_P, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * _ED_K * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalar_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _ED_ID
    addend = pt
    while s > 0:
        if s & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        s >>= 1
    return res


def _ed_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _ED_P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _ED_P != 0:
        return False
    return True


def _ed_point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _ed_point_decompress(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_public_key_from_seed(seed32: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte secret seed."""
    seed = bytes(seed32)
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_point_compress(_ed_scalar_mul(a, _ED_B))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """Compute a 64-byte RFC 8032 Ed25519 signature over `message`."""
    seed = bytes(seed32)
    if len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed)}")
    msg = bytes(message)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pk = _ed_point_compress(_ed_scalar_mul(a, _ED_B))

    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_bytes = _ed_point_compress(_ed_scalar_mul(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(r_bytes + pk + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key32: bytes, message: bytes, signature64: bytes) -> bool:
    """Cryptographically verify a 64-byte RFC 8032 Ed25519 signature.

    Enforces canonical encodings for `A` and `R`, rejects `S >= L` malleability,
    and checks the exact Edwards group equation `[S]B == R + [k]A`.
    """
    if (
        not isinstance(public_key32, (bytes, bytearray, memoryview))
        or not isinstance(signature64, (bytes, bytearray, memoryview))
        or not isinstance(message, (bytes, bytearray, memoryview))
    ):
        return False
    pk = bytes(public_key32)
    sig = bytes(signature64)
    msg = bytes(message)
    if len(pk) != 32 or len(sig) != 64:
        return False

    a_pt = _ed_point_decompress(pk)
    if a_pt is None:
        return False
    # Reject identity / small-order public keys ([8]A == identity)
    if _ed_point_equal(_ed_scalar_mul(8, a_pt), _ED_ID):
        return False

    r_bytes = sig[:32]
    r_pt = _ed_point_decompress(r_bytes)
    if r_pt is None:
        return False

    s_val = int.from_bytes(sig[32:], "little")
    if s_val >= _ED_L:
        return False

    k = int.from_bytes(hashlib.sha512(r_bytes + pk + msg).digest(), "little") % _ED_L
    lhs = _ed_scalar_mul(s_val, _ED_B)
    rhs = _ed_point_add(r_pt, _ed_scalar_mul(k, a_pt))
    return _ed_point_equal(lhs, rhs)


# ─── 2. NIST FIPS 205 `SLH-DSA-SHA2-128f` (Pure Python Stdlib) ───────────────

SLH_DSA_SHA2_128F_N = 16
SLH_DSA_SHA2_128F_D = 22
SLH_DSA_SHA2_128F_HP = 3
SLH_DSA_SHA2_128F_WOTS_LEN = 35
SLH_DSA_SHA2_128F_PK_BYTES = 32
SLH_DSA_SHA2_128F_SK_BYTES = 64
SLH_DSA_SHA2_128F_SIG_BYTES = 17088

_FORS_SIG_BYTES = 33 * (1 + 6) * 16  # 3696
_WOTS_SIG_BYTES = 35 * 16  # 560
_XMSS_SIG_BYTES = (35 + 3) * 16  # 608

_U32_TABLE: tuple[bytes, ...] = tuple(i.to_bytes(4, "big") for i in range(2112))
_J0_15: tuple[bytes, ...] = _U32_TABLE[:15]
_I0_35: tuple[bytes, ...] = _U32_TABLE[:35]
_ZERO4 = b"\x00\x00\x00\x00"
_ZERO8 = b"\x00" * 8
_PAD48 = b"\x00" * 48


def _mgf1_sha256_34(seed64: bytes) -> bytes:
    base = hashlib.sha256(seed64)
    h0 = base.copy()
    h0.update(_ZERO4)
    h1 = base.copy()
    h1.update(_U32_TABLE[1])
    return h0.digest() + h1.digest()[:2]


def _h_msg_sha2_128f(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes) -> bytes:
    inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
    return _mgf1_sha256_34(r + pk_seed + inner)


def _wots_base_2b_and_csum(msg16: bytes) -> list[int]:
    vals = [0] * 35
    csum = 0
    idx = 0
    for b in msg16:
        hi = b >> 4
        lo = b & 0x0F
        vals[idx] = hi
        vals[idx + 1] = lo
        csum += 30 - hi - lo
        idx += 2
    vals[32] = (csum >> 8) & 0x0F
    vals[33] = (csum >> 4) & 0x0F
    vals[34] = csum & 0x0F
    return vals


def _wots_pk_from_sig(
    sig560: bytes,
    msg16: bytes,
    copy_mid: Any,
    layer_tree9: bytes,
    kp_bytes: bytes,
) -> bytes:
    vals = _wots_base_2b_and_csum(msg16)
    chn_pre = layer_tree9 + b"\x00" + kp_bytes
    j_tab = _J0_15
    pk_parts: list[bytes] = []
    for idx_i, ib in enumerate(_I0_35):
        v = vals[idx_i]
        x = sig560[idx_i * 16 : (idx_i + 1) * 16]
        p18 = chn_pre + ib
        for j in range(v, 15):
            h = copy_mid()
            h.update(p18 + j_tab[j] + x)
            x = h.digest()[:16]
        pk_parts.append(x)
    h_tl = copy_mid()
    h_tl.update(layer_tree9 + b"\x01" + kp_bytes + _ZERO8 + b"".join(pk_parts))
    return h_tl.digest()[:16]


def _fors_base_2b_indices(md25: bytes) -> list[int]:
    val = int.from_bytes(md25, "big") >> 2
    indices = [0] * 33
    for i in range(32, -1, -1):
        indices[i] = val & 0x3F
        val >>= 6
    return indices


def slh_dsa_sha2_128f_verify_internal(
    message: bytes,
    signature: bytes,
    pk_bytes: bytes,
) -> bool:
    """FIPS 205 Algorithm 20 `slh_verify_internal(M, SIG, PK)`."""
    if (
        not isinstance(signature, (bytes, bytearray, memoryview))
        or not isinstance(pk_bytes, (bytes, bytearray, memoryview))
        or not isinstance(message, (bytes, bytearray, memoryview))
    ):
        return False
    sig = bytes(signature)
    pk = bytes(pk_bytes)
    if len(sig) != SLH_DSA_SHA2_128F_SIG_BYTES or len(pk) != SLH_DSA_SHA2_128F_PK_BYTES:
        return False

    pk_seed = pk[:16]
    pk_root = pk[16:32]
    r = sig[:16]
    sig_fors = sig[16 : 16 + _FORS_SIG_BYTES]
    sig_ht = sig[16 + _FORS_SIG_BYTES :]

    digest = _h_msg_sha2_128f(r, pk_seed, pk_root, bytes(message))
    md = digest[:25]
    idx_tree = int.from_bytes(digest[25:33], "big") & 0x7FFFFFFFFFFFFFFF
    idx_leaf = digest[33] & 0x07

    midstate = hashlib.sha256(pk_seed + _PAD48)
    copy_mid = midstate.copy
    u32 = _U32_TABLE

    indices = _fors_base_2b_indices(md)
    layer_tree9 = b"\x00" + idx_tree.to_bytes(8, "big")
    kp_bytes = u32[idx_leaf]
    ftree_pre0 = layer_tree9 + b"\x03" + kp_bytes + _ZERO4
    ftree_pre = layer_tree9 + b"\x03" + kp_bytes
    roots: list[bytes] = []
    for i in range(33):
        off = i * 112
        sk_val = sig_fors[off : off + 16]
        cur_idx = (i << 6) + indices[i]
        hf = copy_mid()
        hf.update(ftree_pre0 + u32[cur_idx] + sk_val)
        node = hf.digest()[:16]
        for lvl in range(6):
            auth_j = sig_fors[off + (1 + lvl) * 16 : off + (2 + lvl) * 16]
            p_idx = cur_idx >> 1
            hh = copy_mid()
            body = (node + auth_j) if (cur_idx & 1) == 0 else (auth_j + node)
            hh.update(ftree_pre + u32[lvl + 1] + u32[p_idx] + body)
            node = hh.digest()[:16]
            cur_idx = p_idx
        roots.append(node)

    h_pk = copy_mid()
    h_pk.update(layer_tree9 + b"\x04" + kp_bytes + _ZERO8 + b"".join(roots))
    node = h_pk.digest()[:16]

    for layer in range(SLH_DSA_SHA2_128F_D):
        xmss_off = layer * _XMSS_SIG_BYTES
        sig_tmp = sig_ht[xmss_off : xmss_off + _XMSS_SIG_BYTES]
        lt9 = bytes([layer]) + idx_tree.to_bytes(8, "big")
        node = _wots_pk_from_sig(sig_tmp[:_WOTS_SIG_BYTES], node, copy_mid, lt9, u32[idx_leaf])
        t_pre = lt9 + b"\x02\x00\x00\x00\x00"
        cur_idx = idx_leaf
        for k_lvl in range(SLH_DSA_SHA2_128F_HP):
            auth_k = sig_tmp[_WOTS_SIG_BYTES + k_lvl * 16 : _WOTS_SIG_BYTES + (k_lvl + 1) * 16]
            p_idx = cur_idx >> 1
            hh = copy_mid()
            body = (node + auth_k) if (cur_idx & 1) == 0 else (auth_k + node)
            hh.update(t_pre + u32[k_lvl + 1] + u32[p_idx] + body)
            node = hh.digest()[:16]
            cur_idx = p_idx
        idx_leaf = idx_tree & 0x07
        idx_tree >>= 3

    return hmac.compare_digest(node, pk_root)


def slh_dsa_sha2_128f_verify(
    message: bytes,
    signature: bytes,
    pk_bytes: bytes,
    *,
    ctx: bytes = b"",
) -> bool:
    """FIPS 205 Algorithm 24 `slh_verify(M, SIG, ctx, PK)` (pure SLH-DSA mode)."""
    if not isinstance(ctx, (bytes, bytearray, memoryview)):
        return False
    ctx_b = bytes(ctx)
    if len(ctx_b) > 255:
        return False
    m_prime = b"\x00" + bytes([len(ctx_b)]) + ctx_b + bytes(message)
    return slh_dsa_sha2_128f_verify_internal(m_prime, signature, pk_bytes)
