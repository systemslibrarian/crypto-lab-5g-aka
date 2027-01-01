#!/usr/bin/env python3
"""Independent reference values for crypto-lab-5g-aka.

Written separately from the lab's TypeScript, with the `cryptography` package's
AES and Python's hashlib/hmac, straight from the specification text:

  MILENAGE       3GPP TS 35.206 V19.0.0 clause 4.1
  KDF            3GPP TS 33.220 V19.1.0 Annex B.2.0 (HMAC-SHA-256, S = FC||P0||L0||...)
  5G AKA keys    3GPP TS 33.501 V15.20.0 Annex A.2, A.4, A.5, A.6, A.7
  AUTS           3GPP TS 33.102 V19.1.0 clause 6.3.3 (AMF* = 0x0000)

It first reproduces RFC 9048 Appendix D Cases 1 and 2 (MILENAGE Test Set 19,
then CK'/IK' through the same KDF with FC = 0x20), which checks the KDF and its
input encoding against published values. No published test vectors for the 5G
FC values 0x6A-0x6D or for H(X)RES* were found (TS 33.501 V15.20.0 and V20.3.0
carry test data only for SUCI, Annex C.4), so the 5G values below are this
script's output. Run:  python3 docs/reference/derive_5g_vectors.py
"""
import hashlib
import hmac
import json

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

h = bytes.fromhex


def E(k, x):
    enc = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return enc.update(x) + enc.finalize()


def X(a, b):
    return bytes(i ^ j for i, j in zip(a, b))


def rot(x, r):
    """Rotate a 128-bit string r bits toward the most significant bit."""
    n = int.from_bytes(x, "big")
    r %= 128
    return (((n << r) | (n >> (128 - r))) & ((1 << 128) - 1)).to_bytes(16, "big")


def const(i):
    # c1 = 0; c2, c3, c4, c5 set bit 127, 126, 125, 124 (bit 0 = most significant).
    return (0 if i == 1 else 1 << (i - 2)).to_bytes(16, "big")


def milenage(K, OP, RAND, SQN, AMF):
    OPc = X(OP, E(K, OP))
    TEMP = E(K, X(RAND, OPc))
    IN1 = SQN + AMF + SQN + AMF
    out1 = X(E(K, X(X(TEMP, rot(X(IN1, OPc), 64)), const(1))), OPc)
    out = lambda r, i: X(E(K, X(rot(X(TEMP, OPc), r), const(i))), OPc)
    o2, o3, o4, o5 = out(0, 2), out(32, 3), out(64, 4), out(96, 5)
    return {"OPc": OPc, "TEMP": TEMP, "f1": out1[:8], "f1*": out1[8:], "f2": o2[8:], "f5": o2[:6],
            "f3": o3, "f4": o4, "f5*": o5[:6]}


def kdf(key, fc, *params):
    s = bytes([fc]) + b"".join(p + len(p).to_bytes(2, "big") for p in params)
    return s, hmac.new(key, s, hashlib.sha256).digest()


# ---- RFC 9048 Appendix D, Cases 1 and 2 (published) ----
K19 = h("5122250214c33e723a5dd523fc145fc0")
OP19 = h("c9e8763286b5b9ffbdf56e1297d0887b")
RAND19 = h("81e92b6c0ee0e12ebceba8d92a99dfa5")
SQN19 = h("16f3b3f70fc2")
AMF19 = h("c3ab")
m = milenage(K19, OP19, RAND19, SQN19, AMF19)
sqn_ak = X(SQN19, m["f5"])
assert (sqn_ak + AMF19 + m["f1"]).hex() == "bb52e91c747ac3ab2a5c23d15ee351d5"
for name, ck_, ik_ in ((b"WLAN", "0093962d0dd84aa5684b045c9edffa04", "ccfc230ca74fcc96c0a5d61164f5a76c"),
                       (b"HRPD", "3820f0277fa5f77732b1fb1d90c1a0da", "db94a0ab557ef6c9ab48619ca05b9a9f")):
    _, out = kdf(m["f3"] + m["f4"], 0x20, name, sqn_ak)
    assert out[:16].hex() == ck_ and out[16:].hex() == ik_, name

# ---- the lab's 5G values (this script's output) ----
SNN_A = b"5G:mnc001.mcc001.3gppnetwork.org"
SNN_B = b"5G:mnc002.mcc001.3gppnetwork.org"
SUPI = b"001010123456789"
ABBA = h("0000")
ckik = m["f3"] + m["f4"]
result = {"set19": {k: v.hex() for k, v in m.items()}, "autn": (sqn_ak + AMF19 + m["f1"]).hex()}
for label, snn in (("A", SNN_A), ("B", SNN_B)):
    s_ausf, kausf = kdf(ckik, 0x6A, snn, sqn_ak)
    s_res, resfull = kdf(ckik, 0x6B, snn, RAND19, m["f2"])
    xres_star = resfull[16:]                         # 128 least significant bits
    hxres_star = hashlib.sha256(RAND19 + xres_star).digest()[16:]
    s_seaf, kseaf = kdf(kausf, 0x6C, snn)
    s_amf, kamf = kdf(kseaf, 0x6D, SUPI, ABBA)
    result[label] = {"snn": snn.decode(), "S_KAUSF": s_ausf.hex(), "KAUSF": kausf.hex(), "S_RES": s_res.hex(),
                     "XRESstar": xres_star.hex(), "HXRESstar": hxres_star.hex(), "KSEAF": kseaf.hex(),
                     "S_KAMF": s_amf.hex(), "KAMF": kamf.hex()}

# ---- AUTS for Test Set 19's key and RAND, with SQN_MS = 0x000000000a42 (TS 33.102 6.3.3) ----
SQN_MS = h("000000000a42")
r = milenage(K19, OP19, RAND19, SQN_MS, h("0000"))    # MAC-S uses the dummy AMF 0x0000
result["auts"] = {"sqnMs": SQN_MS.hex(), "macS": r["f1*"].hex(), "akStar": r["f5*"].hex(),
                  "auts": (X(SQN_MS, r["f5*"]) + r["f1*"]).hex()}
# The lab's instantiation of TS 33.102 Annex J f5** (MILENAGE defines none):
# f5**_K(RAND, MAC-S) = f5*_K(RAND xor (MAC-S || MAC-S)).
rr = milenage(K19, OP19, X(RAND19, r["f1*"] + r["f1*"]), SQN_MS, h("0000"))
result["auts"]["akStarStar"] = rr["f5*"].hex()
result["auts"]["autsF5ss"] = (X(SQN_MS, rr["f5*"]) + r["f1*"]).hex()
print(json.dumps(result, indent=1))
