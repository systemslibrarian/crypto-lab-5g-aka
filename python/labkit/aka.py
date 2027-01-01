"""Independent Python implementation of what the Challenge needs: AES-128
(FIPS 197), MILENAGE (3GPP TS 35.206 V19.0.0 clause 4.1), the USIM's AUTN
checks and sequence-number array (TS 33.102 V19.1.0 clause 6.3.3, Annex C) and
the AUTS token, concealed with f5* or with the lab's instantiation of Annex J's
f5**: f5**_K(RAND, MAC-S) = f5*_K(RAND xor (MAC-S || MAC-S)).

Written separately from the page's TypeScript. tests/test_kit.py checks it
against TS 35.208 test sets and against games the page recorded.
"""

# ---- AES-128 ---------------------------------------------------------------

def _xtime(b):
    return ((b << 1) ^ (0x1B if b & 0x80 else 0)) & 0xFF


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _make_sbox():
    # Multiplicative inverse by search, then the FIPS 197 affine transformation.
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _mul(x, y) == 1:
                inv[x] = y
                break
    box = []
    for x in range(256):
        b = inv[x]
        s = b
        for i in range(1, 5):
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        box.append(s ^ 0x63)
    return box


SBOX = _make_sbox()


def _expand(key):
    w = list(key)
    rcon = 1
    while len(w) < 176:
        t = w[-4:]
        if len(w) % 16 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = _xtime(rcon)
        w += [w[-16 + i] ^ t[i] for i in range(4)]
    return w


def aes_encrypt(key, block):
    """E_K(block) for a 16-byte key and block."""
    if len(key) != 16 or len(block) != 16:
        raise ValueError("AES-128 takes a 16-byte key and a 16-byte block")
    w = _expand(key)
    s = [b ^ w[i] for i, b in enumerate(block)]
    for rnd in range(1, 11):
        s = [SBOX[s[(r + 4 * ((c + r) % 4))]] for c in range(4) for r in range(4)]
        if rnd < 10:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                out += [
                    _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3),
                    _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2),
                ]
            s = out
        s = [b ^ w[16 * rnd + i] for i, b in enumerate(s)]
    return bytes(s)


# ---- MILENAGE ----------------------------------------------------------------

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def rot(x, r):
    """Rotate 128 bits r places toward the most significant end."""
    n = int.from_bytes(x, "big")
    r %= 128
    return (((n << r) | (n >> (128 - r))) & ((1 << 128) - 1)).to_bytes(16, "big")


R = (64, 0, 32, 64, 96)
C = tuple(bytes(15) + bytes([v]) for v in (0, 1, 2, 4, 8))


def milenage(k, opc, rand, sqn, amf):
    """Return dict with f1, f1s, f2, f3, f4, f5, f5s (TS 35.206 clause 4.1)."""
    temp = aes_encrypt(k, xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = xor(aes_encrypt(k, xor(xor(temp, rot(xor(in1, opc), R[0])), C[0])), opc)
    outs = [xor(aes_encrypt(k, xor(rot(xor(temp, opc), R[i]), C[i])), opc) for i in range(1, 5)]
    return {"f1": out1[:8], "f1s": out1[8:], "f2": outs[0][8:], "f5": outs[0][:6],
            "f3": outs[1], "f4": outs[2], "f5s": outs[3][:6]}


def opc_of(k, op):
    return xor(op, aes_encrypt(k, op))


# ---- SQN, USIM, AUTS ----------------------------------------------------------

DELTA = 2 ** 28
AMF_5G = bytes([0x80, 0x00])
AMF_STAR = bytes(2)


def make_sqn(seq, ind):
    return ((seq << 5) | ind).to_bytes(6, "big")


def split_sqn(sqn):
    v = int.from_bytes(sqn, "big")
    return v >> 5, v & 31


class Usim:
    def __init__(self, k, opc):
        self.k, self.opc = k, opc
        self.seq_ms = [0] * 32

    def sqn_ms(self):
        top = max(self.seq_ms)
        return make_sqn(top, self.seq_ms.index(top))

    def auts(self, rand, concealment):
        sqn_ms = self.sqn_ms()
        mac_s = milenage(self.k, self.opc, rand, sqn_ms, AMF_STAR)["f1s"]
        mask_rand = rand if concealment == "f5star" else xor(rand, mac_s + mac_s)
        ak = milenage(self.k, self.opc, mask_rand, bytes(6), AMF_STAR)["f5s"]
        return xor(sqn_ms, ak) + mac_s

    def authenticate(self, rand, autn, fmt="rel15"):
        """Return ('accepted', None) or (cause, auts-or-None) as the USIM reports it."""
        concealment = "f5starstar" if fmt == "merged-f5ss" else "f5star"
        ak = milenage(self.k, self.opc, rand, bytes(6), bytes(2))["f5"]
        sqn = xor(autn[:6], ak)
        amf, mac = autn[6:8], autn[8:16]
        if milenage(self.k, self.opc, rand, sqn, amf)["f1"] != mac:
            return "mac-failure", (None if fmt == "rel15" else self.auts(rand, concealment))
        seq, ind = split_sqn(sqn)
        top = max(self.seq_ms)
        if seq - top > DELTA or seq <= self.seq_ms[ind]:
            return "synch-failure", self.auts(rand, concealment)
        self.seq_ms[ind] = seq
        return "accepted", None


def over_the_air(result, fmt):
    cause, auts = result
    if fmt == "rel15":
        return {"cause": cause, "auts": auts.hex() if auts else None}
    return {"cause": "auth-failure", "auts": auts.hex()}


def vector(k, opc, rand, seq, ind):
    sqn = make_sqn(seq, ind)
    m = milenage(k, opc, rand, sqn, AMF_5G)
    return xor(sqn, m["f5"]) + AMF_5G + m["f1"]


def make_phone(k, opc, seq, ind):
    u = Usim(k, opc)
    u.seq_ms[ind] = seq + 1
    return u
