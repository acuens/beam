"""Independent Python reference of the beam protocol (docs/PROTOCOL.md).

SHA-256 and HMAC come from the Python standard library; ChaCha20 and Poly1305 are
written here from RFC 8439 in plain Python. Nothing is shared with the C sources,
so agreement between the two is evidence that both follow the standards.
"""
import base64
import hashlib
import hmac
import struct

CHUNK = 1048576
TAG = 16
DIR_P2C, DIR_C2P = 1, 2
KIND_TEXT, KIND_UPLOAD, KIND_STATE, KIND_TICKET = 1, 2, 3, 4
MASK32 = 0xFFFFFFFF


def hkdf_extract(salt, ikm):
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _rotl(v, n):
    return ((v << n) & MASK32) | (v >> (32 - n))


def chacha20_block(key, counter, nonce):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + [counter & MASK32] + list(struct.unpack("<3I", nonce))
    x = s[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & MASK32; x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & MASK32; x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & MASK32; x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & MASK32; x[b] = _rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + s[i]) & MASK32 for i in range(16)])


def chacha20_xor(key, counter, nonce, data):
    stream = b"".join(chacha20_block(key, counter + i, nonce) for i in range((len(data) + 63) // 64))
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream[:n], "little")).to_bytes(n, "little")


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(block, "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(n):
    return bytes((16 - n % 16) % 16)


def aead_tag(key, nonce, aad, ct):
    otk = chacha20_block(key, 0, nonce)[:32]
    mac = aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305(otk, mac)


def aead_seal(key, nonce, aad, pt):
    ct = chacha20_xor(key, 1, nonce, pt)
    return ct + aead_tag(key, nonce, aad, ct)


def aead_open(key, nonce, aad, data):
    if len(data) < TAG:
        return None
    ct, tag = data[:-TAG], data[-TAG:]
    if not hmac.compare_digest(aead_tag(key, nonce, aad, ct), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)


# ---------------------------------------------------------------- beam protocol

def derive_keys(master):
    """K is used directly as the HKDF PRK (it is 32 uniformly random bytes)."""
    return {name: hkdf_expand(master, b"acuens-beam-v1|" + name.encode(), 32) for name in ("auth", "p2c", "c2p", "msg")}


def chunk_count(size):
    return max(1, (size + CHUNK - 1) // CHUNK)


def stream_bytes(size):
    return size + chunk_count(size) * 20


def chunk_nonce(salt, stream, index):
    return salt + struct.pack("<II", stream, index)


def chunk_aad(direction, stream, index, final):
    return struct.pack("<BIIB", direction, stream, index, 1 if final else 0)


def chunk_seal(key, direction, salt, stream, index, final, pt):
    return aead_seal(key, chunk_nonce(salt, stream, index), chunk_aad(direction, stream, index, final), pt)


def chunk_open(key, direction, salt, stream, index, final, data):
    return aead_open(key, chunk_nonce(salt, stream, index), chunk_aad(direction, stream, index, final), data)


def frame(key, direction, salt, stream, index, final, pt):
    """u32le(plain_len) || ciphertext || tag"""
    return struct.pack("<I", len(pt)) + chunk_seal(key, direction, salt, stream, index, final, pt)


def encrypt_stream(key, direction, salt, stream, data):
    n = chunk_count(len(data))
    return b"".join(frame(key, direction, salt, stream, i, i == n - 1, data[i * CHUNK:(i + 1) * CHUNK]) for i in range(n))


def decrypt_stream(key, direction, salt, stream, data, size):
    """Parses and opens every frame; None if anything is wrong."""
    n, pos, out = chunk_count(size), 0, []
    for i in range(n):
        if pos + 4 > len(data):
            return None
        plen = struct.unpack_from("<I", data, pos)[0]
        want = min(CHUNK, size - i * CHUNK) if size else 0
        if plen != want or pos + 4 + plen + TAG > len(data):
            return None
        pt = chunk_open(key, direction, salt, stream, i, i == n - 1, data[pos + 4:pos + 4 + plen + TAG])
        if pt is None:
            return None
        out.append(pt)
        pos += 4 + plen + TAG
    return b"".join(out) if pos == len(data) else None


def msg_seal(key, direction, kind, nonce, pt):
    return nonce + aead_seal(key, nonce, bytes([direction, kind]), pt)


def msg_open(key, direction, kind, env):
    if len(env) < 28:
        return None
    return aead_open(key, env[:12], bytes([direction, kind]), env[12:])


def auth_tag(key, method, target, nonce):
    return hmac.new(key, f"{method}\n{target}\n{nonce}".encode(), hashlib.sha256).digest()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
