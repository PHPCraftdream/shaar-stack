"""Offline minisign Ed25519/BLAKE2b verifier; no external cryptography dependency."""
import base64
import hashlib
import hmac

TRUSTED_KEY = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
FIELD = 2 ** 255 - 19
ORDER = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, FIELD - 2, FIELD)) % FIELD
SQRT_M1 = pow(2, (FIELD - 1) // 4, FIELD)
IDENTITY = (0, 1)


def _xrecover(y):
    xx = (y * y - 1) * pow(D * y * y + 1, FIELD - 2, FIELD) % FIELD
    x = pow(xx, (FIELD + 3) // 8, FIELD)
    if (x * x - xx) % FIELD:
        x = x * SQRT_M1 % FIELD
    if (x * x - xx) % FIELD:
        raise ValueError("invalid Ed25519 point")
    return FIELD - x if x & 1 else x


def _decode_point(encoded):
    if len(encoded) != 32:
        raise ValueError("invalid Ed25519 point size")
    value = int.from_bytes(encoded, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if y >= FIELD:
        raise ValueError("non-canonical Ed25519 point")
    x = _xrecover(y)
    if x & 1 != sign:
        x = FIELD - x
    point = (x, y)
    if _encode_point(point) != encoded:
        raise ValueError("non-canonical Ed25519 point")
    return point


def _encode_point(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _add(left, right):
    x1, y1 = left
    x2, y2 = right
    product = D * x1 * x2 * y1 * y2 % FIELD
    x = (x1 * y2 + x2 * y1) * pow(1 + product, FIELD - 2, FIELD) % FIELD
    y = (y1 * y2 + x1 * x2) * pow(1 - product, FIELD - 2, FIELD) % FIELD
    return x, y


def _multiply(point, scalar):
    result = IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


BASE_Y = 4 * pow(5, FIELD - 2, FIELD) % FIELD
BASE = (_xrecover(BASE_Y), BASE_Y)


def verify_ed25519(public_key, message, signature):
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_encoded, s_bytes = signature[:32], signature[32:]
        scalar = int.from_bytes(s_bytes, "little")
        if scalar >= ORDER:
            return False
        public = _decode_point(public_key)
        r_point = _decode_point(r_encoded)
        challenge = int.from_bytes(
            hashlib.sha512(r_encoded + public_key + message).digest(), "little")
        challenge %= ORDER
        left = _multiply(BASE, scalar)
        right = _add(r_point, _multiply(public, challenge))
        return hmac.compare_digest(_encode_point(left), _encode_point(right))
    except (ValueError, ZeroDivisionError):
        return False


def _decode64(text, expected=None):
    if not isinstance(text, bytes):
        text = text.encode("ascii")
    decoded = base64.b64decode(text, validate=True)
    if expected is not None and len(decoded) != expected:
        raise ValueError("invalid minisign record size")
    return decoded


def parse_public_key(text=TRUSTED_KEY):
    raw = _decode64(text, 42)
    if raw[:2] not in (b"Ed", b"ED"):
        raise ValueError("unsupported minisign public key")
    return raw[:2], raw[2:10], raw[10:]


def verify_minisign(data, signature, trusted_key=TRUSTED_KEY):
    """Validate full minisign detached signature and its trusted-comment signature."""
    if not isinstance(data, bytes) or len(data) > 4 * 1024 * 1024:
        return False
    if not isinstance(trusted_key, str) or len(trusted_key) > 256:
        return False
    if isinstance(signature, bytes):
        try:
            signature = signature.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            return False
    if not isinstance(signature, str) or len(signature) > 4096:
        return False
    lines = signature.replace("\r\n", "\n").splitlines()
    if len(lines) != 4 or not lines[0].startswith("untrusted comment: "):
        return False
    try:
        algorithm, key_id, public_key = parse_public_key(trusted_key)
        first = _decode64(lines[1], 74)
        if first[:2] != algorithm or not hmac.compare_digest(first[2:10], key_id):
            return False
        # "Ed" signs the file itself, "ED" signs its BLAKE2b-512 digest (minisign prehashed mode).
        message = data if algorithm == b"Ed" else hashlib.blake2b(data, digest_size=64).digest()
        if not verify_ed25519(public_key, message, first[10:]):
            return False
        if len(lines) != 4:
            return False
        if not lines[2].startswith("trusted comment: "):
            return False
        global_signature = _decode64(lines[3], 64)
        signed_comment = first[10:] + lines[2][len("trusted comment: "):].encode("utf-8")
        return verify_ed25519(public_key, signed_comment, global_signature)
    except (ValueError, UnicodeEncodeError):
        return False


def verify_dnscrypt_pair(list_bytes, signature_bytes, trusted_key=TRUSTED_KEY):
    if not verify_minisign(list_bytes, signature_bytes, trusted_key):
        raise ValueError("dnscrypt-signature-invalid")
    return True
