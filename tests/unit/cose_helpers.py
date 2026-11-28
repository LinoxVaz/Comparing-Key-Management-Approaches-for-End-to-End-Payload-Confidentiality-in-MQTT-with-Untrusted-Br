"""CBOR-level mutation helpers: change a decoded COSE structure and re-encode it, so the
failure under test happens in the crypto or validation step, not in CBOR parsing."""
import cbor2


def mutate_sign1(data: bytes, fn) -> bytes:
    """fn mutates [protected_bstr, unprotected_map, payload, signature] in place."""
    tag = cbor2.loads(data)
    parts = list(tag.value)
    fn(parts)
    return cbor2.dumps(cbor2.CBORTag(tag.tag, parts))


def mutate_protected(parts: list, index: int, fn) -> None:
    hdr = cbor2.loads(parts[index]) if parts[index] else {}
    fn(hdr)
    parts[index] = cbor2.dumps(hdr)


def mutate_inner(parts: list, fn) -> None:
    """fn mutates the Encrypt0 [protected_bstr, unprotected_map, ciphertext] in place."""
    inner = cbor2.loads(parts[2])
    inner_parts = list(inner.value)
    fn(inner_parts)
    parts[2] = cbor2.dumps(cbor2.CBORTag(inner.tag, inner_parts))


def flip_bit(b: bytes, index: int = 0) -> bytes:
    return b[:index] + bytes([b[index] ^ 0x01]) + b[index + 1:]
