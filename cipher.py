"""
Cryptographic building blocks of the tunnel -- standard library only.

Two suites live here:

* ``caesar`` (v1, legacy): full-byte-range Caesar shift. Kept so the original
  behaviour (and its tests) still exist, and so the difference is easy to show
  in Wireshark. It is *not* secure: one known plaintext byte reveals the key.

* ``aead`` (v2, default): an authenticated-encryption record layer assembled
  from primitives that ship with Python:

    key exchange   ephemeral finite-field Diffie-Hellman, RFC 3526 group 14
                   (2048-bit MODP), 256-bit private exponents -> forward secrecy
    key schedule   HKDF-SHA256 (RFC 5869) over DH secret + pre-shared key
    encryption     SHAKE-256 keystream (key || sequence number) XOR plaintext
    integrity      keyed BLAKE2b-128 over (sequence number || ciphertext),
                   encrypt-then-MAC, constant-time verification

  Every record uses a fresh keystream because the 64-bit sequence number is
  part of the XOF input, and because the receiver tracks the expected sequence
  number, replayed, reordered, dropped or modified records fail verification.
"""
import hashlib
import hmac
import secrets

import config

# --- v1 legacy: Caesar shift ---------------------------------------------------

_SHIFT = config.CIPHER_SHIFT_KEY % 256

_ENCRYPT_TABLE = bytes((byte_value + _SHIFT) % 256 for byte_value in range(256))
_DECRYPT_TABLE = bytes((byte_value - _SHIFT) % 256 for byte_value in range(256))


def encrypt(data: bytes) -> bytes:
    """رمزگذاری با رمز سزار تعمیم‌یافته: هر بایت به‌اندازهٔ شیفت جابه‌جا می‌شه (suite قدیمی v1)"""
    return data.translate(_ENCRYPT_TABLE)


def decrypt(data: bytes) -> bytes:
    """رمزگشایی: جابه‌جایی معکوس هر بایت (suite قدیمی v1)"""
    return data.translate(_DECRYPT_TABLE)


# --- v2: authenticated encryption -------------------------------------------------

SUITE_AEAD = "aead"
SUITE_CAESAR = "caesar"
SUITE_DESCRIPTION = {
    SUITE_AEAD: "DH-2048 + HKDF-SHA256 + SHAKE256 + BLAKE2b-MAC",
    SUITE_CAESAR: "Caesar shift (legacy v1)",
}

TAG_SIZE = 16
KEY_SIZE = 32


class IntegrityError(Exception):
    """A record failed authentication: tampered, replayed, reordered or wrong key."""


def _seq_bytes(sequence_number: int) -> bytes:
    return sequence_number.to_bytes(8, "big")


def _keystream(enc_key: bytes, sequence_number: int, length: int) -> bytes:
    return hashlib.shake_256(b"aurora/ks\x00" + enc_key + _seq_bytes(sequence_number)).digest(length)


def _xor(data: bytes, keystream: bytes) -> bytes:
    if not data:
        return b""
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")
    return mixed.to_bytes(len(data), "big")


def _tag(mac_key: bytes, sequence_number: int, ciphertext: bytes) -> bytes:
    mac = hashlib.blake2b(key=mac_key, digest_size=TAG_SIZE, person=b"aurora/mac")
    mac.update(_seq_bytes(sequence_number))
    mac.update(len(ciphertext).to_bytes(4, "big"))
    mac.update(ciphertext)
    return mac.digest()


def seal(enc_key: bytes, mac_key: bytes, sequence_number: int, plaintext: bytes) -> bytes:
    """Encrypt-then-MAC one record. Output: ciphertext || 16-byte tag."""
    ciphertext = _xor(plaintext, _keystream(enc_key, sequence_number, len(plaintext)))
    return ciphertext + _tag(mac_key, sequence_number, ciphertext)


def open_sealed(enc_key: bytes, mac_key: bytes, sequence_number: int, sealed: bytes) -> bytes:
    """Verify (constant time) and decrypt one record produced by seal()."""
    if len(sealed) < TAG_SIZE:
        raise IntegrityError("record shorter than its authentication tag")
    ciphertext, received_tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
    if not hmac.compare_digest(_tag(mac_key, sequence_number, ciphertext), received_tag):
        raise IntegrityError("authentication tag mismatch (tampered, replayed or wrong key)")
    return _xor(ciphertext, _keystream(enc_key, sequence_number, len(ciphertext)))


# --- HKDF (RFC 5869) -------------------------------------------------------------

def hkdf_extract(salt: bytes, input_key_material: bytes) -> bytes:
    return hmac.new(salt or bytes(32), input_key_material, hashlib.sha256).digest()


def hkdf_expand(pseudo_random_key: bytes, info: bytes, length: int) -> bytes:
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(pseudo_random_key, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


# --- Diffie-Hellman, RFC 3526 group 14 ------------------------------------------------

DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR = 2
DH_BYTES = 256
_DH_EXPONENT_BITS = 256


def dh_generate_keypair() -> tuple:
    """Return (private_exponent, public_value) for one ephemeral exchange."""
    private = secrets.randbits(_DH_EXPONENT_BITS) | (1 << (_DH_EXPONENT_BITS - 1))
    return private, pow(DH_GENERATOR, private, DH_PRIME)


def dh_validate_public(value: int) -> None:
    if not (2 <= value <= DH_PRIME - 2):
        raise IntegrityError("peer DH public value out of range")


def dh_shared_secret(private: int, peer_public: int) -> bytes:
    dh_validate_public(peer_public)
    shared = pow(peer_public, private, DH_PRIME)
    if shared in (1, DH_PRIME - 1):
        raise IntegrityError("degenerate DH shared secret")
    return shared.to_bytes(DH_BYTES, "big")


def psk_key(pre_shared_key: str) -> bytes:
    return hashlib.sha256(b"aurora/psk\x00" + pre_shared_key.encode("utf-8")).digest()


def derive_session_keys(shared_secret: bytes, pre_shared_key: str, client_nonce: bytes,
                        server_nonce: bytes, transcript_hash: bytes) -> dict:
    """
    Expand the DH secret (mixed with the PSK) into four independent record keys
    plus a confirmation key used for the handshake proofs.
    """
    prk = hkdf_extract(client_nonce + server_nonce, shared_secret + psk_key(pre_shared_key))
    material = hkdf_expand(prk, b"aurora/2 record keys\x00" + transcript_hash, 4 * KEY_SIZE)
    return {
        "c2s_enc": material[0:32],
        "c2s_mac": material[32:64],
        "s2c_enc": material[64:96],
        "s2c_mac": material[96:128],
        "confirm": hkdf_expand(prk, b"aurora/2 confirm\x00" + transcript_hash, KEY_SIZE),
    }


def handshake_proof(confirm_key: bytes, role: bytes) -> bytes:
    return hmac.new(confirm_key, b"aurora/2 proof\x00" + role, hashlib.sha256).digest()


def fingerprint(keys: dict) -> str:
    """Short, human-comparable session fingerprint (same on both ends)."""
    digest = hashlib.sha256(keys["c2s_mac"] + keys["s2c_mac"]).hexdigest()[:16]
    return ":".join(digest[index:index + 4] for index in range(0, 16, 4))
