"""
v2 crypto primitives (cipher.py): HKDF against the RFC 5869 test vector,
the encrypt-then-MAC record seal, and the finite-field Diffie-Hellman helpers.
"""
import pytest

import cipher


class TestHkdf:
    def test_rfc5869_test_case_1(self):
        ikm = bytes([0x0B] * 22)
        salt = bytes(range(0x00, 0x0D))
        info = bytes(range(0xF0, 0xFA))
        prk = cipher.hkdf_extract(salt, ikm)
        assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        okm = cipher.hkdf_expand(prk, info, 42)
        assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                             "34007208d5b887185865")

    def test_expand_produces_requested_length(self):
        assert len(cipher.hkdf_expand(b"k" * 32, b"info", 100)) == 100


class TestSealOpen:
    ENC = bytes(range(32))
    MAC = bytes(range(32, 64))

    def test_roundtrip(self):
        sealed = cipher.seal(self.ENC, self.MAC, 7, b"hello tunnel")
        assert cipher.open_sealed(self.ENC, self.MAC, 7, sealed) == b"hello tunnel"

    def test_empty_plaintext_roundtrip(self):
        sealed = cipher.seal(self.ENC, self.MAC, 0, b"")
        assert len(sealed) == cipher.TAG_SIZE
        assert cipher.open_sealed(self.ENC, self.MAC, 0, sealed) == b""

    def test_ciphertext_hides_plaintext_and_differs_per_sequence(self):
        plaintext = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        first = cipher.seal(self.ENC, self.MAC, 1, plaintext)
        second = cipher.seal(self.ENC, self.MAC, 2, plaintext)
        assert plaintext not in first
        assert first != second  # same plaintext, fresh keystream for every record

    @pytest.mark.parametrize("position", [0, 5, -1])
    def test_any_flipped_bit_is_detected(self, position):
        sealed = bytearray(cipher.seal(self.ENC, self.MAC, 3, b"integrity matters"))
        sealed[position] ^= 0x01
        with pytest.raises(cipher.IntegrityError):
            cipher.open_sealed(self.ENC, self.MAC, 3, bytes(sealed))

    def test_replayed_record_with_wrong_sequence_is_rejected(self):
        sealed = cipher.seal(self.ENC, self.MAC, 10, b"pay 10$")
        with pytest.raises(cipher.IntegrityError):
            cipher.open_sealed(self.ENC, self.MAC, 11, sealed)

    def test_wrong_mac_key_is_rejected(self):
        sealed = cipher.seal(self.ENC, self.MAC, 0, b"x")
        with pytest.raises(cipher.IntegrityError):
            cipher.open_sealed(self.ENC, bytes(32), 0, sealed)

    def test_truncated_record_is_rejected(self):
        with pytest.raises(cipher.IntegrityError):
            cipher.open_sealed(self.ENC, self.MAC, 0, b"short")


class TestDiffieHellman:
    def test_both_sides_derive_the_same_secret(self):
        a_private, a_public = cipher.dh_generate_keypair()
        b_private, b_public = cipher.dh_generate_keypair()
        assert cipher.dh_shared_secret(a_private, b_public) == cipher.dh_shared_secret(b_private, a_public)

    def test_keypairs_are_fresh_every_time(self):
        assert cipher.dh_generate_keypair()[1] != cipher.dh_generate_keypair()[1]

    @pytest.mark.parametrize("bad_public", [0, 1, cipher.DH_PRIME - 1, cipher.DH_PRIME, cipher.DH_PRIME + 5])
    def test_invalid_peer_public_values_are_rejected(self, bad_public):
        private, _ = cipher.dh_generate_keypair()
        with pytest.raises(cipher.IntegrityError):
            cipher.dh_shared_secret(private, bad_public)

    def test_session_keys_are_distinct_and_depend_on_psk(self):
        shared = bytes(256)
        keys_a = cipher.derive_session_keys(shared, "psk-a", b"c" * 16, b"s" * 16, b"t" * 32)
        keys_b = cipher.derive_session_keys(shared, "psk-b", b"c" * 16, b"s" * 16, b"t" * 32)
        assert len({keys_a["c2s_enc"], keys_a["c2s_mac"], keys_a["s2c_enc"], keys_a["s2c_mac"]}) == 4
        assert keys_a["c2s_enc"] != keys_b["c2s_enc"]
