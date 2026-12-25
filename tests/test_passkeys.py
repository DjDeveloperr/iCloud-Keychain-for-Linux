"""Offline unit tests for iCloud Passkeys parsing, encrypted storage, RP ID matching,
WebAuthn authenticatorData/ECDSA-SHA256 DER signing, and the Orion passkeys helper CLI.

Run: .venv/bin/python3 -m unittest tests.test_passkeys
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import icp_orion_passkeys
from icp.vault import passkeys as pk_mod
from icp.vault.passkeys import (
    AGRP_PASSKEY,
    WEBAUTHN_FLAGS_SYNCED_PASSKEY,
    Passkey,
    PasskeyStore,
    b64url_decode,
    b64url_encode,
    decode_cbor,
    parse_x963_p256_private_key,
)


def _cbor_uint(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    return bytes([(major << 5) | 26]) + struct.pack(">I", n)


def _cbor_encode(obj) -> bytes:
    if isinstance(obj, bytes):
        return _cbor_uint(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_uint(3, len(raw)) + raw
    if isinstance(obj, dict):
        out = bytearray(_cbor_uint(5, len(obj)))
        for k, v in obj.items():
            out += _cbor_encode(k)
            out += _cbor_encode(v)
        return bytes(out)
    raise TypeError(type(obj))


def _make_x963_p256() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv.public_key().public_numbers()
    d = priv.private_numbers().private_value
    raw = (
        b"\x04"
        + pub_nums.x.to_bytes(32, "big")
        + pub_nums.y.to_bytes(32, "big")
        + d.to_bytes(32, "big")
    )
    return priv, raw


def _make_webauthn_item(
    rp_id: str = "example.com",
    user_handle: bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08",
    user_name: str = "alice@example.com",
    display_name: str = "Alice",
    extra_atag: dict | None = None,
    mdat: float = 1_700_000_000.0,
) -> tuple[ec.EllipticCurvePrivateKey, dict]:
    priv, raw_x963 = _make_x963_p256()
    klbl = hashlib.sha1(raw_x963[:65]).digest()
    atag_dict = {"id": user_handle, "name": user_name, "displayName": display_name}
    if extra_atag:
        atag_dict.update(extra_atag)
    item = {
        "agrp": AGRP_PASSKEY,
        "class": "keys",
        "kcls": 1,
        "bsiz": 256,
        "type": 73,
        "tomb": 0,
        "labl": rp_id,
        "klbl": klbl,
        "alis": klbl,
        "atag": _cbor_encode(atag_dict),
        "v_Data": raw_x963,
        "mdat": mdat,
    }
    return priv, item


class KeyParsingTests(unittest.TestCase):
    def test_valid_x963_p256_key(self):
        priv, raw = _make_x963_p256()
        parsed = parse_x963_p256_private_key(raw)
        self.assertEqual(
            parsed.public_key().public_numbers(),
            priv.public_key().public_numbers(),
        )

    def test_invalid_x963_lengths_and_mismatch(self):
        _, raw = _make_x963_p256()
        with self.assertRaises(ValueError):
            parse_x963_p256_private_key(raw[:-1])
        with self.assertRaises(ValueError):
            parse_x963_p256_private_key(b"\x02" + raw[1:])
        tampered = bytearray(raw)
        tampered[1] ^= 0xFF
        with self.assertRaises(ValueError):
            parse_x963_p256_private_key(bytes(tampered))

    def test_cbor_decode_handles_extra_keys_and_rejects_trailing(self):
        encoded = _cbor_encode({
            "id": b"user-handle-bytes",
            "name": "alice",
            "displayName": "Alice Example",
            "prfCredRandomWithUV": b"\xaa" * 32,
        })
        decoded = decode_cbor(encoded)
        self.assertEqual(decoded["id"], b"user-handle-bytes")
        self.assertEqual(decoded["name"], "alice")
        self.assertEqual(decoded["displayName"], "Alice Example")
        self.assertEqual(len(decoded["prfCredRandomWithUV"]), 32)
        with self.assertRaises(ValueError):
            decode_cbor(encoded + b"\x00")


class PasskeyModelAndSigningTests(unittest.TestCase):
    def test_from_item_and_public_dict_has_no_private_key(self):
        priv, item = _make_webauthn_item(
            rp_id="Login.Example.COM.",
            extra_atag={"prfCredRandomWithUV": b"\x11" * 32},
        )
        pk = Passkey.from_item(item)
        self.assertIsNotNone(pk)
        self.assertEqual(pk.rp_id, "login.example.com")
        self.assertEqual(pk.credential_id, item["klbl"])
        self.assertEqual(pk.user_name, "alice@example.com")
        self.assertEqual(pk.display_name, "Alice")

        pub = pk.public_dict()
        self.assertEqual(
            set(pub.keys()),
            {"credentialId", "rpId", "userHandle", "userName", "displayName"},
        )
        self.assertEqual(b64url_decode(pub["credentialId"]), item["klbl"])
        self.assertEqual(b64url_decode(pub["userHandle"]), b"\x01\x02\x03\x04\x05\x06\x07\x08")

        # Non-webauthn, tombstone, or non-private items are skipped
        self.assertIsNone(Passkey.from_item({**item, "agrp": "com.apple.cfnetwork"}))
        self.assertIsNone(Passkey.from_item({**item, "tomb": 1}))
        self.assertIsNone(Passkey.from_item({**item, "kcls": 0}))

        # Missing klbl falls back to SHA1(pub65)
        no_klbl = dict(item)
        del no_klbl["klbl"]
        pk2 = Passkey.from_item(no_klbl)
        self.assertEqual(pk2.credential_id, hashlib.sha1(item["v_Data"][:65]).digest())
        self.assertEqual(
            pk2.public_key().public_numbers(),
            priv.public_key().public_numbers(),
        )

    def test_exact_rp_id_matching(self):
        _, it1 = _make_webauthn_item(rp_id="example.com", user_name="u1", mdat=100.0)
        _, it2 = _make_webauthn_item(rp_id="example.com", user_name="u2", mdat=200.0)
        _, it3 = _make_webauthn_item(rp_id="sub.example.com", user_name="u3", mdat=300.0)
        store = PasskeyStore.from_items([it1, it2, it3])

        hits = store.match("EXAMPLE.COM.")
        self.assertEqual([p.user_name for p in hits], ["u2", "u1"])  # recent first
        self.assertEqual([p.user_name for p in store.match("sub.example.com")], ["u3"])
        self.assertEqual(store.match("notexample.com"), [])
        self.assertEqual(store.match("other.example.com"), [])

    def test_authenticator_data_and_ecdsa_sha256_der_signature(self):
        priv, item = _make_webauthn_item(rp_id="github.com", user_name="octocat")
        pk = Passkey.from_item(item)

        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": b64url_encode(b"random-challenge-32-bytes-123456"),
            "origin": "https://github.com",
            "crossOrigin": False,
        }, separators=(",", ":")).encode("utf-8")

        assertion = pk.sign_assertion(client_data)
        self.assertEqual(
            set(assertion.keys()),
            {"credentialId", "authenticatorData", "signature", "userHandle"},
        )

        auth_data = b64url_decode(assertion["authenticatorData"])
        self.assertEqual(len(auth_data), 37)
        self.assertEqual(auth_data[:32], hashlib.sha256(b"github.com").digest())
        self.assertEqual(auth_data[32], WEBAUTHN_FLAGS_SYNCED_PASSKEY)
        self.assertEqual(auth_data[32], 0x1D)
        self.assertEqual(auth_data[33:37], b"\x00\x00\x00\x00")

        sig = b64url_decode(assertion["signature"])
        # ASN.1 DER SEQUENCE tag
        self.assertEqual(sig[0], 0x30)

        signed_payload = auth_data + hashlib.sha256(client_data).digest()
        # Verify signature against the original P-256 public key
        priv.public_key().verify(sig, signed_payload, ec.ECDSA(hashes.SHA256()))


class EncryptedStoreAndCliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_xdg = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self._tmp.name
        self._old_dbus = os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)

    def tearDown(self):
        if self._old_xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = self._old_xdg
        if self._old_dbus is not None:
            os.environ["DBUS_SESSION_BUS_ADDRESS"] = self._old_dbus
        self._tmp.cleanup()

    def test_save_load_roundtrip_and_cli_list_sign(self):
        from icp import paths

        priv, item = _make_webauthn_item(
            rp_id="example.org",
            user_handle=b"uid-42",
            user_name="alice",
            display_name="Alice Doe",
        )
        store = PasskeyStore.from_items([item])
        pk_mod.save_passkeys(store)

        f = paths.passkeys_file()
        self.assertTrue(f.exists())
        self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)

        loaded = pk_mod.load_passkeys(strict=True)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded.match("example.org")[0].user_name, "alice")

        # CLI: available
        out = io.StringIO()
        with redirect_stdout(out):
            rc = icp_orion_passkeys.main(["available"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue()), {"available": True, "count": 1})

        # CLI: list (must NOT include private key material)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = icp_orion_passkeys.main(["list", "--rp-id", "example.org"])
        self.assertEqual(rc, 0)
        listed = json.loads(out.getvalue())
        self.assertEqual(len(listed), 1)
        self.assertEqual(
            set(listed[0].keys()),
            {"credentialId", "rpId", "userHandle", "userName", "displayName"},
        )
        self.assertNotIn("privateKeyX963", out.getvalue())

        # CLI: sign
        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": "dGVzdC1jaGFsbGVuZ2U",
            "origin": "https://example.org",
            "crossOrigin": False,
        }, separators=(",", ":")).encode("utf-8")

        out = io.StringIO()
        with redirect_stdout(out):
            rc = icp_orion_passkeys.main([
                "sign",
                "--rp-id", "example.org",
                "--credential-id", listed[0]["credentialId"],
                "--client-data-json", b64url_encode(client_data),
            ])
        self.assertEqual(rc, 0)
        signed = json.loads(out.getvalue())
        auth_data = b64url_decode(signed["authenticatorData"])
        sig = b64url_decode(signed["signature"])
        priv.public_key().verify(
            sig,
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )

        # CLI: sign rejects wrong rpId
        err = io.StringIO()
        with redirect_stderr(err):
            rc = icp_orion_passkeys.main([
                "sign",
                "--rp-id", "evil.org",
                "--credential-id", listed[0]["credentialId"],
                "--client-data-json", b64url_encode(client_data),
            ])
        self.assertNotEqual(rc, 0)

        # CLI: sign rejects webauthn.create
        bad_cd = json.dumps({
            "type": "webauthn.create",
            "challenge": "dGVzdC1jaGFsbGVuZ2U",
            "origin": "https://example.org",
            "crossOrigin": False,
        }).encode("utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            rc = icp_orion_passkeys.main([
                "sign",
                "--rp-id", "example.org",
                "--credential-id", listed[0]["credentialId"],
                "--client-data-json", b64url_encode(bad_cd),
            ])
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
