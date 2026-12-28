"""Offline unit tests for CKKS item encryption, CloudKit record save/delete encoding,
and write safety guards (zero network calls)."""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import struct
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from icp.keychain import crypto as kc, pipeline
from icp.proto.codec import Writer, decode_fields, first, first_str
from icp.transport import ckks
from icp.vault import passkeys
from icp.vault.host import CredentialStore


class TestCKKSWriteOffline(unittest.TestCase):
    def test_iso7816_padding_matches_apple_ckks_block_rules(self):
        # Empty / normal / exact multiple / short password extra block
        for size in (0, 1, 19, 20, 21, 39, 40, 462):
            raw = os.urandom(size)
            padded = kc.pad_iso7816(raw, block_size=20, extra_block=False)
            self.assertEqual(len(padded) % 20, 0)
            self.assertGreater(len(padded), len(raw))
            self.assertEqual(kc._strip_iso7816_padding(padded), raw)

            padded_extra = kc.pad_iso7816(raw, block_size=20, extra_block=True)
            self.assertEqual(len(padded_extra), len(padded) + 20)
            self.assertEqual(kc._strip_iso7816_padding(padded_extra), raw)

    def test_encrypt_decrypt_item_roundtrip_and_aad_integrity(self):
        item_key = os.urandom(64)
        pt = b"bplist00hello-world-secret"
        aad = [b"UUID-123", (2).to_bytes(8, "little"), (0).to_bytes(8, "little")]
        enc = kc.encrypt_item(item_key, pt, aad, extra_block=True)
        self.assertEqual(kc.decrypt_item(item_key, enc, aad), pt)

        # Tampered AAD must fail authentication
        with self.assertRaises(Exception):
            kc.decrypt_item(item_key, enc, [b"UUID-999"] + aad[1:])

        # Tampered IV must fail authentication
        bad_iv = bytes([enc[0] ^ 0xFF]) + enc[1:]
        with self.assertRaises(Exception):
            kc.decrypt_item(item_key, bad_iv, aad)

    def test_full_record_encode_parse_decrypt_and_credential_store_roundtrip(self):
        class_key = os.urandom(64)
        parent_id = "11111111-2222-3333-4444-555555555555"
        item_uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        zid = ckks.record_zone_identifier("Passwords", "_test_user_id")

        item_dict = pipeline.build_inet_password_plist(
            domain="https://write-probe-test.invalid/login",
            username="probe-user",
            password="short-pw",  # < 20 bytes -> exercises extra padding block
            comment="probe test",
        )
        self.assertEqual(item_dict["srvr"], "write-probe-test.invalid")
        self.assertEqual(item_dict["agrp"], "com.apple.cfnetwork")
        self.assertEqual(item_dict["pdmn"], "ak")
        self.assertEqual(item_dict["ptcl"], "htps")
        self.assertEqual(item_dict["tomb"], 0)
        self.assertEqual(item_dict["v_Data"], b"short-pw")

        fields = pipeline.encrypt_item_record(
            item_uuid,
            item_dict,
            parent_key_id=parent_id,
            parent_class_key64=class_key,
        )
        # Wrapped key must be 80 bytes (64B SIV key + 16B SIV tag)
        self.assertEqual(len(base64.b64decode(fields["wrappedkey"])), 80)

        raw_record = ckks.encode_record(item_uuid, "item", zid, fields, etag="abc123")

        # Verify exact protobuf wire types match Apple's Passwords zone records
        rf = decode_fields(raw_record)
        self.assertEqual(first_str(rf, 1), "abc123")
        rid = decode_fields(first(rf, 2))
        self.assertEqual(first(decode_fields(first(rid, 1)), 2), 1)  # ID_TYPE_RECORD
        self.assertEqual(first(rid, 2), zid)
        self.assertEqual(first_str(decode_fields(first(rf, 3)), 1), "item")

        wire_types = {}
        for fld in rf.get(7, []):
            ff = decode_fields(fld)
            fname = first_str(decode_fields(first(ff, 1)), 1)
            vf = decode_fields(first(ff, 2))
            wire_types[fname] = first(vf, 1)
            if fname == "parentkeyref":
                ref = decode_fields(first(vf, 9))
                self.assertEqual(first(ref, 1), 3)  # VALIDATING
        self.assertEqual(wire_types, {
            "data": 1,
            "encver": 7,
            "gen": 7,
            "parentkeyref": 5,
            "uploadver": 3,
            "wrappedkey": 3,
        })

        # Parse back with existing read parser + decrypt with untouched decrypt_items!
        parsed = ckks.parse_record(raw_record)
        self.assertEqual(parsed.record_name, item_uuid)
        self.assertEqual(parsed.type, "item")
        self.assertEqual(parsed.etag, "abc123")
        self.assertEqual(parsed.get_str("parentkeyref"), parent_id)

        decrypted = pipeline.decrypt_items([parsed], {parent_id: class_key})
        self.assertEqual(len(decrypted), 1)
        self.assertEqual(decrypted[0]["srvr"], "write-probe-test.invalid")
        self.assertEqual(decrypted[0]["acct"], "probe-user")
        self.assertEqual(decrypted[0]["v_Data"], b"short-pw")

        # Verify CredentialStore recognizes it as a real web login!
        store = CredentialStore.from_items(decrypted)
        self.assertEqual(len(store), 1)
        cred = store.all()[0]
        self.assertEqual(cred.domain, "write-probe-test.invalid")
        self.assertEqual(cred.username, "probe-user")
        self.assertEqual(cred.password, "short-pw")

    def test_refuses_tombstone_upload(self):
        class_key = os.urandom(64)
        item_dict = pipeline.build_inet_password_plist(
            domain="example.invalid", username="u", password="p")
        item_dict["tomb"] = 1
        with self.assertRaises(ValueError):
            pipeline.encrypt_item_record(
                "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
                item_dict,
                parent_key_id="11111111-2222-3333-4444-555555555555",
                parent_class_key64=class_key,
            )

    def test_save_and_delete_request_proto_encoding(self):
        zid = ckks.record_zone_identifier("Passwords", "_test_user_id")
        rec = ckks.encode_record("UUID-1", "item", zid, {"encver": 2})
        save_req = ckks.build_record_save_request(
            rec, merge=True, save_semantics=ckks.SAVE_SEMANTICS_IF_NOT_EXISTS)
        sf = decode_fields(save_req)
        self.assertEqual(first(sf, 1), rec)
        self.assertEqual(first(sf, 2), 1)
        self.assertEqual(first(sf, 6), 2)

        # Parse RecordSaveResponse with serverFields(4) carrying new etag
        server_rec = ckks.encode_record("UUID-1", "item", zid, {"encver": 2}, etag="et-42")
        resp = Writer().message(4, server_rec).finish()
        parsed_resp = ckks.parse_record_save_response(resp)
        self.assertEqual(parsed_resp["etag"], "et-42")
        self.assertEqual(parsed_resp["record"].record_name, "UUID-1")

        # Delete request carries RecordIdentifier in field 1
        del_req = ckks.build_record_delete_request("UUID-1", zid)
        df = decode_fields(del_req)
        rid = decode_fields(first(df, 1))
        self.assertEqual(first_str(decode_fields(first(rid, 1)), 1), "UUID-1")
        self.assertEqual(first(rid, 2), zid)

    def test_cbor_encode_canonical_ordering_and_roundtrip(self):
        sample = {"displayName": "Test User", "id": b"\x01\x02\x03", "name": "alice"}
        encoded = passkeys.encode_cbor(sample)
        decoded = passkeys.decode_cbor(encoded)
        self.assertEqual(decoded, sample)
        # CTAP2 canonical key order: len 2 ('id') < len 4 ('name') < len 11 ('displayName')
        self.assertEqual(list(decoded.keys()), ["id", "name", "displayName"])

        # COSE negative integer keys (-1, -2, -3, -7)
        cose = {1: 2, 3: -7, -1: 1, -2: b"x" * 32, -3: b"y" * 32}
        self.assertEqual(passkeys.decode_cbor(passkeys.encode_cbor(cose)), cose)

    def test_passkey_create_encrypt_decrypt_and_webauthn_registration_roundtrip(self):
        class_key = os.urandom(64)
        parent_id = "11111111-2222-3333-4444-555555555555"
        item_uuid = "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF"
        zid = ckks.record_zone_identifier("Passwords", "_test_user_id")

        plist_dict, pk = passkeys.build_webauthn_passkey_plist(
            rp_id="Example.Invalid.",
            user_handle=b"user-handle-42",
            user_name="alice@example.invalid",
            display_name="Alice Example",
        )
        self.assertEqual(plist_dict["agrp"], "com.apple.webkit.webauthn")
        self.assertEqual(plist_dict["class"], "keys")
        self.assertEqual(plist_dict["type"], 73)
        self.assertEqual(plist_dict["kcls"], 1)
        self.assertEqual(plist_dict["labl"], "example.invalid")
        self.assertEqual(len(plist_dict["v_Data"]), 97)
        self.assertEqual(plist_dict["klbl"], hashlib.sha1(plist_dict["v_Data"][:65]).digest())
        self.assertEqual(plist_dict["klbl"], plist_dict["alis"])

        # Encrypt -> wire Record -> parse -> decrypt -> Passkey.from_item
        fields = pipeline.encrypt_item_record(
            item_uuid, plist_dict, parent_key_id=parent_id, parent_class_key64=class_key)
        raw_rec = ckks.encode_record(item_uuid, "item", zid, fields)
        parsed = ckks.parse_record(raw_rec)
        decrypted = pipeline.decrypt_items([parsed], {parent_id: class_key})
        self.assertEqual(len(decrypted), 1)

        pk2 = passkeys.Passkey.from_item(decrypted[0])
        self.assertIsNotNone(pk2)
        self.assertEqual(pk2.rp_id, "example.invalid")
        self.assertEqual(pk2.credential_id, pk.credential_id)
        self.assertEqual(pk2.user_handle, b"user-handle-42")
        self.assertEqual(pk2.user_name, "alice@example.invalid")
        self.assertEqual(pk2.display_name, "Alice Example")

        # Verify WebAuthn registration attestationObject + COSE public key + SPKI + assertion signature
        reg = pk2.registration_response()
        att_obj = passkeys.decode_cbor(passkeys.b64url_decode(reg["attestationObject"]))
        self.assertEqual(att_obj["fmt"], "none")
        self.assertEqual(att_obj["attStmt"], {})
        auth_data = att_obj["authData"]
        self.assertEqual(auth_data[:32], hashlib.sha256(b"example.invalid").digest())
        self.assertEqual(auth_data[32], 0x5D)  # UP|UV|BE|BS|AT
        self.assertEqual(struct.unpack_from(">I", auth_data, 33)[0], 0)
        cred_len = struct.unpack_from(">H", auth_data, 53)[0]
        self.assertEqual(cred_len, 20)
        self.assertEqual(auth_data[55:55 + cred_len], pk2.credential_id)

        cose_pub = passkeys.decode_cbor(auth_data[55 + cred_len:])
        self.assertEqual(cose_pub[1], 2)   # EC2
        self.assertEqual(cose_pub[3], -7)  # ES256
        self.assertEqual(cose_pub[-1], 1)  # P-256
        pub_from_cose = ec.EllipticCurvePublicNumbers(
            int.from_bytes(cose_pub[-2], "big"),
            int.from_bytes(cose_pub[-3], "big"),
            ec.SECP256R1(),
        ).public_key()
        pub_from_spki = serialization.load_der_public_key(passkeys.b64url_decode(reg["publicKey"]))
        self.assertEqual(pub_from_cose.public_numbers(), pub_from_spki.public_numbers())

        # Sign a WebAuthn assertion and verify with the registered COSE public key
        client_data = b'{"type":"webauthn.get","challenge":"abc","origin":"https://example.invalid"}'
        assertion = pk2.sign_assertion(client_data)
        ad = passkeys.b64url_decode(assertion["authenticatorData"])
        sig = passkeys.b64url_decode(assertion["signature"])
        pub_from_cose.verify(sig, ad + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))

    def test_ck_metadata_attached_on_decrypt_and_stripped_on_encrypt(self):
        class_key = os.urandom(64)
        parent_id = "11111111-2222-3333-4444-555555555555"
        item_uuid = "CCCCCCCC-DDDD-EEEE-FFFF-111111111111"
        zid = ckks.record_zone_identifier("Passwords", "_test_user_id")

        plist_dict = pipeline.build_inet_password_plist(
            domain="meta.invalid", username="u", password="p"
        )
        fields = pipeline.encrypt_item_record(
            item_uuid, plist_dict, parent_key_id=parent_id, parent_class_key64=class_key
        )
        raw_rec = ckks.encode_record(item_uuid, "item", zid, fields, etag="e42")
        parsed = ckks.parse_record(raw_rec)
        dec = pipeline.decrypt_items([parsed], {parent_id: class_key})[0]
        self.assertEqual(dec["_ck_uuid"], item_uuid)
        self.assertEqual(dec["_ck_etag"], "e42")

        # Re-encrypting the decrypted dict must strip _ck_* keys from the binary plist itself
        fields2 = pipeline.encrypt_item_record(
            item_uuid, dec, parent_key_id=parent_id, parent_class_key64=class_key
        )
        raw_rec2 = ckks.encode_record(item_uuid, "item", zid, fields2, etag="e43")
        parsed2 = ckks.parse_record(raw_rec2)
        item_key = kc.siv_unwrap(class_key, base64.b64decode(parsed2.get_str("wrappedkey")))
        aad = pipeline.authenticated_data_v2(
            item_uuid, parsed2.fields, encver=2, gen=0, parent_key_id=parent_id
        )
        raw_plist = plistlib.loads(kc.decrypt_item(item_key, parsed2.get_bytes("data"), aad))
        self.assertNotIn("_ck_uuid", raw_plist)
        self.assertNotIn("_ck_etag", raw_plist)


class DaemonWriteRPCTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from unittest import mock

        self._tmp = tempfile.TemporaryDirectory()
        self._cfg_dir = self._tmp.name
        self._env_patch = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self._cfg_dir})
        self._env_patch.start()
        self._key = os.urandom(32)
        self._mk_patch = mock.patch("icp.auth.session._master_key", return_value=self._key)
        self._mk_patch2 = mock.patch("icp.vault.store._master_key", return_value=self._key)
        self._mk_patch3 = mock.patch("icp.vault.passkeys._master_key", return_value=self._key)
        self._mk_patch4 = mock.patch("icp.daemon._master_key", return_value=self._key)
        for p in (self._mk_patch, self._mk_patch2, self._mk_patch3, self._mk_patch4):
            p.start()

    def tearDown(self):
        for p in (self._mk_patch4, self._mk_patch3, self._mk_patch2, self._mk_patch, self._env_patch):
            p.stop()
        self._tmp.cleanup()

    def test_daemon_password_and_passkey_write_rpcs(self):
        from icp.daemon import DaemonConfig, KeychainDaemonState
        from icp.vault.host import Credential, CredentialStore
        from icp.vault.store import save_vault

        # Seed one personal and one shared-group password in local vault
        save_vault(CredentialStore([
            Credential(
                domain="shared.example", username="team", password="secret",
                title="Shared", group="Engineering", record_uuid="SHARED-UUID-1", etag="e1",
            ),
        ]))

        class FakeWriteClient:
            def __init__(self):
                self.created_pw = []
                self.updated_pw = []
                self.deleted_pw = []
                self.created_pk = []
                self.deleted_pk = []

            def create_password_item(self, *, domain, username, password, label=None, comment=""):
                self.created_pw.append((domain, username, password, label, comment))
                return {
                    "uuid": "NEW-PW-UUID-1",
                    "etag": "etag-1",
                    "domain": domain,
                    "username": username,
                    "title": label or domain,
                    "mdat": 1700000001.0,
                }

            def update_password_item(self, item_uuid, *, expected_etag, domain=None,
                                     username=None, password=None, label=None, comment=None):
                self.updated_pw.append((item_uuid, expected_etag, domain, username, password, label))
                return {
                    "uuid": item_uuid,
                    "etag": "etag-2",
                    "domain": domain or "demo.invalid",
                    "username": username or "alice",
                    "title": label or "Demo Updated",
                    "mdat": 1700000002.0,
                }

            def delete_password_item(self, item_uuid, *, expected_domain=None):
                self.deleted_pw.append((item_uuid, expected_domain))

            def create_passkey_item(self, *, rp_id, user_handle, user_name, display_name=None):
                _, pk = passkeys.build_webauthn_passkey_plist(
                    rp_id=rp_id, user_handle=user_handle,
                    user_name=user_name, display_name=display_name,
                )
                import dataclasses
                pk_meta = dataclasses.replace(pk, record_uuid="NEW-PK-UUID-1", etag="pk-e1")
                self.created_pk.append((rp_id, user_handle, user_name, display_name))
                return {
                    "uuid": "NEW-PK-UUID-1",
                    "etag": "pk-e1",
                    "passkey": pk_meta,
                    "registration": pk_meta.registration_response(),
                }

            def delete_passkey_item(self, item_uuid, *, expected_rp_id=None):
                self.deleted_pk.append((item_uuid, expected_rp_id))

        fake = FakeWriteClient()
        state = KeychainDaemonState(
            config=DaemonConfig(require_auth=False, auto_sync_minutes=0, idle_lock_minutes=0),
            write_client_factory=lambda: fake,
        )

        # 1. Create password
        r = state.dispatch({
            "op": "create_password",
            "domain": "demo.invalid",
            "username": "alice",
            "password": "Pw1!StrongValue",
            "title": "Demo Site",
        })
        self.assertTrue(r["ok"])
        self.assertEqual(r["uuid"], "NEW-PW-UUID-1")
        self.assertEqual(r["etag"], "etag-1")
        self.assertEqual(r["credential"]["record_uuid"], "NEW-PW-UUID-1")
        self.assertEqual(r["credential"]["etag"], "etag-1")

        # 2. Verify persisted in list_vault
        lv = state.dispatch({"op": "list_vault"})
        self.assertTrue(lv["ok"])
        by_uuid = {c["record_uuid"]: c for c in lv["credentials"]}
        self.assertIn("NEW-PW-UUID-1", by_uuid)
        self.assertEqual(by_uuid["NEW-PW-UUID-1"]["password"], "Pw1!StrongValue")

        # 3. Update password
        u = state.dispatch({
            "op": "update_password",
            "uuid": "NEW-PW-UUID-1",
            "expected_etag": "etag-1",
            "password": "Pw2!RotatedValue",
            "title": "Demo Updated",
        })
        self.assertTrue(u["ok"])
        self.assertEqual(u["etag"], "etag-2")
        self.assertEqual(u["credential"]["password"], "Pw2!RotatedValue")

        # 4. Shared group password must refuse edit and delete
        bad_edit = state.dispatch({
            "op": "update_password",
            "uuid": "SHARED-UUID-1",
            "expected_etag": "e1",
            "password": "nope",
        })
        self.assertFalse(bad_edit["ok"])
        bad_del = state.dispatch({
            "op": "delete_password",
            "uuid": "SHARED-UUID-1",
            "expected_domain": "shared.example",
        })
        self.assertFalse(bad_del["ok"])

        # 5. Delete password
        d = state.dispatch({
            "op": "delete_password",
            "uuid": "NEW-PW-UUID-1",
            "expected_domain": "demo.invalid",
        })
        self.assertTrue(d["ok"])
        self.assertEqual(fake.deleted_pw, [("NEW-PW-UUID-1", "demo.invalid")])
        lv2 = state.dispatch({"op": "list_vault"})
        self.assertNotIn("NEW-PW-UUID-1", {c["record_uuid"] for c in lv2["credentials"]})

        # 6. Create passkey
        pk_r = state.dispatch({
            "op": "create_passkey",
            "rp_id": "passkey.invalid",
            "user_handle": passkeys.b64url_encode(b"uid-99"),
            "user_name": "alice@passkey.invalid",
            "display_name": "Alice",
        })
        self.assertTrue(pk_r["ok"])
        self.assertEqual(pk_r["uuid"], "NEW-PK-UUID-1")
        self.assertEqual(pk_r["etag"], "pk-e1")
        self.assertIn("attestationObject", pk_r["registration"])
        self.assertEqual(pk_r["passkey"]["record_uuid"], "NEW-PK-UUID-1")

        # Confirm passkeys.enc was immediately updated & can sign assertions
        loaded_pks = passkeys.load_passkeys(strict=True)
        self.assertEqual(len(loaded_pks.match("passkey.invalid")), 1)
        self.assertEqual(loaded_pks.match("passkey.invalid")[0].record_uuid, "NEW-PK-UUID-1")

        # 7. Delete passkey
        pk_d = state.dispatch({
            "op": "delete_passkey",
            "uuid": "NEW-PK-UUID-1",
            "expected_rp_id": "passkey.invalid",
        })
        self.assertTrue(pk_d["ok"])
        self.assertEqual(fake.deleted_pk, [("NEW-PK-UUID-1", "passkey.invalid")])
        self.assertEqual(len(passkeys.load_passkeys(strict=True).match("passkey.invalid")), 0)


if __name__ == "__main__":
    unittest.main()
