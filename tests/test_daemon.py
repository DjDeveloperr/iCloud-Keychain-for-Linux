"""Unit tests for the persistent Orion Unix socket daemon (icp/daemon.py)."""

from __future__ import annotations

import json
import os
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import nacl.secret

from icp import paths
from icp.auth import session
from icp.daemon import (
    DaemonConfig,
    KeychainDaemonState,
    MAX_REQUEST_BYTES,
    OrionDaemonServer,
)
from icp.vault.host import Credential, CredentialStore
from icp.vault.store import save_vault


def _rpc(sock_path: Path, payload: dict | bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        if isinstance(payload, dict):
            raw = json.dumps(payload).encode("utf-8") + b"\n"
        else:
            raw = payload
        s.sendall(raw)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    if not buf:
        return {}
    return json.loads(buf.decode("utf-8").splitlines()[0])


class _FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestDaemon(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg_home = self.root / "config"
        self.run_dir = self.root / "run"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.sock_path = self.run_dir / "icp-orion.sock"

        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.cfg_home),
                "XDG_RUNTIME_DIR": str(self.run_dir),
                "DBUS_SESSION_BUS_ADDRESS": "",
            },
            clear=False,
        )
        self.env_patch.start()
        self.ss_patch = mock.patch("icp.auth.session._key_from_secret_service", return_value=None)
        self.ss_patch.start()

        # Populate an encrypted vault + session + passkeys.enc in the isolated config dir.
        session.save(
            {
                "username": "alice@example.com",
                "octagon": {"peer_id": "PEER-1", "joined": True},
            }
        )
        self.totp_uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30"
        save_vault(
            CredentialStore(
                [
                    Credential(
                        domain="github.com",
                        username="alice",
                        password="gh-password-1",
                        title="GitHub",
                        totp=self.totp_uri,
                    ),
                    Credential(
                        domain="auth.example.org",
                        username="alice@example.org",
                        password="ex-password-2",
                        title="Example Auth",
                    ),
                    Credential(
                        domain="AirPort",
                        username="HomeWiFi",
                        password="wifi-password",
                        title="HomeWiFi",
                    ),
                ]
            )
        )
        # Write an encrypted passkeys.enc to verify daemon tracks & decrypts it too.
        box = nacl.secret.SecretBox(session._master_key(create=False))
        pk_path = paths.passkeys_file()
        pk_path.write_bytes(box.encrypt(json.dumps({"passkeys": [{"rp_id": "github.com"}]}).encode()))
        pk_path.chmod(0o600)

        self.servers: list[tuple[OrionDaemonServer, threading.Thread, KeychainDaemonState]] = []

    def tearDown(self) -> None:
        for server, thread, state in self.servers:
            state.stop_background_tasks()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
        self.ss_patch.stop()
        self.env_patch.stop()
        self.tmp.cleanup()

    def _start_server(self, **state_kwargs) -> tuple[OrionDaemonServer, KeychainDaemonState]:
        peer_cred_fn = state_kwargs.pop("peer_cred_fn", None)
        expected_uid = state_kwargs.pop("expected_uid", None)
        state = KeychainDaemonState(**state_kwargs)
        server = OrionDaemonServer(
            self.sock_path,
            state,
            expected_uid=expected_uid,
            peer_cred_fn=peer_cred_fn,
        )
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.servers.append((server, thread, state))
        return server, state

    def test_socket_permissions_and_status(self) -> None:
        self._start_server()
        mode = stat.S_IMODE(self.sock_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

        resp = _rpc(self.sock_path, {"op": "status"})
        self.assertTrue(resp["ok"])
        self.assertTrue(resp["logged_in"])
        self.assertEqual(resp["account"], "alice@example.com")
        self.assertTrue(resp["joined"])
        self.assertFalse(resp["syncing"])
        self.assertEqual(resp["last_error"], "")
        self.assertEqual(resp["password_count"], 2)  # AirPort Wi-Fi excluded
        self.assertEqual(resp["totp_count"], 1)
        self.assertEqual(resp["passkey_count"], 1)
        self.assertFalse(resp["require_auth"])
        self.assertEqual(resp["auto_sync_minutes"], 15)

    def test_so_peercred_rejects_mismatched_uid(self) -> None:
        fake_other_uid = os.getuid() + 1000
        self._start_server(peer_cred_fn=lambda _conn: (99999, fake_other_uid, fake_other_uid))
        resp = _rpc(self.sock_path, {"op": "status"})
        self.assertFalse(resp.get("ok", True))
        self.assertIn("unauthorized", resp.get("error", ""))

    def test_so_peercred_real_kernel_matching_uid(self) -> None:
        # Uses the real kernel getsockopt(SOL_SOCKET, SO_PEERCRED) against os.getuid().
        self._start_server()
        resp = _rpc(self.sock_path, {"op": "status"})
        self.assertTrue(resp["ok"])

    def test_query_subdomain_matching_and_live_totp(self) -> None:
        self._start_server()

        # Subdomain query matches parent github.com credential and computes live 6-digit TOTP.
        resp = _rpc(self.sock_path, {"op": "query", "authority": "gist.github.com"})
        self.assertTrue(resp["ok"])
        creds = resp["credentials"]
        self.assertEqual(len(creds), 1)
        c = creds[0]
        self.assertEqual(c["url"], "https://github.com")
        self.assertEqual(c["username"], "alice")
        self.assertEqual(c["password"], "gh-password-1")
        self.assertTrue(c["has_totp"])
        self.assertEqual(len(c["verification_code"]), 6)
        self.assertTrue(c["verification_code"].isdigit())
        # Raw TOTP secret must NEVER be transmitted in query responses!
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(resp))
        self.assertNotIn("verification_key", c)

        # Parent domain query matches subdomain auth.example.org.
        resp2 = _rpc(self.sock_path, {"op": "query", "authority": "www.example.org"})
        self.assertTrue(resp2["ok"])
        self.assertEqual(len(resp2["credentials"]), 1)
        self.assertEqual(resp2["credentials"][0]["url"], "https://auth.example.org")

        # Non-boundary suffix must NOT match.
        resp3 = _rpc(self.sock_path, {"op": "query", "authority": "notgithub.com"})
        self.assertTrue(resp3["ok"])
        self.assertEqual(resp3["credentials"], [])

        # Missing authority rejected.
        resp4 = _rpc(self.sock_path, {"op": "query", "authority": ""})
        self.assertFalse(resp4["ok"])

    def test_list_all(self) -> None:
        self._start_server()
        resp = _rpc(self.sock_path, {"op": "list_all"})
        self.assertTrue(resp["ok"])
        urls = {c["url"] for c in resp["credentials"]}
        self.assertEqual(urls, {"https://github.com", "https://auth.example.org"})
        # Raw TOTP secret never crosses socket.
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(resp))

    def test_set_config_persists_0600_and_validates(self) -> None:
        self._start_server()
        resp = _rpc(
            self.sock_path,
            {"op": "set_config", "require_auth": True, "auto_sync_minutes": 30},
        )
        self.assertTrue(resp["ok"])
        self.assertTrue(resp["require_auth"])
        self.assertEqual(resp["auto_sync_minutes"], 30)

        cfg_file = paths.daemon_config_file()
        self.assertTrue(cfg_file.exists())
        self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
        reloaded = DaemonConfig.load()
        self.assertTrue(reloaded.require_auth)
        self.assertEqual(reloaded.auto_sync_minutes, 30)

        # Invalid types / out-of-range rejected cleanly.
        bad1 = _rpc(self.sock_path, {"op": "set_config", "require_auth": "yes"})
        self.assertFalse(bad1["ok"])
        bad2 = _rpc(self.sock_path, {"op": "set_config", "auto_sync_minutes": -5})
        self.assertFalse(bad2["ok"])
        bad3 = _rpc(self.sock_path, {"op": "set_config", "auto_sync_minutes": True})
        self.assertFalse(bad3["ok"])

    def test_require_auth_and_auth_check(self) -> None:
        allow = {"ok": False}
        calls = {"count": 0}

        def verifier(reason: str):
            calls["count"] += 1
            if allow["ok"]:
                return True, "test-pam", ""
            return False, "test-pam", "denied by user"

        clock = _FakeClock()
        self._start_server(
            config=DaemonConfig(require_auth=True, auto_sync_minutes=0),
            auth_verifier=verifier,
            auth_grace_seconds=60.0,
            clock=clock,
        )

        # Denied -> query fails with auth_required.
        denied = _rpc(self.sock_path, {"op": "query", "authority": "github.com"})
        self.assertFalse(denied["ok"])
        self.assertTrue(denied.get("auth_required"))
        self.assertEqual(calls["count"], 1)

        # Allowed via auth_check -> subsequent query succeeds within grace window without re-prompting.
        allow["ok"] = True
        chk = _rpc(self.sock_path, {"op": "auth_check", "reason": "Unlock"})
        self.assertTrue(chk["ok"])
        self.assertTrue(chk["authenticated"])
        self.assertEqual(chk["method"], "test-pam")
        self.assertEqual(calls["count"], 2)

        q1 = _rpc(self.sock_path, {"op": "query", "authority": "github.com"})
        self.assertTrue(q1["ok"])
        self.assertEqual(len(q1["credentials"]), 1)
        self.assertEqual(calls["count"], 2)  # Cached within grace period.

        # Advance clock past grace period -> re-verifies.
        clock.advance(65.0)
        allow["ok"] = False
        q2 = _rpc(self.sock_path, {"op": "list_all"})
        self.assertFalse(q2["ok"])
        self.assertEqual(calls["count"], 3)

    def test_sync_now_and_vault_hot_reload(self) -> None:
        def fake_sync(_bg: bool):
            save_vault(
                CredentialStore(
                    [
                        Credential(domain="github.com", username="alice", password="pw1"),
                        Credential(domain="gitlab.com", username="alice", password="pw2"),
                        Credential(domain="example.com", username="alice", password="pw3"),
                    ]
                )
            )
            return True, ""

        self._start_server(sync_runner=fake_sync)
        resp = _rpc(self.sock_path, {"op": "sync_now"})
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["password_count"], 3)
        self.assertGreater(resp["last_sync_ts"], 0)
        self.assertEqual(resp["last_error"], "")

        q = _rpc(self.sock_path, {"op": "query", "authority": "gitlab.com"})
        self.assertTrue(q["ok"])
        self.assertEqual(len(q["credentials"]), 1)

    def test_idle_lock_clears_memory_and_reloads_on_demand(self) -> None:
        clock = _FakeClock()
        _server, state = self._start_server(
            config=DaemonConfig(idle_lock_minutes=5, auto_sync_minutes=0),
            clock=clock,
        )
        self.assertIsNotNone(state._store)
        clock.advance(301.0)
        self.assertTrue(state.check_idle_lock())
        self.assertIsNone(state._store)
        self.assertIsNone(state._passkeys)

        # Status still reports integer counts without re-decrypting vault into RAM.
        st = _rpc(self.sock_path, {"op": "status"})
        self.assertTrue(st["ok"])
        self.assertEqual(st["password_count"], 2)
        self.assertIsNone(state._store)

        # Query transparently reloads vault on demand.
        q = _rpc(self.sock_path, {"op": "query", "authority": "github.com"})
        self.assertTrue(q["ok"])
        self.assertEqual(len(q["credentials"]), 1)
        self.assertIsNotNone(state._store)

    def test_malformed_requests_rejected(self) -> None:
        self._start_server()
        self.assertFalse(_rpc(self.sock_path, b"{not valid json\n")["ok"])
        self.assertFalse(_rpc(self.sock_path, b"[1, 2, 3]\n")["ok"])
        self.assertFalse(_rpc(self.sock_path, {"op": "nonexistent"})["ok"])
        self.assertFalse(_rpc(self.sock_path, {})["ok"])
        oversized = b'{"op":"query","authority":"' + (b"a" * (MAX_REQUEST_BYTES + 10)) + b'"}\n'
        resp = _rpc(self.sock_path, oversized)
        self.assertFalse(resp["ok"])
        self.assertIn("too large", resp["error"])

    def test_login_state_machine_and_logout(self) -> None:
        self._start_server()

        # Start from logged-out state.
        out = _rpc(self.sock_path, {"op": "logout"})
        self.assertTrue(out["ok"])
        self.assertFalse(out["logged_in"])
        self.assertEqual(out["password_count"], 0)
        self.assertFalse(paths.session_file().exists())
        self.assertFalse(paths.vault_file().exists())
        self.assertTrue(paths.vault_file().with_suffix(".old.enc").exists())

        # Mock GSA / Anisette / iCloud / Octagon for full 2FA + passcode login state machine.
        fake_gsa = mock.MagicMock()
        fake_gsa.last_session_key = b"\x01" * 32
        fake_gsa.authenticate.side_effect = [
            # Step 1: login_start -> triggers 2FA
            ({"Status": {"au": "trustedDeviceSecondaryAuth"}}, {"adsid": "DSID1", "GsIdmsToken": "IDMS1"}),
            # Step 2: login_2fa -> re-auth succeeds with PET
            ({"Status": {}}, {"adsid": "DSID1", "DsPrsId": "123", "t": {"com.apple.gs.idms.pet": {"token": "PET1"}}}),
            # Step 3: login_passcode -> fresh PET
            ({"Status": {}}, {"adsid": "DSID1", "DsPrsId": "123", "t": {"com.apple.gs.idms.pet": {"token": "PET2"}}}),
        ]

        fake_anisette = mock.MagicMock()
        fake_anisette.client_info = "<MacBookPro> <macOS> <com.apple.AuthKit/1>"
        fake_anisette.headers.return_value = {"X-Apple-I-MD": "a", "X-Apple-I-MD-M": "b"}

        fake_octagon = mock.MagicMock()
        fake_octagon.list_recoverable_bottles.return_value = [
            {"id": "B1", "meta": {"serial": "SER123", "ClientMetadata": {"device_model": "iPhone 16"}}}
        ]

        def fake_sync_and_decrypt():
            save_vault(CredentialStore([Credential(domain="apple.com", username="bob", password="secret")]))
            return 1

        fake_octagon.sync_and_decrypt.side_effect = fake_sync_and_decrypt

        with (
            mock.patch("icp.daemon.Anisette", return_value=fake_anisette),
            mock.patch("icp.daemon.GSAClient", return_value=fake_gsa),
            mock.patch("icp.daemon.icloud.login_mobileme", return_value=("123", "MME_TOK", {"tokens": {}}, {})),
            mock.patch(
                "icp.daemon._refresh_webservices_record",
                side_effect=lambda s, d, a: (s.__setitem__("webservices", {"keychainsync": "https://escrow.example"}), 1)[1],
            ),
            mock.patch("icp.daemon.octagon.is_joined", return_value=False),
            mock.patch("icp.daemon.octagon.ensure_peer_identity"),
            mock.patch("icp.daemon.octagon.OctagonClient", return_value=fake_octagon),
        ):
            r1 = _rpc(self.sock_path, {"op": "login_start", "apple_id": "bob@example.com", "password": "pw"})
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["state"], "needs_2fa")
            self.assertEqual(r1["factor"], "trusted")
            fake_gsa.trigger_trusted_factor.assert_called_once()

            r2 = _rpc(self.sock_path, {"op": "login_2fa", "code": "123456"})
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["state"], "needs_passcode")
            self.assertEqual(len(r2["bottles"]), 1)
            self.assertIn("iPhone 16", r2["bottles"][0]["label"])

            # Without confirm_irreversible=True, must NOT spend an escrow attempt.
            r3_no = _rpc(self.sock_path, {"op": "login_passcode", "passcode": "000000"})
            self.assertFalse(r3_no["ok"])
            fake_octagon.join_via_escrow.assert_not_called()

            # With confirm_irreversible=True -> joins and syncs!
            r3 = _rpc(
                self.sock_path,
                {
                    "op": "login_passcode",
                    "passcode": "000000",
                    "bottle_index": 0,
                    "confirm_irreversible": True,
                },
            )
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["state"], "done")
            self.assertEqual(r3["password_count"], 1)
            fake_octagon.join_via_escrow.assert_called_once()

    def test_list_vault_totp_codes_and_lock_now(self):
        # Write a vault with web cred (with notes/group/totp) + Wi-Fi password, plus passkeys.enc
        creds = [
            Credential(
                domain="github.com",
                username="alice",
                password="s3cret-password",
                title="GitHub",
                notes="work account",
                mdat=1700000000.0,
                last_used=1700000100.0,
                totp="otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&period=30",
                group="Engineering",
            ),
            Credential(
                domain="AirPort",
                username="HomeWiFi-5G",
                password="wifi-pass-123",
                title="HomeWiFi-5G",
                notes="router",
                mdat=1700000200.0,
            ),
        ]
        save_vault(CredentialStore(creds))
        box = nacl.secret.SecretBox(session._master_key(create=True))
        pk_payload = {
            "passkeys": [
                {
                    "credentialId": "cred123",
                    "rpId": "apple.com",
                    "userName": "alice@icloud.com",
                    "displayName": "Alice",
                    "privateKeyX963": "SUPER_SECRET_PRIVATE_KEY",
                    "mdat": 1700000300.0,
                    "group": "",
                }
            ]
        }
        paths.passkeys_file().write_bytes(box.encrypt(json.dumps(pk_payload).encode("utf-8")))

        self._start_server()
        st = _rpc(self.sock_path, {"op": "status"})
        self.assertTrue(st["ok"])
        self.assertEqual(st["password_count"], 1)
        self.assertEqual(st["totp_count"], 1)
        self.assertEqual(st["wifi_count"], 1)
        self.assertEqual(st["passkey_count"], 1)
        self.assertFalse(st["locked"])

        vault = _rpc(self.sock_path, {"op": "list_vault"})
        self.assertTrue(vault["ok"])
        self.assertEqual(len(vault["credentials"]), 1)
        self.assertEqual(vault["credentials"][0]["notes"], "work account")
        self.assertEqual(vault["credentials"][0]["group"], "Engineering")
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(vault))
        self.assertEqual(len(vault["wifi"]), 1)
        self.assertEqual(vault["wifi"][0]["ssid"], "HomeWiFi-5G")
        self.assertEqual(len(vault["passkeys"]), 1)
        self.assertEqual(vault["passkeys"][0]["rp_id"], "apple.com")
        self.assertNotIn("SUPER_SECRET_PRIVATE_KEY", json.dumps(vault))

        codes = _rpc(self.sock_path, {"op": "totp_codes"})
        self.assertTrue(codes["ok"])
        self.assertEqual(len(codes["codes"]), 1)
        self.assertEqual(len(codes["codes"][0]["verification_code"]), 6)
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(codes))
        self.assertNotIn("s3cret-password", json.dumps(codes))

        locked = _rpc(self.sock_path, {"op": "lock_now"})
        self.assertTrue(locked["ok"])
        self.assertTrue(locked["locked"])


if __name__ == "__main__":
    unittest.main()
