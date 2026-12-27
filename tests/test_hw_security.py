"""Unit tests for hardware-backed master-key security (TPM 2.0, Apple SEP, keyctl, migration, daemon status)."""

from __future__ import annotations

import base64
import json
import os
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import nacl.secret
import nacl.utils

from icp import paths
from icp.auth import hw_security, session
from icp.daemon import KeychainDaemonState, OrionDaemonServer
from icp.hme import store as hme_store
from icp.hme.client import HmeAlias
from icp.vault import passkeys as pk_mod, store as vault_store
from icp.vault.host import Credential, CredentialStore


class _FakeTPM2Device:
    """Stateful wire-level TPM 2.0 emulator validating TCG command framing and sealing semantics."""

    def __init__(self, *, reject_ecc: bool = False):
        self.reject_ecc = reject_ecc
        self._internal_box = nacl.secret.SecretBox(nacl.utils.random(32))
        self._next_handle = 0x80000001
        self.active_handles: dict[int, dict] = {}
        self.flushed_handles: list[int] = []
        self.commands_seen: list[int] = []

    def _resp(self, tag: int, rc: int, body: bytes) -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), rc) + body

    def transact(self, cmd: bytes) -> bytes:
        tag, size, cc = struct.unpack_from(">HII", cmd, 0)
        assert size == len(cmd), f"size mismatch: header={size} actual={len(cmd)}"
        self.commands_seen.append(cc)
        body = cmd[10:]

        if cc == hw_security.TPM_CC_CREATE_PRIMARY:
            assert tag == hw_security.TPM_ST_SESSIONS
            (primary_handle,) = struct.unpack_from(">I", body, 0)
            assert primary_handle == hw_security.TPM_RH_OWNER
            (auth_size,) = struct.unpack_from(">I", body, 4)
            off = 8 + auth_size
            # inSensitive (TPM2B_SENSITIVE_CREATE)
            (sens_len,) = struct.unpack_from(">H", body, off)
            off += 2 + sens_len
            # inPublic (TPM2B_PUBLIC)
            (pub_len,) = struct.unpack_from(">H", body, off)
            pub_bytes = body[off + 2 : off + 2 + pub_len]
            (alg_type,) = struct.unpack_from(">H", pub_bytes, 0)
            if self.reject_ecc and alg_type == hw_security.TPM_ALG_ECC:
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x000002C3, b"")
            handle = self._next_handle
            self._next_handle += 1
            self.active_handles[handle] = {"kind": "srk", "alg": alg_type}
            # Response: objectHandle (4B) + parameterSize (4B) + dummy params + empty auth
            resp_body = struct.pack(">II", handle, 0)
            return self._resp(hw_security.TPM_ST_SESSIONS, 0, resp_body)

        if cc == hw_security.TPM_CC_CREATE:
            assert tag == hw_security.TPM_ST_SESSIONS
            (parent_handle,) = struct.unpack_from(">I", body, 0)
            if parent_handle not in self.active_handles:
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x0000018B, b"")
            parent_alg = self.active_handles[parent_handle]["alg"]
            (auth_size,) = struct.unpack_from(">I", body, 4)
            off = 8 + auth_size
            # inSensitive: TPM2B_SENSITIVE_CREATE { TPM2B_AUTH userAuth, TPM2B_SENSITIVE_DATA data }
            (sens_len,) = struct.unpack_from(">H", body, off)
            sens = body[off + 2 : off + 2 + sens_len]
            (user_auth_len,) = struct.unpack_from(">H", sens, 0)
            data_off = 2 + user_auth_len
            (data_len,) = struct.unpack_from(">H", sens, data_off)
            secret = sens[data_off + 2 : data_off + 2 + data_len]
            off += 2 + sens_len
            (pub_len,) = struct.unpack_from(">H", body, off)
            in_pub = body[off + 2 : off + 2 + pub_len]
            (obj_type,) = struct.unpack_from(">H", in_pub, 0)
            assert obj_type == hw_security.TPM_ALG_KEYEDHASH

            # Seal secret under our TPM-internal key bound to parent_alg.
            sealed_priv = self._internal_box.encrypt(struct.pack(">H", parent_alg) + secret)
            out_pub = in_pub
            params = (
                struct.pack(">H", len(sealed_priv))
                + sealed_priv
                + struct.pack(">H", len(out_pub))
                + out_pub
            )
            resp_body = struct.pack(">I", len(params)) + params
            return self._resp(hw_security.TPM_ST_SESSIONS, 0, resp_body)

        if cc == hw_security.TPM_CC_LOAD:
            assert tag == hw_security.TPM_ST_SESSIONS
            (parent_handle,) = struct.unpack_from(">I", body, 0)
            if parent_handle not in self.active_handles:
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x0000018B, b"")
            parent_alg = self.active_handles[parent_handle]["alg"]
            (auth_size,) = struct.unpack_from(">I", body, 4)
            off = 8 + auth_size
            (priv_len,) = struct.unpack_from(">H", body, off)
            sealed_priv = body[off + 2 : off + 2 + priv_len]
            try:
                plain = self._internal_box.decrypt(sealed_priv)
            except Exception:
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x000001DF, b"")
            (sealed_alg,) = struct.unpack_from(">H", plain, 0)
            if sealed_alg != parent_alg:
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x000001DF, b"")
            handle = self._next_handle
            self._next_handle += 1
            self.active_handles[handle] = {"kind": "sealed", "secret": plain[2:]}
            resp_body = struct.pack(">II", handle, 0)
            return self._resp(hw_security.TPM_ST_SESSIONS, 0, resp_body)

        if cc == hw_security.TPM_CC_UNSEAL:
            assert tag == hw_security.TPM_ST_SESSIONS
            (item_handle,) = struct.unpack_from(">I", body, 0)
            entry = self.active_handles.get(item_handle)
            if not entry or entry.get("kind") != "sealed":
                return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0x0000018B, b"")
            secret = entry["secret"]
            params = struct.pack(">H", len(secret)) + secret
            resp_body = struct.pack(">I", len(params)) + params
            return self._resp(hw_security.TPM_ST_SESSIONS, 0, resp_body)

        if cc == hw_security.TPM_CC_FLUSH_CONTEXT:
            assert tag == hw_security.TPM_ST_NO_SESSIONS
            (flush_handle,) = struct.unpack_from(">I", body, 0)
            self.active_handles.pop(flush_handle, None)
            self.flushed_handles.append(flush_handle)
            return self._resp(hw_security.TPM_ST_NO_SESSIONS, 0, b"")

        raise AssertionError(f"unexpected TPM2 command code 0x{cc:08x}")


def _rpc(sock_path: Path, payload: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        s.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8").splitlines()[0])


class _IsolatedConfigTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg_home = self.root / "config"
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(self.cfg_home),
                "DBUS_SESSION_BUS_ADDRESS": "",
                "ICP_DISABLE_HW_SECURITY": "",
                "ICP_SEP_HELPER": "",
                "ICP_KEYCTL_USER_KEYRING": "",
            },
            clear=False,
        )
        self.env_patch.start()
        hw_security.reset_cached_backend()

    def tearDown(self) -> None:
        hw_security.reset_cached_backend()
        self.env_patch.stop()
        self._tmp.cleanup()


class TestTPM2Protocol(_IsolatedConfigTestCase):
    def test_raw_tpm2_ecc_srk_seal_unseal_roundtrip_and_handle_flushing(self) -> None:
        fake_tpm = _FakeTPM2Device()
        secret = os.urandom(32)

        client = hw_security.TPM2RawClient(transact=fake_tpm.transact)
        srk_type, out_priv, out_pub = client.seal(secret)
        self.assertEqual(srk_type, "ecc_p256")
        self.assertNotIn(secret, out_priv)
        self.assertEqual(fake_tpm.active_handles, {})  # SRK flushed

        recovered = client.unseal(srk_type, out_priv, out_pub)
        self.assertEqual(recovered, secret)
        self.assertEqual(fake_tpm.active_handles, {})  # both SRK and sealed object flushed
        self.assertEqual(
            fake_tpm.commands_seen,
            [
                hw_security.TPM_CC_CREATE_PRIMARY,
                hw_security.TPM_CC_CREATE,
                hw_security.TPM_CC_FLUSH_CONTEXT,
                hw_security.TPM_CC_CREATE_PRIMARY,
                hw_security.TPM_CC_LOAD,
                hw_security.TPM_CC_UNSEAL,
                hw_security.TPM_CC_FLUSH_CONTEXT,
                hw_security.TPM_CC_FLUSH_CONTEXT,
            ],
        )

    def test_raw_tpm2_falls_back_to_rsa2048_srk_when_ecc_unsupported(self) -> None:
        fake_tpm = _FakeTPM2Device(reject_ecc=True)
        secret = os.urandom(32)

        client = hw_security.TPM2RawClient(transact=fake_tpm.transact)
        srk_type, out_priv, out_pub = client.seal(secret)
        self.assertEqual(srk_type, "rsa2048")
        self.assertEqual(client.unseal(srk_type, out_priv, out_pub), secret)
        self.assertEqual(fake_tpm.active_handles, {})

    def test_tpm2_error_rc_and_truncated_responses_raise(self) -> None:
        err_resp = struct.pack(">HII", hw_security.TPM_ST_NO_SESSIONS, 10, 0x00000101)
        with self.assertRaises(hw_security.TPM2Error) as ctx:
            hw_security.parse_create_primary_resp(err_resp)
        self.assertEqual(ctx.exception.rc, 0x00000101)

        with self.assertRaises(hw_security.TPM2Error):
            hw_security.parse_unseal_resp(b"\x80\x02\x00")

    def test_tpm2_seal_to_file_raw_device_permissions_and_roundtrip(self) -> None:
        fake_tpm = _FakeTPM2Device()
        secret = os.urandom(32)
        orig_cls = hw_security.TPM2RawClient

        def fake_client_factory(dev_path=hw_security.TPM_RM_DEVICE, **kwargs):
            return orig_cls(dev_path, transact=fake_tpm.transact)

        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value="/dev/tpmrm0"),
            mock.patch.object(hw_security, "TPM2RawClient", side_effect=fake_client_factory),
        ):
            self.assertTrue(hw_security.tpm2_seal_to_file(secret))
            tpm_file = paths.tpm_key_file()
            self.assertTrue(tpm_file.exists())
            self.assertEqual(stat.S_IMODE(tpm_file.stat().st_mode), 0o600)
            env = json.loads(tpm_file.read_text(encoding="utf-8"))
            self.assertEqual(env["method"], "tpm2_raw")
            self.assertEqual(env["srk"], "ecc_p256")
            self.assertEqual(hw_security.tpm2_unseal_from_file(tpm_file), secret)

    def test_tpm2_tools_cli_path_roundtrip(self) -> None:
        box = nacl.secret.SecretBox(nacl.utils.random(32))
        secret = os.urandom(32)

        def fake_run(argv, *, input_bytes=None, timeout=5.0):
            exe = os.path.basename(argv[0])
            if exe == "tpm2_createprimary":
                ctx_path = argv[argv.index("-c") + 1]
                Path(ctx_path).write_bytes(b"SRK_CTX")
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if exe == "tpm2_create":
                pub_path = argv[argv.index("-u") + 1]
                priv_path = argv[argv.index("-r") + 1]
                Path(priv_path).write_bytes(box.encrypt(input_bytes))
                Path(pub_path).write_bytes(b"PUB_AREA")
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if exe == "tpm2_load":
                priv_path = argv[argv.index("-r") + 1]
                ctx_path = argv[argv.index("-c") + 1]
                Path(ctx_path).write_bytes(Path(priv_path).read_bytes())
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            if exe == "tpm2_unseal":
                ctx_path = argv[argv.index("-c") + 1]
                return subprocess.CompletedProcess(argv, 0, box.decrypt(Path(ctx_path).read_bytes()), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"unexpected")

        tools = {"tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal"}
        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value="/dev/tpmrm0"),
            mock.patch.object(hw_security, "_tpm2_raw_seal", return_value=None),
            mock.patch.object(hw_security, "_systemd_creds_seal", return_value=None),
            mock.patch("shutil.which", side_effect=lambda n: f"/usr/bin/{n}" if n in tools else None),
            mock.patch.object(hw_security, "_run_cmd", side_effect=fake_run),
        ):
            self.assertTrue(hw_security.tpm2_seal_to_file(secret))
            env = json.loads(paths.tpm_key_file().read_text(encoding="utf-8"))
            self.assertEqual(env["method"], "tpm2_tools")
            self.assertEqual(hw_security.tpm2_unseal_from_file(), secret)

    def test_tpm2_systemd_creds_path_always_passes_no_ask_password(self) -> None:
        box = nacl.secret.SecretBox(nacl.utils.random(32))
        secret = os.urandom(32)
        seen_cmds: list[list[str]] = []

        def fake_run(argv, *, input_bytes=None, timeout=5.0):
            seen_cmds.append(list(argv))
            assert "--no-ask-password" in argv
            if "encrypt" in argv:
                return subprocess.CompletedProcess(argv, 0, box.encrypt(input_bytes), b"")
            if "decrypt" in argv:
                return subprocess.CompletedProcess(argv, 0, box.decrypt(input_bytes), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"unexpected")

        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value=None),
            mock.patch.object(hw_security, "is_tpm_available", return_value=True),
            mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/systemd-creds" if name == "systemd-creds" else None),
            mock.patch.object(hw_security, "_run_cmd", side_effect=fake_run),
        ):
            self.assertTrue(hw_security.tpm2_seal_to_file(secret))
            self.assertEqual(hw_security.tpm2_unseal_from_file(), secret)
            self.assertTrue(any("encrypt" in c and "--with-key=tpm2" in c for c in seen_cmds))
            self.assertTrue(any("decrypt" in c for c in seen_cmds))


class TestAppleSEP(_IsolatedConfigTestCase):
    def test_sep_detection_from_mocked_device_tree_and_nodes(self) -> None:
        dt_dir = self.root / "dt"
        soc_dir = dt_dir / "soc"
        soc_dir.mkdir(parents=True)
        compat = dt_dir / "compatible"
        compat.write_bytes(b"apple,j314s\x00apple,t6000\x00apple,arm-platform\x00")
        sep_node = soc_dir / "sep@240800000"
        sep_node.mkdir()

        with (
            mock.patch.object(hw_security, "DT_COMPATIBLE_PATH", str(compat)),
            mock.patch.object(hw_security, "SEP_DT_GLOBS", (str(soc_dir / "sep*"),)),
            mock.patch.object(hw_security, "SEP_DEV_GLOBS", ()),
            mock.patch.object(hw_security, "SEP_DRIVER_GLOBS", ()),
        ):
            self.assertTrue(hw_security.is_sep_available())

        # Non-Apple platform must return False even if a sep node exists.
        compat.write_bytes(b"raspberrypi,5-model-b\x00brcm,bcm2712\x00")
        with (
            mock.patch.object(hw_security, "DT_COMPATIBLE_PATH", str(compat)),
            mock.patch.object(hw_security, "SEP_DT_GLOBS", (str(soc_dir / "sep*"),)),
            mock.patch.object(hw_security, "SEP_DEV_GLOBS", ()),
            mock.patch.object(hw_security, "SEP_DRIVER_GLOBS", ()),
        ):
            self.assertFalse(hw_security.is_sep_available())

        # Apple platform with no SEP node/dev/driver returns False.
        compat.write_bytes(b"apple,t8103\x00")
        with (
            mock.patch.object(hw_security, "DT_COMPATIBLE_PATH", str(compat)),
            mock.patch.object(hw_security, "SEP_DT_GLOBS", (str(self.root / "none/sep*"),)),
            mock.patch.object(hw_security, "SEP_DEV_GLOBS", ()),
            mock.patch.object(hw_security, "SEP_DRIVER_GLOBS", ()),
        ):
            self.assertFalse(hw_security.is_sep_available())

    def test_sep_helper_seal_unseal_roundtrip_and_0600_mode(self) -> None:
        # Write a tiny executable mock SEP sealing helper that XOR-wraps with a fixed SEP key.
        helper = self.root / "mock-apple-sep-tool"
        helper.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "data = sys.stdin.buffer.read()\n"
            "mask = b'SEP_HW_KEY_MASK_' * 4\n"
            "op = sys.argv[1]\n"
            "if op == 'seal':\n"
            "    out = b'SEPB' + bytes(a ^ b for a, b in zip(data, mask))\n"
            "    sys.stdout.buffer.write(out)\n"
            "elif op == 'unseal' and data.startswith(b'SEPB'):\n"
            "    body = data[4:]\n"
            "    out = bytes(a ^ b for a, b in zip(body, mask))\n"
            "    sys.stdout.buffer.write(out)\n"
            "else:\n"
            "    sys.exit(1)\n",
            encoding="utf-8",
        )
        helper.chmod(0o700)

        with (
            mock.patch.dict(os.environ, {"ICP_SEP_HELPER": str(helper)}),
            mock.patch.object(hw_security, "is_sep_available", return_value=True),
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "accessible_tpm_device", return_value=None),
        ):
            session.save({"username": "apple-silicon@example.com"})
            sep_file = paths.sep_key_file()
            self.assertTrue(sep_file.exists())
            self.assertEqual(stat.S_IMODE(sep_file.stat().st_mode), 0o600)
            self.assertFalse(paths.fallback_key_file().exists())

            info = hw_security.get_security_info()
            self.assertEqual(info.backend, "apple_sep")
            self.assertTrue(info.hardware_backed)
            self.assertTrue(info.sep_available)
            self.assertIn("Apple SEP", info.detail)

            loaded = session.load()
            self.assertEqual(loaded["username"], "apple-silicon@example.com")

    def test_kernel_trusted_key_rejects_public_blob_echo_and_accepts_distinct_key(self) -> None:
        source_file = self.root / "trusted_source"
        source_file.write_text("sep\n", encoding="utf-8")

        # Case 1: mainline kernel echoes public sealed blob hex -> must be rejected (no fake crypto).
        public_blob_hex = "aa" * 64

        def fake_mainline_keyctl(argv, *, input_bytes=None, timeout=5.0):
            if argv[1] == "add":
                return subprocess.CompletedProcess(argv, 0, b"12345\n", b"")
            if argv[1] == "pipe":
                return subprocess.CompletedProcess(argv, 0, public_blob_hex.encode(), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with (
            mock.patch.object(hw_security, "KERNEL_TRUSTED_SOURCE_PATH", str(source_file)),
            mock.patch("shutil.which", return_value="/usr/bin/keyctl"),
            mock.patch.object(hw_security, "_run_cmd", side_effect=fake_mainline_keyctl),
        ):
            self.assertIsNone(hw_security._kernel_trusted_seal("sep"))

        # Case 2: driver returns sealed blob on create, and distinct 32-byte key on load/unseal.
        derived_key = os.urandom(32)
        state = {"loaded": False}

        def fake_driver_keyctl(argv, *, input_bytes=None, timeout=5.0):
            if argv[1] == "add" and argv[4].startswith("new "):
                state["loaded"] = False
                return subprocess.CompletedProcess(argv, 0, b"555\n", b"")
            if argv[1] == "add" and argv[4].startswith("load "):
                state["loaded"] = True
                return subprocess.CompletedProcess(argv, 0, b"556\n", b"")
            if argv[1] == "pipe" and argv[2] == "555":
                return subprocess.CompletedProcess(argv, 0, public_blob_hex.encode(), b"")
            if argv[1] == "pipe" and argv[2] == "556" and state["loaded"]:
                return subprocess.CompletedProcess(argv, 0, derived_key, b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with (
            mock.patch.object(hw_security, "KERNEL_TRUSTED_SOURCE_PATH", str(source_file)),
            mock.patch("shutil.which", return_value="/usr/bin/keyctl"),
            mock.patch.object(hw_security, "_run_cmd", side_effect=fake_driver_keyctl),
        ):
            res = hw_security._kernel_trusted_seal("sep")
            self.assertIsNotNone(res)
            key, env = res
            self.assertEqual(key, derived_key)
            self.assertEqual(hw_security._kernel_trusted_unseal(env), derived_key)


class TestFallbackChainPriority(_IsolatedConfigTestCase):
    """Verify strict fallback chain priority: TPM2 -> Apple SEP -> Secret Service -> keyctl -> 0600 keyfile."""

    def test_priority_order_all_five_tiers(self) -> None:
        ss_store: dict[str, bytes] = {}
        kc_store: dict[str, bytes] = {}

        def fake_ss(*, create: bool) -> bytes | None:
            if "key" in ss_store:
                return ss_store["key"]
            if create:
                ss_store["key"] = os.urandom(32)
                return ss_store["key"]
            return None

        def fake_kc_load() -> bytes | None:
            return kc_store.get("key")

        def fake_kc_store(k: bytes) -> bool:
            kc_store["key"] = k
            return True

        fake_tpm = _FakeTPM2Device()
        orig_cls = hw_security.TPM2RawClient
        sep_box = nacl.secret.SecretBox(nacl.utils.random(32))

        def fake_sep_seal(k: bytes) -> dict:
            return {"version": 1, "method": "sep_tool", "blob_b64": base64.b64encode(sep_box.encrypt(k)).decode()}

        def fake_sep_unseal(env: dict) -> bytes:
            return sep_box.decrypt(base64.b64decode(env["blob_b64"]))

        # Tier 1: TPM2 wins over SEP, Secret Service, keyctl, and keyfile.
        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value="/dev/tpmrm0"),
            mock.patch.object(hw_security, "is_tpm_available", return_value=True),
            mock.patch.object(
                hw_security,
                "TPM2RawClient",
                side_effect=lambda dev=hw_security.TPM_RM_DEVICE, **kw: orig_cls(
                    dev, transact=fake_tpm.transact
                ),
            ),
            mock.patch.object(hw_security, "is_sep_available", return_value=True),
            mock.patch.object(hw_security, "_sep_tool_seal", side_effect=fake_sep_seal),
            mock.patch.object(hw_security, "_sep_tool_unseal", side_effect=fake_sep_unseal),
            mock.patch.object(hw_security, "keyctl_load_user_key", side_effect=fake_kc_load),
            mock.patch.object(hw_security, "keyctl_store_user_key", side_effect=fake_kc_store),
        ):
            k1, b1 = hw_security.resolve_master_key(
                create=True, secret_service_fn=fake_ss, allow_volatile_keyctl=True
            )
            self.assertEqual(b1, "tpm2")
            self.assertEqual(len(k1), 32)
            self.assertTrue(hw_security.get_security_info().hardware_backed)

        # Reset dir for Tier 2: Apple SEP wins over Secret Service, keyctl, and keyfile.
        paths.tpm_key_file().unlink()
        hw_security.reset_cached_backend()
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=True),
            mock.patch.object(hw_security, "_sep_tool_seal", side_effect=fake_sep_seal),
            mock.patch.object(hw_security, "_sep_tool_unseal", side_effect=fake_sep_unseal),
            mock.patch.object(hw_security, "keyctl_load_user_key", side_effect=fake_kc_load),
            mock.patch.object(hw_security, "keyctl_store_user_key", side_effect=fake_kc_store),
        ):
            k2, b2 = hw_security.resolve_master_key(
                create=True, secret_service_fn=fake_ss, allow_volatile_keyctl=True
            )
            self.assertEqual(b2, "apple_sep")
            self.assertEqual(len(k2), 32)
            self.assertTrue(hw_security.get_security_info().hardware_backed)

        # Reset dir for Tier 3: Secret Service wins over keyctl and keyfile.
        paths.sep_key_file().unlink()
        hw_security.reset_cached_backend()
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=False),
            mock.patch.object(hw_security, "keyctl_load_user_key", side_effect=fake_kc_load),
            mock.patch.object(hw_security, "keyctl_store_user_key", side_effect=fake_kc_store),
        ):
            k3, b3 = hw_security.resolve_master_key(
                create=True, secret_service_fn=fake_ss, allow_volatile_keyctl=True
            )
            self.assertEqual(b3, "secret_service")
            self.assertEqual(len(k3), 32)
            self.assertFalse(hw_security.get_security_info().hardware_backed)

        # Reset for Tier 4: keyctl wins over 0600 keyfile.
        ss_store.clear()
        hw_security.reset_cached_backend()
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=False),
            mock.patch.object(hw_security, "keyctl_load_user_key", side_effect=fake_kc_load),
            mock.patch.object(hw_security, "keyctl_store_user_key", side_effect=fake_kc_store),
        ):
            k4, b4 = hw_security.resolve_master_key(
                create=True, secret_service_fn=lambda *, create: None, allow_volatile_keyctl=True
            )
            self.assertEqual(b4, "keyctl")
            self.assertEqual(len(k4), 32)
            self.assertFalse(paths.fallback_key_file().exists())
            self.assertEqual(hw_security.get_security_info().backend, "keyctl")

        # Reset for Tier 5: 0600 keyfile fallback when all higher tiers unavailable.
        kc_store.clear()
        hw_security.reset_cached_backend()
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=False),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
            mock.patch.object(hw_security, "keyctl_store_user_key", return_value=False),
        ):
            k5, b5 = hw_security.resolve_master_key(
                create=True, secret_service_fn=lambda *, create: None, allow_volatile_keyctl=True
            )
            self.assertEqual(b5, "keyfile")
            self.assertEqual(len(k5), 32)
            kf = paths.fallback_key_file()
            self.assertTrue(kf.exists())
            self.assertEqual(stat.S_IMODE(kf.stat().st_mode), 0o600)
            self.assertEqual(hw_security.get_security_info().backend, "keyfile")

    def test_keyctl_store_uses_padd_stdin_never_argv(self) -> None:
        secret = os.urandom(32)
        stored: dict[str, bytes] = {}

        def fake_run(argv, *, input_bytes=None, timeout=2.0):
            # Secret material must never appear in argv.
            joined = " ".join(argv)
            self.assertNotIn(base64.b64encode(secret).decode(), joined)
            if argv[1] == "padd":
                stored[argv[3]] = input_bytes or b""
                return subprocess.CompletedProcess(argv, 0, b"777\n", b"")
            if argv[1] == "search":
                if argv[4] in stored:
                    return subprocess.CompletedProcess(argv, 0, b"777\n", b"")
                return subprocess.CompletedProcess(argv, 1, b"", b"Required key not available")
            if argv[1] == "pipe":
                val = next(iter(stored.values()), b"")
                return subprocess.CompletedProcess(argv, 0, val, b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with (
            mock.patch("shutil.which", return_value="/usr/bin/keyctl"),
            mock.patch.object(hw_security, "_run_cmd", side_effect=fake_run),
        ):
            self.assertTrue(hw_security.keyctl_store_user_key(secret))
            self.assertEqual(hw_security.keyctl_load_user_key(), secret)


class TestZeroOrphanMigration(_IsolatedConfigTestCase):
    def _populate_legacy_vault(self) -> bytes:
        """Create session.enc, vault.enc, passkeys.enc, and aliases.enc under a 0600 keyfile."""
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch("icp.auth.session._key_from_secret_service", return_value=None),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            session.save({"username": "alice@example.com", "token": "legacy-tok"})
            vault_store.save_vault(
                CredentialStore([Credential("github.com", "alice", "s3cr3t", "GitHub")])
            )
            hme_store.save_aliases(
                [HmeAlias("a1", "alias@icloud.com", "Shop", "", "me@icloud.com", True, "shop.test", 1.0)]
            )
            box = nacl.secret.SecretBox(session._master_key(create=False))
            paths.passkeys_file().write_bytes(
                box.encrypt(json.dumps({"passkeys": [{"rp_id": "github.com"}]}).encode("utf-8"))
            )
            paths.passkeys_file().chmod(0o600)
            self.assertTrue(paths.fallback_key_file().exists())
            return session._master_key(create=False)

    def test_existing_vault_keeps_decrypting_and_upgrades_to_tpm2_without_reencrypt(self) -> None:
        legacy_key = self._populate_legacy_vault()
        fake_tpm = _FakeTPM2Device()
        orig_cls = hw_security.TPM2RawClient

        def fake_client(dev=hw_security.TPM_RM_DEVICE, **kw):
            return orig_cls(dev, transact=fake_tpm.transact)

        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value="/dev/tpmrm0"),
            mock.patch.object(hw_security, "is_tpm_available", return_value=True),
            mock.patch.object(hw_security, "TPM2RawClient", side_effect=fake_client),
            mock.patch("icp.auth.session._key_from_secret_service", return_value=None),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            # 1. Before upgrade: existing vault MUST keep decrypting cleanly without orphaning!
            self.assertEqual(session.load()["username"], "alice@example.com")
            self.assertEqual(len(vault_store.load_vault(strict=True)), 1)
            self.assertEqual(len(hme_store.load_aliases(strict=True)), 1)
            self.assertTrue(paths.fallback_key_file().exists())

            # 2. Explicit upgrade seals the EXACT same 32-byte key into TPM2 and wipes master.key.
            upgraded, info = session.upgrade_to_hardware_key()
            self.assertTrue(upgraded)
            self.assertEqual(info.backend, "tpm2")
            self.assertTrue(info.hardware_backed)
            self.assertTrue(paths.tpm_key_file().exists())
            self.assertEqual(stat.S_IMODE(paths.tpm_key_file().stat().st_mode), 0o600)
            self.assertFalse(paths.fallback_key_file().exists())

            # 3. Unsealed key matches legacy key; all 4 vault files still decrypt seamlessly!
            self.assertEqual(session._master_key(create=False), legacy_key)
            self.assertEqual(session.load()["token"], "legacy-tok")
            self.assertEqual(vault_store.load_vault(strict=True).match("github.com")[0].password, "s3cr3t")
            self.assertEqual(hme_store.load_aliases(strict=True)[0].address, "alias@icloud.com")
            box = nacl.secret.SecretBox(session._master_key(create=False))
            pk_data = json.loads(box.decrypt(paths.passkeys_file().read_bytes()).decode("utf-8"))
            self.assertEqual(pk_data["passkeys"][0]["rp_id"], "github.com")

            # 4. Calling upgrade again is a clean idempotent no-op.
            upgraded_again, info2 = session.upgrade_to_hardware_key()
            self.assertTrue(upgraded_again)
            self.assertEqual(info2.backend, "tpm2")

    def test_failed_upgrade_preserves_existing_keyfile_and_vault(self) -> None:
        self._populate_legacy_vault()
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch("icp.auth.session._key_from_secret_service", return_value=None),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            upgraded, info = session.upgrade_to_hardware_key()
            self.assertFalse(upgraded)
            self.assertEqual(info.backend, "keyfile")
            self.assertTrue(paths.fallback_key_file().exists())
            self.assertEqual(session.load()["username"], "alice@example.com")

    def test_corrupt_or_unavailable_tpm2_blob_raises_session_error_never_regenerates(self) -> None:
        self._populate_legacy_vault()
        # Create a sealed TPM2 file that cannot be unsealed (device inaccessible).
        paths.tpm_key_file().write_text(
            json.dumps({"version": 1, "method": "tpm2_raw", "srk": "ecc_p256", "private_b64": "AA==", "public_b64": "AA=="}),
            encoding="utf-8",
        )
        paths.tpm_key_file().chmod(0o600)

        with mock.patch.object(hw_security, "accessible_tpm_device", return_value=None):
            with self.assertRaises(session.SessionError):
                session._master_key(create=True)


class TestDaemonStatusSecurityFields(_IsolatedConfigTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.run_dir = self.root / "run"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.sock_path = self.run_dir / "icp-orion.sock"
        self.servers: list[tuple[OrionDaemonServer, threading.Thread, KeychainDaemonState]] = []

    def tearDown(self) -> None:
        for server, thread, state in self.servers:
            state.stop_background_tasks()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
        super().tearDown()

    def _start_daemon(self) -> None:
        state = KeychainDaemonState()
        server = OrionDaemonServer(self.sock_path, state)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.servers.append((server, thread, state))

    def test_daemon_status_reports_all_five_security_fields_for_keyfile_and_tpm2(self) -> None:
        # Start with keyfile fallback.
        with (
            mock.patch.object(hw_security, "tpm2_seal_to_file", return_value=False),
            mock.patch.object(hw_security, "sep_seal_to_file", return_value=False),
            mock.patch("icp.auth.session._key_from_secret_service", return_value=None),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            session.save({"username": "alice@example.com", "octagon": {"joined": True}})

        self._start_daemon()

        with (
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=False),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            resp = _rpc(self.sock_path, {"op": "status"})
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["security_backend"], "keyfile")
            self.assertFalse(resp["hardware_backed"])
            self.assertFalse(resp["tpm_available"])
            self.assertFalse(resp["sep_available"])
            self.assertEqual(resp["security_detail"], "Local 0600 keyfile")

        # Upgrade to TPM 2.0 (mocked) and verify status RPC reflects hardware-backed TPM 2.0.
        fake_tpm = _FakeTPM2Device()
        orig_cls = hw_security.TPM2RawClient
        with (
            mock.patch.object(hw_security, "accessible_tpm_device", return_value="/dev/tpmrm0"),
            mock.patch.object(hw_security, "is_tpm_available", return_value=True),
            mock.patch.object(hw_security, "is_sep_available", return_value=False),
            mock.patch.object(
                hw_security,
                "TPM2RawClient",
                side_effect=lambda dev=hw_security.TPM_RM_DEVICE, **kw: orig_cls(
                    dev, transact=fake_tpm.transact
                ),
            ),
            mock.patch("icp.auth.session._key_from_secret_service", return_value=None),
            mock.patch.object(hw_security, "keyctl_load_user_key", return_value=None),
        ):
            ok, _info = session.upgrade_to_hardware_key()
            self.assertTrue(ok)
            resp2 = _rpc(self.sock_path, {"op": "status"})
            self.assertTrue(resp2["ok"])
            self.assertEqual(resp2["security_backend"], "tpm2")
            self.assertTrue(resp2["hardware_backed"])
            self.assertTrue(resp2["tpm_available"])
            self.assertFalse(resp2["sep_available"])
            self.assertEqual(resp2["security_detail"], "TPM 2.0 sealed master key")

    def test_daemon_status_reports_apple_sep_fields(self) -> None:
        paths.sep_key_file().write_text(
            json.dumps({"version": 1, "method": "sep_tool", "blob_b64": "AA=="}),
            encoding="utf-8",
        )
        paths.sep_key_file().chmod(0o600)
        self._start_daemon()
        with (
            mock.patch.object(hw_security, "is_tpm_available", return_value=False),
            mock.patch.object(hw_security, "is_sep_available", return_value=True),
        ):
            resp = _rpc(self.sock_path, {"op": "status"})
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["security_backend"], "apple_sep")
            self.assertTrue(resp["hardware_backed"])
            self.assertFalse(resp["tpm_available"])
            self.assertTrue(resp["sep_available"])
            self.assertEqual(resp["security_detail"], "Apple SEP hardware key")


if __name__ == "__main__":
    unittest.main()
