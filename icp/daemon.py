"""Persistent Unix domain socket daemon for tight native Orion browser integration.

Security model:
- Listens on $XDG_RUNTIME_DIR/icp-orion.sock (fallback /tmp/icp-orion-<uid>.sock), mode 0600.
- Verifies every connecting peer's UID via SO_PEERCRED before reading any request bytes.
- Keeps decrypted vault.enc (and passkeys.enc if present) solely in daemon memory and
  automatically clears decrypted memory after an idle timeout.
- Never transmits raw TOTP secrets over the socket; live TOTP codes are generated on-the-fly.
- Strictly read-only against iCloud CloudKit; never logs passwords, TOTP secrets, private keys,
  passcodes, 2FA codes, or session tokens.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import fcntl
import getpass
import json
import logging
import os
import pwd
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

import nacl.exceptions
import nacl.secret

from . import paths, ratelimit, totp as totp_codes
from .auth import grandslam as auth, icloud, session
from .auth.anisette import Anisette, AnisetteError
from .auth.device import Device
from .auth.gsa import GSAClient, GSAError
from .auth.hw_security import get_security_info
from .auth.session import SessionError, _master_key
from .octagon import client as octagon
from .octagon.client import OctagonError
from .transport.cloudkit import CloudKitError
from .vault.host import Credential, CredentialStore, _is_credential, is_wifi_password
from .vault.passkeys import (
    PasskeyStore,
    b64url_decode,
    load_passkeys,
    normalize_rp_id,
    save_passkeys,
)
from .vault.store import load_vault, save_vault

logger = logging.getLogger("icp.daemon")

DEFAULT_ANISETTE_URL = "http://127.0.0.1:6970"
DEFAULT_AUTO_SYNC_MINUTES = 15
DEFAULT_IDLE_LOCK_MINUTES = 30
DEFAULT_AUTH_GRACE_SECONDS = 300
MAX_REQUEST_BYTES = 64 * 1024
CLIENT_IO_TIMEOUT_SECONDS = 10.0
LOGIN_TTL_SECONDS = 300.0

_SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
_UCRED_STRUCT = struct.Struct("iII")  # Linux struct ucred { pid_t pid; uid_t uid; gid_t gid; }


def get_peer_cred(conn: socket.socket) -> tuple[int, int, int]:
    """Return (pid, uid, gid) for a connected AF_UNIX peer via SO_PEERCRED."""
    raw = conn.getsockopt(socket.SOL_SOCKET, _SO_PEERCRED, _UCRED_STRUCT.size)
    return _UCRED_STRUCT.unpack(raw)


def _normalize_url(domain: str) -> str:
    d = (domain or "").strip()
    if not d:
        return ""
    if "://" not in d:
        d = "https://" + d
    return d.rstrip("/")


def _write_private_json(path: Path, payload: dict) -> None:
    """Atomically persist JSON with strict 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    data = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _stat_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _load_encrypted_passkeys() -> list[dict]:
    """Decrypt passkeys.enc if present using the ICP master key. Returns [] if absent."""
    f = paths.passkeys_file()
    if not f.exists():
        return []
    try:
        box = nacl.secret.SecretBox(_master_key(create=False))
        raw = json.loads(box.decrypt(f.read_bytes()).decode("utf-8"))
    except (OSError, ValueError, nacl.exceptions.CryptoError, SessionError):
        logger.warning("could not decrypt %s", f.name)
        return []
    if isinstance(raw, dict) and isinstance(raw.get("passkeys"), list):
        return [p for p in raw["passkeys"] if isinstance(p, dict)]
    if isinstance(raw, list):
        return [p for p in raw if isinstance(p, dict)]
    return []


def _credential_wire(cred: Credential) -> dict:
    """Serialize a credential with live TOTP code (never transmitting raw TOTP secret)."""
    totp_info = totp_codes.generate(cred.totp) if cred.totp else {}
    return {
        "url": _normalize_url(cred.domain),
        "domain": cred.domain,
        "username": cred.username or "",
        "password": cred.password or "",
        "title": cred.title or "",
        "notes": cred.notes or "",
        "mdat": float(cred.mdat or 0.0),
        "last_used": float(cred.last_used or 0.0),
        "group": cred.group or "",
        "record_uuid": cred.record_uuid or "",
        "etag": cred.etag or "",
        "verification_code": totp_info.get("code", ""),
        "totp_expires": int(totp_info.get("expires", 0)) if totp_info else 0,
        "totp_period": int(totp_info.get("period", 0)) if totp_info else 0,
        "has_totp": bool(cred.totp),
    }


def _wifi_wire(cred: Credential) -> dict:
    """Serialize a Wi-Fi password entry."""
    ssid = (cred.username or cred.title or "").strip()
    return {
        "ssid": ssid,
        "title": (cred.title or ssid).strip(),
        "password": cred.password or "",
        "notes": cred.notes or "",
        "mdat": float(cred.mdat or 0.0),
        "group": cred.group or "",
    }


def _passkey_wire(pk: dict) -> dict:
    """Serialize passkey metadata only — never transmits private key material."""
    return {
        "credential_id": str(pk.get("credentialId") or ""),
        "rp_id": str(pk.get("rpId") or ""),
        "user_name": str(pk.get("userName") or ""),
        "display_name": str(pk.get("displayName") or ""),
        "mdat": float(pk.get("mdat") or 0.0),
        "group": str(pk.get("group") or ""),
        "record_uuid": str(pk.get("recordUuid") or ""),
        "etag": str(pk.get("etag") or ""),
    }


def _default_auth_verifier(reason: str) -> tuple[bool, str, str]:
    """Verify the local user's identity via custom helper (e.g. Touch ID PAM) or polkit/pkexec.

    Returns (authenticated, method, error_message).
    """
    helper = (os.environ.get("ICP_AUTH_HELPER") or "").strip()
    if helper:
        if not os.path.isfile(helper) or not os.access(helper, os.X_OK):
            return False, "helper", "configured ICP_AUTH_HELPER is not executable"
        try:
            env = dict(os.environ)
            if reason:
                env["ICP_AUTH_REASON"] = reason
            res = subprocess.run(
                [helper],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                env=env,
            )
            if res.returncode == 0:
                return True, "helper", ""
            return False, "helper", "authentication cancelled or failed"
        except subprocess.TimeoutExpired:
            return False, "helper", "authentication timed out"
        except OSError as e:
            return False, "helper", f"auth helper error: {e}"

    pkexec = shutil.which("pkexec")
    true_bin = shutil.which("true") or "/usr/bin/true"
    if pkexec:
        try:
            username = pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            username = getpass.getuser()
        try:
            res = subprocess.run(
                [pkexec, "--user", username, true_bin],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
            if res.returncode == 0:
                return True, "polkit", ""
            return False, "polkit", "authentication cancelled or denied"
        except subprocess.TimeoutExpired:
            return False, "polkit", "authentication timed out"
        except OSError as e:
            return False, "polkit", f"polkit error: {e}"

    return False, "none", "no authentication mechanism available (install polkit or set ICP_AUTH_HELPER)"


@dataclasses.dataclass
class DaemonConfig:
    require_auth: bool = False
    auto_sync_minutes: int = DEFAULT_AUTO_SYNC_MINUTES
    idle_lock_minutes: int = DEFAULT_IDLE_LOCK_MINUTES

    def to_dict(self) -> dict:
        return {
            "require_auth": bool(self.require_auth),
            "auto_sync_minutes": int(self.auto_sync_minutes),
            "idle_lock_minutes": int(self.idle_lock_minutes),
        }

    @classmethod
    def load(cls) -> "DaemonConfig":
        f = paths.daemon_config_file()
        if not f.exists():
            return cls()
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls()
        if not isinstance(data, dict):
            return cls()
        req_auth = bool(data.get("require_auth", False))
        try:
            auto_sync = int(data.get("auto_sync_minutes", DEFAULT_AUTO_SYNC_MINUTES))
        except (TypeError, ValueError):
            auto_sync = DEFAULT_AUTO_SYNC_MINUTES
        try:
            idle_lock = int(data.get("idle_lock_minutes", DEFAULT_IDLE_LOCK_MINUTES))
        except (TypeError, ValueError):
            idle_lock = DEFAULT_IDLE_LOCK_MINUTES
        return cls(
            require_auth=req_auth,
            auto_sync_minutes=max(0, min(auto_sync, 1440)),
            idle_lock_minutes=max(0, min(idle_lock, 1440)),
        )

    def save(self) -> None:
        _write_private_json(paths.daemon_config_file(), self.to_dict())


@dataclasses.dataclass
class _PendingLogin:
    """Short-lived in-memory login state machine context. Never persisted or logged."""

    state: str  # "needs_2fa" | "needs_passcode"
    created_at: float
    apple_id: str
    password: str
    device: Device
    anisette: Anisette
    gsa: GSAClient | None = None
    factor: str = ""  # "trusted" | "sms"
    dsid: str = ""
    idms: str = ""
    record: dict | None = None
    octagon_client: octagon.OctagonClient | None = None
    escrow_host: str = ""
    bottles: list[dict] = dataclasses.field(default_factory=list)


def _describe_bottle(bottle: dict) -> str:
    meta = bottle.get("meta") or {}
    cm = meta.get("ClientMetadata") or {}
    name = (
        cm.get("device_model")
        or cm.get("model")
        or cm.get("ProductType")
        or cm.get("device_name")
        or cm.get("deviceName")
        or "Apple Device"
    )
    serial = meta.get("serial")
    return f"{name} ({serial})" if serial else str(name)


def _refresh_webservices_record(s: dict, device: Device, anisette: Anisette) -> int | None:
    status, data = icloud.fetch_account_settings(s, device, anisette)
    if status == 401 or data.get("ErrorID") == "UNAUTHORIZED":
        raise icloud.ICloudAuthExpired("iCloud credentials expired - sign in again")
    error_id = data.get("ErrorID")
    if error_id == "MOBILEME_TERMS_OF_SERVICE_UPDATE":
        raise icloud.ICloudError(
            "Apple requires you to accept the updated iCloud Terms of Service on an Apple device or iCloud.com."
        )
    if error_id:
        raise icloud.ICloudError(
            f"iCloud account settings failed: {error_id}"
        )
    if data.get("status") not in (0, None):
        raise icloud.ICloudError(f"iCloud rejected token: {data.get('status-message') or 'unknown error'}")
    ws = icloud.extract_webservices(data)
    if not ws:
        return None
    s["webservices"] = {k: (v.get("url") if isinstance(v, dict) else v) for k, v in ws.items()}
    tokens = data.get("tokens") or {}
    if tokens.get("cloudKitToken"):
        s.setdefault("mme", {}).setdefault("tokens", {}).update(tokens)
    return len(ws)


def _populate_record_from_spd(
    record: dict, username: str, spd: dict, gsa: GSAClient, device: Device, anisette: Anisette
) -> None:
    dsid, pet, pet_expiry = auth.extract_pet(spd)
    sk = gsa.last_session_key
    app_tokens = spd.get("t") or {}
    record.update(
        {
            "username": username,
            "dsid": dsid,
            "dsid_numeric": spd.get("DsPrsId"),
            "pet": pet,
            "pet_expiry": pet_expiry,
            "logged_in_at": int(time.time()),
            "gsidms": spd.get("GsIdmsToken"),
            "sk_b64": base64.b64encode(sk).decode() if sk else None,
            "app_tokens": {
                name: {
                    "token": e.get("token"),
                    "expiry": e.get("expiry"),
                    "duration": e.get("duration"),
                }
                for name, e in app_tokens.items()
                if isinstance(e, dict)
            },
        }
    )

    mme_dsid, mme_token, service_data, _ = icloud.login_mobileme(
        username, pet, dsid, device.local_user_uuid, device, anisette
    )
    mme = record.setdefault("mme", {})
    ck_uid = mme.get("cloudKitUserId")
    mme.update(
        {
            "dsid": mme_dsid,
            "mmeAuthToken": mme_token,
            "tokens": service_data.get("tokens") or {},
            "minted_at": int(time.time()),
        }
    )
    if ck_uid:
        mme["cloudKitUserId"] = ck_uid


class KeychainDaemonState:
    """Thread-safe daemon state holding decrypted vault/passkeys, sync scheduler, and auth hooks."""

    def __init__(
        self,
        *,
        anisette_url: str | None = None,
        config: DaemonConfig | None = None,
        auth_verifier: Callable[[str], tuple[bool, str, str]] | None = None,
        auth_grace_seconds: float = DEFAULT_AUTH_GRACE_SECONDS,
        sync_runner: Callable[[bool], tuple[bool, str]] | None = None,
        write_client_factory: Callable[[], octagon.OctagonClient] | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self._lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._bg_thread: threading.Thread | None = None

        self._clock = clock or time.monotonic
        self._anisette_url = (
            anisette_url or os.environ.get("ICP_ANISETTE_URL") or DEFAULT_ANISETTE_URL
        ).strip()
        self._config = config if config is not None else DaemonConfig.load()
        self._auth_verifier = auth_verifier or _default_auth_verifier
        self._auth_grace_seconds = float(auth_grace_seconds)
        self._custom_sync_runner = sync_runner
        self._write_client_factory = write_client_factory

        self._store: CredentialStore | None = None
        self._vault_sig: tuple[int, int] | None = None
        self._passkeys: list[dict] | None = None
        self._passkeys_sig: tuple[int, int] | None = None
        self._last_access = self._clock()
        self._locked_in_memory = False

        self._password_count = 0
        self._totp_count = 0
        self._passkey_count = 0
        self._wifi_count = 0

        self._syncing = False
        self._last_sync_ts: int | None = self._initial_last_sync_ts()
        self._last_error = ""
        self._auth_valid_until = 0.0
        self._pending_login: _PendingLogin | None = None

        # Prime counts and in-memory vault from disk if available.
        self._refresh_vault_locked(force=True)
        self._refresh_passkeys_locked(force=True)

    @staticmethod
    def _initial_last_sync_ts() -> int | None:
        try:
            st = ratelimit.load()
            if st.get("last_success"):
                return int(st["last_success"])
        except Exception:
            pass
        try:
            v = paths.vault_file()
            if v.exists():
                return int(v.stat().st_mtime)
        except OSError:
            pass
        return None

    def _effective_anisette_url(self) -> str:
        return (
            self._anisette_url
            or os.environ.get("ICP_ANISETTE_URL")
            or DEFAULT_ANISETTE_URL
        ).strip()

    def _web_credentials(self, store: CredentialStore) -> list[Credential]:
        return [
            c
            for c in store.all()
            if _is_credential(c.domain, c.title)
            and not is_wifi_password(c.domain)
            and _normalize_url(c.domain)
        ]

    def _wifi_credentials(self, store: CredentialStore) -> list[Credential]:
        return [
            c
            for c in store.all()
            if is_wifi_password(c.domain) and (c.username or c.title)
        ]

    def _update_counts_locked(self, store: CredentialStore) -> None:
        web = self._web_credentials(store)
        wifi = self._wifi_credentials(store)
        self._password_count = len(web)
        self._totp_count = sum(1 for c in web if bool(c.totp))
        self._wifi_count = len(wifi)

    def _refresh_vault_locked(self, *, force: bool = False) -> CredentialStore:
        sig = _stat_sig(paths.vault_file())
        if sig is None:
            self._store = CredentialStore([])
            self._vault_sig = None
            self._password_count = 0
            self._totp_count = 0
            self._wifi_count = 0
            self._locked_in_memory = False
            return self._store
        if not force and self._store is not None and not self._locked_in_memory and sig == self._vault_sig:
            return self._store
        try:
            store = load_vault(strict=True)
        except Exception as e:  # noqa: BLE001
            logger.warning("vault reload failed: %s", type(e).__name__)
            self._last_error = f"vault read failed: {type(e).__name__}"
            if self._store is None:
                self._store = CredentialStore([])
            return self._store
        self._store = store
        self._vault_sig = sig
        self._locked_in_memory = False
        self._update_counts_locked(store)
        return store

    def _refresh_passkeys_locked(self, *, force: bool = False) -> list[dict]:
        sig = _stat_sig(paths.passkeys_file())
        if sig is None:
            self._passkeys = []
            self._passkeys_sig = None
            self._passkey_count = 0
            return self._passkeys
        if not force and self._passkeys is not None and not self._locked_in_memory and sig == self._passkeys_sig:
            return self._passkeys
        pks = _load_encrypted_passkeys()
        self._passkeys = pks
        self._passkeys_sig = sig
        self._passkey_count = len(pks)
        return pks

    def _clear_pending_login_locked(self) -> None:
        if self._pending_login is not None:
            self._pending_login.password = ""
            self._pending_login.dsid = ""
            self._pending_login.idms = ""
            self._pending_login.bottles.clear()
            self._pending_login = None

    def _expire_pending_login_locked(self) -> None:
        if (
            self._pending_login is not None
            and (self._clock() - self._pending_login.created_at) > LOGIN_TTL_SECONDS
        ):
            self._clear_pending_login_locked()

    def lock_memory(self) -> None:
        """Clear decrypted credentials and passkeys from RAM (preserving integer counts)."""
        with self._lock:
            self._store = None
            self._passkeys = None
            self._locked_in_memory = True
            self._auth_valid_until = 0.0
            self._clear_pending_login_locked()

    def check_idle_lock(self) -> bool:
        """Clear decrypted memory if idle_lock_minutes has elapsed. Returns True if locked."""
        with self._lock:
            self._expire_pending_login_locked()
            mins = self._config.idle_lock_minutes
            if mins <= 0 or self._locked_in_memory:
                return False
            if (self._clock() - self._last_access) >= mins * 60.0:
                self.lock_memory()
                logger.info("cleared decrypted vault from memory after %dm idle", mins)
                return True
            return False

    def _touch_access_locked(self) -> None:
        self._last_access = self._clock()

    def _session_metadata(self) -> tuple[bool, str, bool]:
        """Return (logged_in, account, joined) without exposing any secrets."""
        if not paths.session_file().exists():
            return False, "", False
        try:
            s = session.load()
        except SessionError:
            return False, "", False
        if not s:
            return False, "", False
        return True, str(s.get("username") or ""), bool(octagon.is_joined(s))

    def get_status(self) -> dict:
        with self._lock:
            self._expire_pending_login_locked()
            # If unlocked, reflect any external vault/passkeys updates on disk.
            if not self._locked_in_memory:
                if _stat_sig(paths.vault_file()) != self._vault_sig:
                    self._refresh_vault_locked(force=True)
                if _stat_sig(paths.passkeys_file()) != self._passkeys_sig:
                    self._refresh_passkeys_locked(force=True)
            logged_in, account, joined = self._session_metadata()
            login_state = self._pending_login.state if self._pending_login else "idle"
            sec = get_security_info()
            return {
                "ok": True,
                "logged_in": logged_in,
                "account": account,
                "joined": joined,
                "syncing": self._syncing,
                "last_sync_ts": self._last_sync_ts or 0,
                "last_error": self._last_error,
                "password_count": self._password_count,
                "totp_count": self._totp_count,
                "passkey_count": self._passkey_count,
                "wifi_count": self._wifi_count,
                "locked": self._locked_in_memory,
                "require_auth": self._config.require_auth,
                "auto_sync_minutes": self._config.auto_sync_minutes,
                "idle_lock_minutes": self._config.idle_lock_minutes,
                "login_state": login_state,
                "security_backend": sec.backend,
                "hardware_backed": sec.hardware_backed,
                "tpm_available": sec.tpm_available,
                "sep_available": sec.sep_available,
                "security_detail": sec.detail,
            }

    def _ensure_authorized(self, reason: str) -> dict | None:
        """If require_auth is enabled and grace window expired, run auth check.
        Returns None on success or an error response dict if denied."""
        with self._lock:
            if not self._config.require_auth:
                return None
            if self._clock() < self._auth_valid_until:
                return None
        ok, method, err = self._auth_verifier(reason)
        if ok:
            with self._lock:
                self._auth_valid_until = self._clock() + self._auth_grace_seconds
            return None
        return {
            "ok": False,
            "authenticated": False,
            "auth_required": True,
            "method": method,
            "error": err or "authentication required",
        }

    def handle_auth_check(self, reason: str = "") -> dict:
        ok, method, err = self._auth_verifier(reason or "Access iCloud Keychain")
        if ok:
            with self._lock:
                self._auth_valid_until = self._clock() + self._auth_grace_seconds
            return {
                "ok": True,
                "authenticated": True,
                "method": method,
                "expires_in": int(self._auth_grace_seconds),
            }
        return {
            "ok": False,
            "authenticated": False,
            "method": method,
            "error": err or "authentication failed",
        }

    def handle_query(self, authority: str) -> dict:
        if not isinstance(authority, str) or not authority.strip():
            return {"ok": False, "error": "missing or invalid authority"}
        auth_err = self._ensure_authorized(f"AutoFill password for {authority.strip()}")
        if auth_err is not None:
            return auth_err
        with self._lock:
            self._touch_access_locked()
            store = self._refresh_vault_locked()
            matched = store.match(authority.strip())
            creds = [_credential_wire(c) for c in matched if _normalize_url(c.domain)]
            return {"ok": True, "credentials": creds}

    def handle_list_all(self) -> dict:
        auth_err = self._ensure_authorized("View iCloud Keychain passwords")
        if auth_err is not None:
            return auth_err
        with self._lock:
            self._touch_access_locked()
            store = self._refresh_vault_locked()
            creds = [_credential_wire(c) for c in self._web_credentials(store)]
            return {"ok": True, "credentials": creds}

    def handle_list_vault(self) -> dict:
        """Return full read-only vault view (passwords, live 2FA codes, Wi-Fi, passkey metadata)."""
        auth_err = self._ensure_authorized("Unlock iCloud Passwords")
        if auth_err is not None:
            return auth_err
        with self._lock:
            self._touch_access_locked()
            store = self._refresh_vault_locked()
            pks = self._refresh_passkeys_locked()
            creds = [_credential_wire(c) for c in self._web_credentials(store)]
            wifi = [_wifi_wire(c) for c in self._wifi_credentials(store)]
            passkeys = [_passkey_wire(p) for p in pks]
            return {
                "ok": True,
                "credentials": creds,
                "wifi": wifi,
                "passkeys": passkeys,
                "password_count": self._password_count,
                "totp_count": self._totp_count,
                "passkey_count": self._passkey_count,
                "wifi_count": self._wifi_count,
            }

    def handle_totp_codes(self) -> dict:
        """Return freshly generated TOTP codes without raw secrets or passwords."""
        auth_err = self._ensure_authorized("View iCloud verification codes")
        if auth_err is not None:
            return auth_err
        with self._lock:
            self._touch_access_locked()
            store = self._refresh_vault_locked()
            codes = []
            for c in self._web_credentials(store):
                if not c.totp:
                    continue
                info = totp_codes.generate(c.totp)
                if not info:
                    continue
                codes.append({
                    "url": _normalize_url(c.domain),
                    "domain": c.domain,
                    "username": c.username or "",
                    "title": c.title or "",
                    "group": c.group or "",
                    "verification_code": info.get("code", ""),
                    "totp_expires": int(info.get("expires", 0)),
                    "totp_period": int(info.get("period", 30)),
                })
            return {"ok": True, "codes": codes}

    def handle_lock_now(self) -> dict:
        """Immediately clear decrypted secrets from daemon memory."""
        self.lock_memory()
        return self.get_status()

    def handle_set_config(self, req: dict) -> dict:
        with self._lock:
            new_require_auth = self._config.require_auth
            new_auto_sync = self._config.auto_sync_minutes
            new_idle_lock = self._config.idle_lock_minutes

            if "require_auth" in req:
                if not isinstance(req["require_auth"], bool):
                    return {"ok": False, "error": "require_auth must be a boolean"}
                new_require_auth = req["require_auth"]
            if "auto_sync_minutes" in req:
                val = req["auto_sync_minutes"]
                if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 1440:
                    return {"ok": False, "error": "auto_sync_minutes must be an integer 0..1440"}
                new_auto_sync = val
            if "idle_lock_minutes" in req:
                val = req["idle_lock_minutes"]
                if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 1440:
                    return {"ok": False, "error": "idle_lock_minutes must be an integer 0..1440"}
                new_idle_lock = val

            self._config = DaemonConfig(
                require_auth=new_require_auth,
                auto_sync_minutes=new_auto_sync,
                idle_lock_minutes=new_idle_lock,
            )
            if not new_require_auth:
                self._auth_valid_until = 0.0
            self._config.save()
        self._wake_event.set()
        return self.get_status()

    def _run_read_only_sync(self, *, background: bool) -> tuple[bool, str]:
        """Execute a strictly read-only iCloud Keychain sync via icp's existing sync pipeline."""
        if self._custom_sync_runner is not None:
            return self._custom_sync_runner(background)

        lock_fh = open(paths.sync_lock_file(), "w")
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock_fh.close()
            return False, "another sync is already running"

        try:
            state = ratelimit.load()
            if background:
                allowed, why = ratelimit.may_sync(state, force=False, background=True)
                if not allowed:
                    return True, ""
            ratelimit.record_attempt(state)

            s = session.load()
            if not s:
                return False, "not signed in"
            if not octagon.is_joined(s):
                return False, "not joined to iCloud Keychain"

            device = Device.load_or_create()
            anisette = Anisette(self._effective_anisette_url())
            try:
                _refresh_webservices_record(s, device, anisette)
                session.save(s)
            except icloud.ICloudAuthExpired:
                ratelimit.record_failure(state, "iCloud login needed", auth=True)
                return False, "iCloud session expired — please sign in again"
            except (icloud.ICloudError, AnisetteError, GSAError) as e:
                ratelimit.record_failure(
                    state,
                    f"token refresh failed: {e}",
                    auth=isinstance(e, GSAError),
                    retry_after=getattr(e, "retry_after", None),
                )
                return False, f"token refresh failed: {e}"

            try:
                client = octagon.OctagonClient(s, device, anisette)
                session.save(s)
                client.sync_and_decrypt()
                session.save(s)
            except (OctagonError, CloudKitError) as e:
                ratelimit.record_failure(
                    state,
                    f"sync failed: {e}",
                    retry_after=getattr(e, "retry_after", None),
                )
                return False, f"sync failed: {e}"

            ratelimit.record_success(state)
            return True, ""
        except SessionError as e:
            return False, str(e)
        finally:
            try:
                fcntl.flock(lock_fh, fcntl.LOCK_UN)
            finally:
                lock_fh.close()

    def sync_now(self, *, background: bool = False) -> dict:
        if not self._sync_lock.acquire(blocking=False):
            st = self.get_status()
            if not background:
                st["last_error"] = st["last_error"] or "sync already in progress"
            return st
        try:
            with self._lock:
                self._syncing = True
            ok, err = self._run_read_only_sync(background=background)
            with self._lock:
                self._syncing = False
                if ok:
                    self._last_sync_ts = int(time.time())
                    self._last_error = ""
                    self._refresh_vault_locked(force=True)
                    self._refresh_passkeys_locked(force=True)
                else:
                    self._last_error = err or "sync failed"
            st = self.get_status()
            if not ok and not background:
                st["ok"] = False
                st["error"] = self._last_error
            return st
        finally:
            self._sync_lock.release()

    def handle_sync_now(self, req: dict) -> dict:
        if req.get("async") is True:
            threading.Thread(
                target=self.sync_now, kwargs={"background": False}, daemon=True
            ).start()
            st = self.get_status()
            st["syncing"] = True
            return st
        return self.sync_now(background=False)

    # ------------------------------------------------------------------
    # Guarded CloudKit Keychain write operations (passwords & passkeys)
    # ------------------------------------------------------------------

    def _run_with_write_client(self, fn: Callable[[octagon.OctagonClient], dict]) -> dict:
        if not self._sync_lock.acquire(timeout=30.0):
            return {"ok": False, "error": "another iCloud Keychain operation is in progress"}
        lock_fh = None
        try:
            if self._write_client_factory is not None:
                client = self._write_client_factory()
                return fn(client)

            lock_fh = open(paths.sync_lock_file(), "w")
            try:
                fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return {"ok": False, "error": "another iCloud sync is already running"}

            s = session.load()
            if not s:
                return {"ok": False, "error": "not signed in to iCloud"}
            if not octagon.is_joined(s):
                return {"ok": False, "error": "not joined to iCloud Keychain"}

            device = Device.load_or_create()
            anisette = Anisette(self._effective_anisette_url())
            try:
                _refresh_webservices_record(s, device, anisette)
                session.save(s)
            except icloud.ICloudAuthExpired:
                return {"ok": False, "error": "iCloud session expired — please sign in again"}
            except (icloud.ICloudError, AnisetteError, GSAError) as e:
                return {"ok": False, "error": f"iCloud authentication refresh failed: {e}"}

            client = octagon.OctagonClient(s, device, anisette)
            session.save(s)
            res = fn(client)
            session.save(s)
            return res
        except (OctagonError, CloudKitError, SessionError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        finally:
            if lock_fh is not None:
                try:
                    fcntl.flock(lock_fh, fcntl.LOCK_UN)
                finally:
                    lock_fh.close()
            self._sync_lock.release()

    def handle_create_password(self, req: dict) -> dict:
        domain = req.get("domain")
        username = req.get("username", "")
        password = req.get("password")
        title = req.get("title")
        comment = req.get("comment", "")

        if not isinstance(domain, str) or not domain.strip():
            return {"ok": False, "error": "missing or invalid domain"}
        if not isinstance(username, str):
            return {"ok": False, "error": "invalid username"}
        if not isinstance(password, str) or not password:
            return {"ok": False, "error": "missing password"}
        if title is not None and not isinstance(title, str):
            return {"ok": False, "error": "invalid title"}
        if not isinstance(comment, str):
            return {"ok": False, "error": "invalid comment"}

        auth_err = self._ensure_authorized(f"Save password for {domain.strip()} to iCloud Keychain")
        if auth_err is not None:
            return auth_err

        clean_title = title.strip() if isinstance(title, str) and title.strip() else None

        def _do_create(client: octagon.OctagonClient) -> dict:
            res = client.create_password_item(
                domain=domain.strip(),
                username=username,
                password=password,
                label=clean_title,
                comment=comment,
            )
            new_cred = Credential(
                domain=str(res.get("domain") or domain.strip()),
                username=username,
                password=password,
                title=str(res.get("title") or clean_title or res.get("domain") or domain.strip()),
                mdat=float(res.get("mdat") or time.time()),
                notes="",
                last_used=0.0,
                totp="",
                group="",
                record_uuid=str(res["uuid"]),
                etag=str(res.get("etag") or ""),
            )
            with self._lock:
                self._touch_access_locked()
                store = self._refresh_vault_locked()
                updated_creds = [c for c in store.all() if c.record_uuid != new_cred.record_uuid]
                updated_creds.append(new_cred)
                new_store = CredentialStore(updated_creds)
                save_vault(new_store)
                self._refresh_vault_locked(force=True)
                self._last_sync_ts = int(time.time())
                self._last_error = ""
            return {
                "ok": True,
                "uuid": new_cred.record_uuid,
                "etag": new_cred.etag,
                "credential": _credential_wire(new_cred),
            }

        return self._run_with_write_client(_do_create)

    def handle_update_password(self, req: dict) -> dict:
        item_uuid = req.get("uuid")
        expected_etag = req.get("expected_etag")
        if not isinstance(item_uuid, str) or not item_uuid.strip():
            return {"ok": False, "error": "missing uuid"}
        if not isinstance(expected_etag, str) or not expected_etag.strip():
            return {"ok": False, "error": "missing expected_etag"}

        domain = req.get("domain")
        username = req.get("username")
        password = req.get("password")
        title = req.get("title")
        comment = req.get("comment")

        if domain is not None and (not isinstance(domain, str) or not domain.strip()):
            return {"ok": False, "error": "invalid domain"}
        if username is not None and not isinstance(username, str):
            return {"ok": False, "error": "invalid username"}
        if password is not None and not isinstance(password, str):
            return {"ok": False, "error": "invalid password"}
        if title is not None and not isinstance(title, str):
            return {"ok": False, "error": "invalid title"}
        if comment is not None and not isinstance(comment, str):
            return {"ok": False, "error": "invalid comment"}
        if all(v is None for v in (domain, username, password, title, comment)):
            return {"ok": False, "error": "no fields to update"}

        with self._lock:
            store = self._refresh_vault_locked()
            existing = next((c for c in store.all() if c.record_uuid == item_uuid.strip()), None)
            if existing is not None and existing.group:
                return {"ok": False, "error": "shared group passwords cannot be edited here"}

        auth_err = self._ensure_authorized("Update password in iCloud Keychain")
        if auth_err is not None:
            return auth_err

        uid = item_uuid.strip()
        etag = expected_etag.strip()

        def _do_update(client: octagon.OctagonClient) -> dict:
            res = client.update_password_item(
                uid,
                expected_etag=etag,
                domain=domain.strip() if isinstance(domain, str) else None,
                username=username,
                password=password,
                label=title.strip() if isinstance(title, str) and title.strip() else None,
                comment=comment,
            )
            new_etag = str(res.get("etag") or "")
            new_mdat = float(res.get("mdat") or time.time())
            with self._lock:
                self._touch_access_locked()
                store = self._refresh_vault_locked()
                updated_creds: list[Credential] = []
                updated_item: Credential | None = None
                for c in store.all():
                    if c.record_uuid == uid:
                        updated_item = dataclasses.replace(
                            c,
                            domain=str(res.get("domain") or (domain.strip() if isinstance(domain, str) else c.domain)),
                            username=username if username is not None else c.username,
                            password=password if password is not None else c.password,
                            title=str(res.get("title") or (title.strip() if isinstance(title, str) and title.strip() else c.title)),
                            mdat=new_mdat,
                            etag=new_etag,
                        )
                        updated_creds.append(updated_item)
                    else:
                        updated_creds.append(c)
                if updated_item is None:
                    updated_item = Credential(
                        domain=str(res.get("domain") or (domain.strip() if isinstance(domain, str) else "")),
                        username=str(res.get("username") or (username or "")),
                        password=password or "",
                        title=str(res.get("title") or (title or "")),
                        mdat=new_mdat,
                        record_uuid=uid,
                        etag=new_etag,
                    )
                    updated_creds.append(updated_item)
                save_vault(CredentialStore(updated_creds))
                self._refresh_vault_locked(force=True)
                self._last_sync_ts = int(time.time())
                self._last_error = ""
            return {
                "ok": True,
                "uuid": uid,
                "etag": new_etag,
                "credential": _credential_wire(updated_item),
            }

        return self._run_with_write_client(_do_update)

    def handle_delete_password(self, req: dict) -> dict:
        item_uuid = req.get("uuid")
        expected_domain = req.get("expected_domain")
        if not isinstance(item_uuid, str) or not item_uuid.strip():
            return {"ok": False, "error": "missing uuid"}
        if not isinstance(expected_domain, str) or not expected_domain.strip():
            return {"ok": False, "error": "missing expected_domain"}

        uid = item_uuid.strip()
        exp_dom = expected_domain.strip()

        with self._lock:
            store = self._refresh_vault_locked()
            existing = next((c for c in store.all() if c.record_uuid == uid), None)
            if existing is not None and existing.group:
                return {"ok": False, "error": "shared group passwords cannot be deleted here"}

        auth_err = self._ensure_authorized(f"Delete password for {exp_dom} from iCloud Keychain")
        if auth_err is not None:
            return auth_err

        def _do_delete(client: octagon.OctagonClient) -> dict:
            client.delete_password_item(uid, expected_domain=exp_dom)
            with self._lock:
                self._touch_access_locked()
                store = self._refresh_vault_locked()
                remaining = [c for c in store.all() if c.record_uuid != uid]
                save_vault(CredentialStore(remaining))
                self._refresh_vault_locked(force=True)
                self._last_sync_ts = int(time.time())
                self._last_error = ""
            return {"ok": True, "uuid": uid}

        return self._run_with_write_client(_do_delete)

    def handle_create_passkey(self, req: dict) -> dict:
        rp_id = req.get("rp_id")
        user_handle_b64 = req.get("user_handle")
        user_name = req.get("user_name", "")
        display_name = req.get("display_name")

        if not isinstance(rp_id, str) or not normalize_rp_id(rp_id):
            return {"ok": False, "error": "missing or invalid rp_id"}
        if not isinstance(user_handle_b64, str) or not user_handle_b64.strip():
            return {"ok": False, "error": "missing user_handle"}
        if not isinstance(user_name, str):
            return {"ok": False, "error": "invalid user_name"}
        if display_name is not None and not isinstance(display_name, str):
            return {"ok": False, "error": "invalid display_name"}

        try:
            user_handle = b64url_decode(user_handle_b64)
        except ValueError as e:
            return {"ok": False, "error": f"invalid user_handle: {e}"}
        if not (1 <= len(user_handle) <= 64):
            return {"ok": False, "error": "user_handle must be 1..64 bytes"}

        norm_rp = normalize_rp_id(rp_id)
        auth_err = self._ensure_authorized(f"Create passkey for {norm_rp} in iCloud Keychain")
        if auth_err is not None:
            return auth_err

        def _do_create_pk(client: octagon.OctagonClient) -> dict:
            res = client.create_passkey_item(
                rp_id=norm_rp,
                user_handle=user_handle,
                user_name=user_name,
                display_name=display_name if display_name is not None else user_name,
            )
            pk = res["passkey"]
            with self._lock:
                self._touch_access_locked()
                existing_store = load_passkeys(strict=False)
                updated = [p for p in existing_store.all() if p.record_uuid != pk.record_uuid]
                updated.append(pk)
                save_passkeys(PasskeyStore(updated))
                self._refresh_passkeys_locked(force=True)
                self._last_sync_ts = int(time.time())
                self._last_error = ""
            return {
                "ok": True,
                "uuid": pk.record_uuid,
                "etag": pk.etag,
                "passkey": _passkey_wire(pk.storage_dict()),
                "registration": res["registration"],
            }

        return self._run_with_write_client(_do_create_pk)

    def handle_delete_passkey(self, req: dict) -> dict:
        item_uuid = req.get("uuid")
        expected_rp_id = req.get("expected_rp_id")
        if not isinstance(item_uuid, str) or not item_uuid.strip():
            return {"ok": False, "error": "missing uuid"}
        if not isinstance(expected_rp_id, str) or not normalize_rp_id(expected_rp_id):
            return {"ok": False, "error": "missing expected_rp_id"}

        uid = item_uuid.strip()
        exp_rp = normalize_rp_id(expected_rp_id)

        auth_err = self._ensure_authorized(f"Delete passkey for {exp_rp} from iCloud Keychain")
        if auth_err is not None:
            return auth_err

        def _do_delete_pk(client: octagon.OctagonClient) -> dict:
            client.delete_passkey_item(uid, expected_rp_id=exp_rp)
            with self._lock:
                self._touch_access_locked()
                existing_store = load_passkeys(strict=False)
                remaining = [p for p in existing_store.all() if p.record_uuid != uid]
                save_passkeys(PasskeyStore(remaining))
                self._refresh_passkeys_locked(force=True)
                self._last_sync_ts = int(time.time())
                self._last_error = ""
            return {"ok": True, "uuid": uid}

        return self._run_with_write_client(_do_delete_pk)

    # ------------------------------------------------------------------
    # In-app login / 2FA / escrow passcode state machine + logout
    # ------------------------------------------------------------------

    def _finish_authenticated_login(
        self,
        username: str,
        password: str,
        spd: dict,
        gsa: GSAClient,
        device: Device,
        anisette: Anisette,
    ) -> dict:
        try:
            prior = session.load() or {}
        except SessionError:
            prior = {}

        record: dict = {}
        if prior.get("octagon", {}).get("peer_id"):
            record["octagon"] = prior["octagon"]
        if prior.get("mme", {}).get("cloudKitUserId"):
            record.setdefault("mme", {})["cloudKitUserId"] = prior["mme"]["cloudKitUserId"]
        record["password"] = password

        try:
            _populate_record_from_spd(record, username, spd, gsa, device, anisette)
            n_ws = _refresh_webservices_record(record, device, anisette)
        except (GSAError, AnisetteError, icloud.ICloudError) as e:
            with self._lock:
                self._clear_pending_login_locked()
            return {"ok": False, "state": "error", "error": f"iCloud sign-in failed: {e}"}

        session.save(record)
        if not n_ws:
            with self._lock:
                self._clear_pending_login_locked()
            return {
                "ok": False,
                "state": "error",
                "error": "Signed in, but iCloud service URLs are unavailable.",
            }

        if octagon.is_joined(record):
            try:
                client = octagon.OctagonClient(record, device, anisette)
                session.save(record)
                client.sync_and_decrypt()
                session.save(record)
                ratelimit.clear_login_block()
            except (OctagonError, CloudKitError) as e:
                with self._lock:
                    self._clear_pending_login_locked()
                    self._last_error = f"sync failed: {e}"
                return {"ok": False, "state": "error", "error": f"Signed in, but sync failed: {e}"}

            with self._lock:
                self._clear_pending_login_locked()
                self._last_sync_ts = int(time.time())
                self._last_error = ""
                self._refresh_vault_locked(force=True)
                self._refresh_passkeys_locked(force=True)
                count = self._password_count
            return {
                "ok": True,
                "state": "done",
                "password_count": count,
                "message": f"Signed in and synced {count} passwords.",
            }

        # Not yet joined to Octagon trust — list recoverable escrow bottles (read-only).
        escrow_host = (record.get("webservices") or {}).get("keychainsync")
        if not escrow_host:
            with self._lock:
                self._clear_pending_login_locked()
            return {
                "ok": False,
                "state": "error",
                "error": "No iCloud Keychain escrow endpoint found for this account.",
            }

        octagon.ensure_peer_identity(record, device)
        session.save(record)
        try:
            client = octagon.OctagonClient(record, device, anisette)
            session.save(record)
            _, pet, _ = auth.extract_pet(spd)
            bottles = client.list_recoverable_bottles(escrow_host, username, pet)
        except (OctagonError, CloudKitError, GSAError, AnisetteError) as e:
            with self._lock:
                self._clear_pending_login_locked()
            return {
                "ok": False,
                "state": "error",
                "error": f"Could not inspect iCloud Keychain escrow bottles: {e}",
            }

        if not bottles:
            with self._lock:
                self._clear_pending_login_locked()
            return {
                "ok": False,
                "state": "error",
                "error": "No recoverable iCloud Keychain escrow bottle found.",
            }

        with self._lock:
            self._pending_login = _PendingLogin(
                state="needs_passcode",
                created_at=self._clock(),
                apple_id=username,
                password=password,
                device=device,
                anisette=anisette,
                record=record,
                octagon_client=client,
                escrow_host=escrow_host,
                bottles=bottles,
            )

        return {
            "ok": True,
            "state": "needs_passcode",
            "bottles": [
                {"index": idx, "label": _describe_bottle(b)} for idx, b in enumerate(bottles)
            ],
            "message": "Enter the device passcode for a trusted Apple device to join iCloud Keychain.",
        }

    def handle_login_start(self, req: dict) -> dict:
        apple_id = req.get("apple_id")
        password = req.get("password")
        if not isinstance(apple_id, str) or not apple_id.strip():
            return {"ok": False, "state": "error", "error": "missing apple_id"}
        if not isinstance(password, str) or not password:
            return {"ok": False, "state": "error", "error": "missing password"}
        apple_id = apple_id.strip()

        with self._lock:
            self._clear_pending_login_locked()

        device = Device.load_or_create()
        try:
            anisette = Anisette(self._effective_anisette_url())
            _ = anisette.client_info
            anisette.headers()
            gsa = GSAClient(device, anisette)
            r, spd = gsa.authenticate(apple_id, password, "sign-in")
        except (GSAError, AnisetteError) as e:
            return {"ok": False, "state": "error", "error": f"sign-in failed: {e}"}

        status = r.get("Status") or {}
        au = status.get("au")
        code_sent = status.get("hsc") == 409 and not au
        if code_sent or au in ("trustedDeviceSecondaryAuth", "secondaryAuth"):
            dsid = str(spd.get("adsid") or "")
            idms = str(spd.get("GsIdmsToken") or "")
            factor = "sms" if au == "secondaryAuth" else "trusted"
            try:
                if factor == "sms":
                    gsa.trigger_sms_factor(dsid, idms)
                elif not code_sent:
                    gsa.trigger_trusted_factor(dsid, idms)
            except GSAError as e:
                return {"ok": False, "state": "error", "error": f"2FA request failed: {e}"}

            with self._lock:
                self._pending_login = _PendingLogin(
                    state="needs_2fa",
                    created_at=self._clock(),
                    apple_id=apple_id,
                    password=password,
                    device=device,
                    anisette=anisette,
                    gsa=gsa,
                    factor=factor,
                    dsid=dsid,
                    idms=idms,
                )
            where = "SMS" if factor == "sms" else "your trusted Apple devices"
            return {
                "ok": True,
                "state": "needs_2fa",
                "factor": factor,
                "message": f"A 6-digit verification code was sent to {where}.",
            }

        return self._finish_authenticated_login(apple_id, password, spd, gsa, device, anisette)

    def handle_login_2fa(self, req: dict) -> dict:
        code = req.get("code")
        if not isinstance(code, str) or not code.strip():
            return {"ok": False, "state": "error", "error": "missing verification code"}
        code = code.strip()

        with self._lock:
            self._expire_pending_login_locked()
            pending = self._pending_login
            if pending is None or pending.state != "needs_2fa" or pending.gsa is None:
                return {"ok": False, "state": "error", "error": "no pending 2FA sign-in"}

        try:
            if pending.factor == "sms":
                pending.gsa.submit_sms_factor(code, pending.dsid, pending.idms)
            else:
                pending.gsa.submit_trusted_factor(code, pending.dsid, pending.idms)
            r, spd = pending.gsa.authenticate(
                pending.apple_id, pending.password, "re-auth after 2FA"
            )
            status = r.get("Status") or {}
            if status.get("au") or status.get("hsc") == 409:
                return {
                    "ok": False,
                    "state": "needs_2fa",
                    "error": "verification code was not accepted; try again",
                }
        except GSAError as e:
            return {"ok": False, "state": "error", "error": f"2FA verification failed: {e}"}

        return self._finish_authenticated_login(
            pending.apple_id, pending.password, spd, pending.gsa, pending.device, pending.anisette
        )

    def handle_login_passcode(self, req: dict) -> dict:
        passcode = req.get("passcode")
        bottle_index = req.get("bottle_index", 0)
        confirm = req.get("confirm_irreversible", False)
        if not isinstance(passcode, str) or not passcode:
            return {"ok": False, "state": "error", "error": "missing device passcode"}
        if not isinstance(bottle_index, int) or isinstance(bottle_index, bool):
            return {"ok": False, "state": "error", "error": "invalid bottle_index"}
        if confirm is not True:
            return {
                "ok": False,
                "state": "needs_passcode",
                "error": "confirm_irreversible must be true to spend an escrow attempt",
            }

        with self._lock:
            self._expire_pending_login_locked()
            pending = self._pending_login
            if (
                pending is None
                or pending.state != "needs_passcode"
                or pending.octagon_client is None
                or pending.record is None
            ):
                return {"ok": False, "state": "error", "error": "no pending passcode unlock"}
            if bottle_index < 0 or bottle_index >= len(pending.bottles):
                return {"ok": False, "state": "needs_passcode", "error": "invalid bottle selection"}
            chosen = pending.bottles[bottle_index]

        try:
            fresh_gsa = GSAClient(pending.device, pending.anisette)
            r, spd = fresh_gsa.authenticate(pending.apple_id, pending.password, "escrow re-auth")
            if (r.get("Status") or {}).get("au"):
                raise GSAError("additional authentication required before escrow unlock")
            _, pet, _ = auth.extract_pet(spd)
            pending.octagon_client.join_via_escrow(
                pending.escrow_host,
                pending.apple_id,
                pet,
                passcode.encode("utf-8"),
                chosen,
                confirm_irreversible=True,
            )
            session.save(pending.record)
            pending.octagon_client.sync_and_decrypt()
            session.save(pending.record)
            ratelimit.clear_login_block()
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "state": "error", "error": f"keychain unlock failed: {e}"}

        with self._lock:
            self._clear_pending_login_locked()
            self._last_sync_ts = int(time.time())
            self._last_error = ""
            self._refresh_vault_locked(force=True)
            self._refresh_passkeys_locked(force=True)
            count = self._password_count
        return {
            "ok": True,
            "state": "done",
            "password_count": count,
            "message": f"Unlocked iCloud Keychain and synced {count} passwords.",
        }

    def handle_login_cancel(self) -> dict:
        with self._lock:
            self._clear_pending_login_locked()
        return self.get_status()

    def handle_logout(self) -> dict:
        with self._lock:
            self._clear_pending_login_locked()
            for cache in (paths.vault_file(), paths.aliases_file(), paths.passkeys_file()):
                backup = cache.with_suffix(".old.enc")
                try:
                    cache.replace(backup)
                except FileNotFoundError:
                    continue
            session.clear()
            self._store = CredentialStore([])
            self._vault_sig = None
            self._passkeys = []
            self._passkeys_sig = None
            self._password_count = 0
            self._totp_count = 0
            self._passkey_count = 0
            self._wifi_count = 0
            self._locked_in_memory = False
            self._last_sync_ts = None
            self._last_error = ""
            self._auth_valid_until = 0.0
        return self.get_status()

    # ------------------------------------------------------------------
    # RPC dispatcher & background periodic auto-sync + idle lock loop
    # ------------------------------------------------------------------

    def dispatch(self, request: dict) -> dict:
        if not isinstance(request, dict):
            return {"ok": False, "error": "request must be a JSON object"}
        op = request.get("op")
        if not isinstance(op, str) or not op:
            return {"ok": False, "error": "missing op"}

        if op == "status":
            return self.get_status()
        if op == "query":
            return self.handle_query(request.get("authority", ""))
        if op == "list_all":
            return self.handle_list_all()
        if op == "list_vault":
            return self.handle_list_vault()
        if op == "totp_codes":
            return self.handle_totp_codes()
        if op == "lock_now":
            return self.handle_lock_now()
        if op == "sync_now":
            return self.handle_sync_now(request)
        if op == "create_password":
            return self.handle_create_password(request)
        if op == "update_password":
            return self.handle_update_password(request)
        if op == "delete_password":
            return self.handle_delete_password(request)
        if op == "create_passkey":
            return self.handle_create_passkey(request)
        if op == "delete_passkey":
            return self.handle_delete_passkey(request)
        if op == "set_config":
            return self.handle_set_config(request)
        if op == "auth_check":
            reason = request.get("reason", "")
            return self.handle_auth_check(reason if isinstance(reason, str) else "")
        if op == "login_start":
            return self.handle_login_start(request)
        if op == "login_2fa":
            return self.handle_login_2fa(request)
        if op == "login_passcode":
            return self.handle_login_passcode(request)
        if op == "login_cancel":
            return self.handle_login_cancel()
        if op == "logout":
            return self.handle_logout()
        return {"ok": False, "error": f"unknown op {op!r}"}

    def start_background_tasks(self) -> None:
        if self._bg_thread is not None and self._bg_thread.is_alive():
            return
        self._stop_event.clear()
        self._bg_thread = threading.Thread(
            target=self._background_loop, name="icp-daemon-scheduler", daemon=True
        )
        self._bg_thread.start()

    def stop_background_tasks(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._bg_thread is not None:
            self._bg_thread.join(timeout=2.0)
            self._bg_thread = None
        self.lock_memory()

    def _background_loop(self) -> None:
        last_auto_sync = self._clock()
        while not self._stop_event.is_set():
            self.check_idle_lock()

            with self._lock:
                sync_mins = self._config.auto_sync_minutes
            if sync_mins > 0:
                now = self._clock()
                if (now - last_auto_sync) >= sync_mins * 60.0:
                    last_auto_sync = now
                    logged_in, _, joined = self._session_metadata()
                    if logged_in and joined:
                        try:
                            self.sync_now(background=True)
                        except Exception as e:  # noqa: BLE001
                            logger.warning("background auto-sync error: %s", type(e).__name__)

            # Wake every 30s for idle-lock checks, or immediately on config change / shutdown.
            self._wake_event.wait(timeout=30.0)
            self._wake_event.clear()


class _OrionRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        server: OrionDaemonServer = self.server  # type: ignore[assignment]
        try:
            pid, uid, _gid = server.peer_cred_fn(self.connection)
        except OSError:
            logger.warning("rejected connection: could not read SO_PEERCRED")
            return

        if uid != server.expected_uid:
            logger.warning(
                "rejected unauthorized peer pid=%d uid=%d (expected uid=%d)",
                pid,
                uid,
                server.expected_uid,
            )
            try:
                self.wfile.write(b'{"ok":false,"error":"unauthorized peer"}\n')
                self.wfile.flush()
            except OSError:
                pass
            return

        self.connection.settimeout(CLIENT_IO_TIMEOUT_SECONDS)

        while True:
            try:
                raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            except (TimeoutError, socket.timeout, OSError):
                return
            if not raw:
                return
            if len(raw) > MAX_REQUEST_BYTES:
                self._send({"ok": False, "error": "request too large"})
                return
            line = raw.strip()
            if not line:
                continue
            try:
                req = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._send({"ok": False, "error": "malformed JSON"})
                continue

            try:
                resp = server.state.dispatch(req)
            except Exception as e:  # noqa: BLE001
                logger.warning("handler error: %s", type(e).__name__)
                resp = {"ok": False, "error": "internal daemon error"}

            if not self._send(resp):
                return

    def _send(self, payload: dict) -> bool:
        try:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
            self.wfile.write(data)
            self.wfile.flush()
            return True
        except OSError:
            return False


class OrionDaemonServer(socketserver.ThreadingUnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        socket_path: Path | str,
        state: KeychainDaemonState,
        *,
        expected_uid: int | None = None,
        peer_cred_fn: Callable[[socket.socket], tuple[int, int, int]] | None = None,
    ):
        self.socket_path = Path(socket_path)
        self.alias_path: Path | None = None
        self.state = state
        self.expected_uid = os.getuid() if expected_uid is None else expected_uid
        self.peer_cred_fn = peer_cred_fn or get_peer_cred

        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            self.socket_path.unlink()

        old_umask = os.umask(0o177)
        try:
            super().__init__(str(self.socket_path), _OrionRequestHandler)
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)

        # Expose a clean `icp-keychain.sock` alias alongside the legacy `icp-orion.sock`
        # path so both Passwords and Cirrus can connect without breaking existing configs.
        if self.socket_path.name == "icp-orion.sock":
            alias = self.socket_path.with_name("icp-keychain.sock")
            try:
                if alias.exists() or alias.is_symlink():
                    alias.unlink()
                alias.symlink_to(self.socket_path.name)
                self.alias_path = alias
            except OSError:
                self.alias_path = None

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            for p in (self.alias_path, self.socket_path):
                if p is None:
                    continue
                try:
                    if p.exists() or p.is_symlink():
                        p.unlink()
                except OSError:
                    pass


def run_daemon(
    *,
    socket_path: Path | str | None = None,
    anisette_url: str | None = None,
    auto_sync_minutes: int | None = None,
    idle_lock_minutes: int | None = None,
) -> int:
    sock = Path(socket_path) if socket_path else paths.daemon_socket_path()
    cfg = DaemonConfig.load()
    if auto_sync_minutes is not None:
        cfg.auto_sync_minutes = max(0, min(auto_sync_minutes, 1440))
    if idle_lock_minutes is not None:
        cfg.idle_lock_minutes = max(0, min(idle_lock_minutes, 1440))

    state = KeychainDaemonState(anisette_url=anisette_url, config=cfg)
    server = OrionDaemonServer(sock, state)
    state.start_background_tasks()

    def _shutdown_handler(signum, _frame):
        logger.info("received signal %d; shutting down", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    prev_int = signal.signal(signal.SIGINT, _shutdown_handler)
    prev_term = signal.signal(signal.SIGTERM, _shutdown_handler)

    logger.info("listening on %s (mode 0600, uid=%d)", sock, os.getuid())
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        state.stop_background_tasks()
        server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="icp-orion-daemon",
        description="Persistent Unix-socket iCloud Keychain daemon for Orion",
    )
    parser.add_argument("--socket", help="Unix socket path (default: $XDG_RUNTIME_DIR/icp-orion.sock)")
    parser.add_argument(
        "--anisette",
        help=f"Anisette server URL (default: $ICP_ANISETTE_URL or {DEFAULT_ANISETTE_URL})",
    )
    parser.add_argument(
        "--auto-sync-minutes",
        type=int,
        default=None,
        help="Override periodic auto-sync interval in minutes (0 disables)",
    )
    parser.add_argument(
        "--no-auto-sync",
        action="store_true",
        help="Disable periodic background auto-sync",
    )
    parser.add_argument(
        "--idle-lock-minutes",
        type=int,
        default=None,
        help="Override idle timeout before clearing decrypted vault from RAM (0 disables)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable info logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    auto_sync = 0 if args.no_auto_sync else args.auto_sync_minutes
    return run_daemon(
        socket_path=args.socket,
        anisette_url=args.anisette,
        auto_sync_minutes=auto_sync,
        idle_lock_minutes=args.idle_lock_minutes,
    )


if __name__ == "__main__":
    raise SystemExit(main())
