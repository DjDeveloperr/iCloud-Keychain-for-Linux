"""Hardware-backed master-key protection for the local encrypted iCloud Keychain vault.

Priority chain (highest to lowest):
  1. ``tpm2``           – Linux TPM 2.0 sealed master key (``master.key.tpm2``, mode 0600)
                          Path A: Direct pure-Python TPM 2.0 protocol over ``/dev/tpmrm0``
                          Path B: ``systemd-creds encrypt/decrypt --with-key=tpm2`` (no root prompts)
                          Path C: ``tpm2-tools`` CLI (``tpm2_createprimary``/``create``/``load``/``unseal``)
                          Path D: Linux kernel ``trusted`` key (source ``tpm``) via ``keyctl``
  2. ``apple_sep``      – Apple Silicon Secure Enclave Processor (``master.key.sep``, mode 0600)
                          Detected via ``/proc/device-tree/compatible`` (``apple,``) + SEP DT/dev/driver
                          Sealed via ``apple-sep-tool`` / ``ICP_SEP_HELPER``, ``/dev/apple-sep*``, or
                          kernel ``trusted`` key (source ``sep``)
  3. ``secret_service`` – OS Login Keyring (D-Bus Secret Service / GNOME Keyring / KWallet)
  4. ``keyctl``         – Linux kernel user keyring (``@u``) via ``keyctl``
  5. ``keyfile``        – Local 0600 keyfile (``master.key``)

Zero-orphan guarantee:
  - Existing encrypted vaults (``session.enc``, ``vault.enc``, ``passkeys.enc``, ``aliases.enc``)
    continue decrypting with their existing Secret Service, keyctl, or keyfile key without
    re-encryption or data loss.
  - Existing ``master.key.tpm2`` / ``master.key.sep`` blobs are always unsealed strictly; failures
    raise ``HardwareSecurityError`` instead of silently replacing the master key.
  - ``upgrade_to_hardware_key()`` seals the *existing* 32-byte master key into hardware, verifies a
    full unseal round-trip, and only then securely wipes the plaintext ``master.key`` file.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import glob
import hashlib
import json
import logging
import os
import select
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

import nacl.secret
import nacl.utils

from .. import paths
from ..errors import AppleError

logger = logging.getLogger(__name__)

_KEY_SIZE = nacl.secret.SecretBox.KEY_SIZE  # 32 bytes
SUBPROCESS_TIMEOUT = 5.0

# Hardware / sysfs / device-tree probe paths (module-level for clean mocking in tests).
TPM_RM_DEVICE = "/dev/tpmrm0"
TPM_RAW_DEVICE = "/dev/tpm0"
DT_COMPATIBLE_PATH = "/proc/device-tree/compatible"
SEP_DT_GLOBS = (
    "/proc/device-tree/soc/sep*",
    "/proc/device-tree/arm-io/sep*",
)
SEP_DEV_GLOBS = (
    "/dev/apple-sep*",
    "/dev/sep*",
)
SEP_DRIVER_GLOBS = (
    "/sys/bus/platform/drivers/apple-sep*",
)
KERNEL_TRUSTED_SOURCE_PATH = "/sys/module/trusted/parameters/source"

# ---------------------------------------------------------------------------
# TCG TPM 2.0 Library Specification constants (Part 2 & Part 3)
# ---------------------------------------------------------------------------
TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002

TPM_CC_CREATE_PRIMARY = 0x00000131
TPM_CC_CREATE = 0x00000153
TPM_CC_LOAD = 0x00000157
TPM_CC_UNSEAL = 0x0000015E
TPM_CC_FLUSH_CONTEXT = 0x00000165

TPM_RH_OWNER = 0x40000001
TPM_RS_PW = 0x40000009

TPM_ALG_RSA = 0x0001
TPM_ALG_AES = 0x0006
TPM_ALG_KEYEDHASH = 0x0008
TPM_ALG_SHA256 = 0x000B
TPM_ALG_NULL = 0x0010
TPM_ALG_ECC = 0x0023
TPM_ALG_CFB = 0x0043

TPM_ECC_NIST_P256 = 0x0003

# TPMA_OBJECT bit flags
TPMA_OBJECT_FIXED_TPM = 1 << 1
TPMA_OBJECT_FIXED_PARENT = 1 << 4
TPMA_OBJECT_SENSITIVE_DATA_ORIGIN = 1 << 5
TPMA_OBJECT_USER_WITH_AUTH = 1 << 6
TPMA_OBJECT_NO_DA = 1 << 10
TPMA_OBJECT_RESTRICTED = 1 << 16
TPMA_OBJECT_DECRYPT = 1 << 17

SRK_OBJECT_ATTRS = (
    TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
    | TPMA_OBJECT_USER_WITH_AUTH
    | TPMA_OBJECT_NO_DA
    | TPMA_OBJECT_RESTRICTED
    | TPMA_OBJECT_DECRYPT
)  # 0x00030472

SEAL_OBJECT_ATTRS = (
    TPMA_OBJECT_FIXED_TPM
    | TPMA_OBJECT_FIXED_PARENT
    | TPMA_OBJECT_USER_WITH_AUTH
    | TPMA_OBJECT_NO_DA
)  # 0x00000452

# Empty password authorization session (TPMS_AUTH_COMMAND + 4-byte authSize prefix).
_PW_AUTH_CMD = struct.pack(">IHBH", TPM_RS_PW, 0, 0, 0)
_PW_AUTH_AREA = struct.pack(">I", len(_PW_AUTH_CMD)) + _PW_AUTH_CMD

# Framed request/response header for optional userspace /dev/apple-sep* sealing device.
_SEP_DEV_MAGIC = b"SEPS"
_SEP_DEV_OP_SEAL = 1
_SEP_DEV_OP_UNSEAL = 2

_BACKEND_DETAILS = {
    "tpm2": "TPM 2.0 sealed master key",
    "apple_sep": "Apple SEP hardware key",
    "secret_service": "OS Login Keyring (Secret Service)",
    "keyctl": "Linux kernel user keyring",
    "keyfile": "Local 0600 keyfile",
}

_ACTIVE_BACKEND_LOCK = threading.Lock()
_ACTIVE_BACKEND_BY_DIR: dict[str, str] = {}


class HardwareSecurityError(AppleError):
    """Raised when a hardware-sealed master key cannot be unsealed or initialized."""


class TPM2Error(HardwareSecurityError):
    """TPM 2.0 protocol or sealing error."""

    def __init__(self, message: str, *, rc: int | None = None):
        super().__init__(message)
        self.rc = rc


class SEPError(HardwareSecurityError):
    """Apple Silicon Secure Enclave Processor sealing error."""


@dataclasses.dataclass(frozen=True)
class HardwareSecurityInfo:
    """Snapshot of the local master-key protection backend and hardware availability."""

    backend: str  # "tpm2" | "apple_sep" | "secret_service" | "keyctl" | "keyfile"
    hardware_backed: bool  # True for "tpm2" and "apple_sep"
    tpm_available: bool
    sep_available: bool
    detail: str


# ---------------------------------------------------------------------------
# Key decoding, atomic 0600 file I/O, and secure wiping
# ---------------------------------------------------------------------------


def _decode_key(stored: bytes | str | None) -> bytes | None:
    if stored is None:
        return None
    raw = stored.encode() if isinstance(stored, str) else bytes(stored)
    if len(raw) == _KEY_SIZE:
        return raw
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    return key if len(key) == _KEY_SIZE else None


def _write_private_atomic(path: Path, data: bytes) -> None:
    """Write secret material atomically with 0600 permissions from creation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _secure_wipe_file(path: Path) -> None:
    """Overwrite a plaintext key file with random bytes and zeros, fsync, and unlink."""
    try:
        if not path.exists():
            return
        size = max(path.stat().st_size, 64)
        fd = os.open(path, os.O_WRONLY)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, os.urandom(size))
            os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"\x00" * size)
            os.fsync(fd)
        finally:
            os.close(fd)
        path.unlink(missing_ok=True)
    except OSError as e:
        logger.warning("could not securely wipe %s: %s", path, e)


def _has_existing_vault() -> bool:
    return any(
        f.exists()
        for f in (
            paths.session_file(),
            paths.vault_file(),
            paths.passkeys_file(),
            paths.aliases_file(),
        )
    )


def _hw_security_disabled() -> bool:
    return (os.environ.get("ICP_DISABLE_HW_SECURITY") or "").strip().lower() in ("1", "true", "yes")


def _config_dir_key() -> str:
    return str(paths.config_dir().resolve())


def _record_active_backend(backend: str) -> None:
    with _ACTIVE_BACKEND_LOCK:
        _ACTIVE_BACKEND_BY_DIR[_config_dir_key()] = backend


def reset_cached_backend() -> None:
    """Clear cached active backend state (primarily for unit tests)."""
    with _ACTIVE_BACKEND_LOCK:
        _ACTIVE_BACKEND_BY_DIR.clear()


# ---------------------------------------------------------------------------
# Hardware availability detection
# ---------------------------------------------------------------------------


def is_tpm_available() -> bool:
    """Return True if a Linux TPM 2.0 device node (/dev/tpmrm0 or /dev/tpm0) exists."""
    return os.path.exists(TPM_RM_DEVICE) or os.path.exists(TPM_RAW_DEVICE)


def accessible_tpm_device() -> str | None:
    """Return the path of a TPM 2.0 device node readable & writable by this user, or None."""
    for dev in (TPM_RM_DEVICE, TPM_RAW_DEVICE):
        if os.path.exists(dev) and os.access(dev, os.R_OK | os.W_OK):
            return dev
    return None


def _glob_matches(patterns: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        found.extend(sorted(glob.glob(pat)))
    return found


def is_sep_available() -> bool:
    """Return True if running on Apple Silicon with a detectable Secure Enclave (SEP)."""
    try:
        compat = Path(DT_COMPATIBLE_PATH).read_bytes()
    except OSError:
        return False
    if b"apple," not in compat.lower():
        return False
    return bool(
        _glob_matches(SEP_DT_GLOBS)
        or _glob_matches(SEP_DEV_GLOBS)
        or _glob_matches(SEP_DRIVER_GLOBS)
    )


def kernel_trusted_source() -> str | None:
    """Return Linux kernel trusted-keys trust source (e.g. 'tpm', 'sep') if exposed, else None."""
    try:
        val = Path(KERNEL_TRUSTED_SOURCE_PATH).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None
    return val.lower() if val else None


# ---------------------------------------------------------------------------
# Pure-Python TPM 2.0 Wire Protocol (zero external binary dependencies)
# ---------------------------------------------------------------------------


def _tpm2b(data: bytes) -> bytes:
    if len(data) > 0xFFFF:
        raise TPM2Error("TPM2B buffer exceeds 65535 bytes")
    return struct.pack(">H", len(data)) + data


def _read_tpm2b(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 2 > len(buf):
        raise TPM2Error("truncated TPM2B length field")
    (length,) = struct.unpack_from(">H", buf, offset)
    offset += 2
    if offset + length > len(buf):
        raise TPM2Error("truncated TPM2B data payload")
    return buf[offset : offset + length], offset + length


def _build_tpm_cmd(tag: int, command_code: int, body: bytes) -> bytes:
    size = 10 + len(body)
    return struct.pack(">HII", tag, size, command_code) + body


def _parse_tpm_resp(resp: bytes) -> tuple[int, bytes]:
    if len(resp) < 10:
        raise TPM2Error(f"short TPM2 response ({len(resp)} bytes)")
    tag, size, rc = struct.unpack_from(">HII", resp, 0)
    if size < 10 or size > len(resp):
        raise TPM2Error(f"invalid TPM2 response size {size} (buffer {len(resp)})")
    if rc != 0:
        raise TPM2Error(f"TPM2 command failed with rc=0x{rc:08x}", rc=rc)
    return tag, resp[10:size]


def build_create_primary_cmd(srk_type: str = "ecc_p256") -> bytes:
    """Build a ``TPM2_CreatePrimary`` command creating an SRK under ``TPM_RH_OWNER``."""
    in_sensitive = _tpm2b(struct.pack(">HH", 0, 0))  # empty userAuth + empty data
    if srk_type == "ecc_p256":
        public_area = struct.pack(
            ">HHIHHHHHHHHH",
            TPM_ALG_ECC,        # type
            TPM_ALG_SHA256,     # nameAlg
            SRK_OBJECT_ATTRS,   # objectAttributes
            0,                  # authPolicy.size
            TPM_ALG_AES,        # symmetric.algorithm
            128,                # symmetric.keyBits
            TPM_ALG_CFB,        # symmetric.mode
            TPM_ALG_NULL,       # scheme
            TPM_ECC_NIST_P256,  # curveID
            TPM_ALG_NULL,       # kdf
            0,                  # unique.x.size
            0,                  # unique.y.size
        )
    elif srk_type == "rsa2048":
        public_area = struct.pack(
            ">HHIHHHHHHIH",
            TPM_ALG_RSA,        # type
            TPM_ALG_SHA256,     # nameAlg
            SRK_OBJECT_ATTRS,   # objectAttributes
            0,                  # authPolicy.size
            TPM_ALG_AES,        # symmetric.algorithm
            128,                # symmetric.keyBits
            TPM_ALG_CFB,        # symmetric.mode
            TPM_ALG_NULL,       # scheme
            2048,               # keyBits
            0,                  # exponent (0 -> default 65537)
            0,                  # unique.rsa.size
        )
    else:
        raise ValueError(f"unsupported SRK type: {srk_type!r}")

    body = (
        struct.pack(">I", TPM_RH_OWNER)
        + _PW_AUTH_AREA
        + in_sensitive
        + _tpm2b(public_area)
        + struct.pack(">H", 0)  # outsideInfo (empty TPM2B_DATA)
        + struct.pack(">I", 0)  # creationPCR.count = 0
    )
    return _build_tpm_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, body)


def parse_create_primary_resp(resp: bytes) -> int:
    """Parse ``TPM2_CreatePrimary`` response and return ``objectHandle``."""
    _tag, body = _parse_tpm_resp(resp)
    if len(body) < 4:
        raise TPM2Error("truncated TPM2_CreatePrimary response (missing handle)")
    (handle,) = struct.unpack_from(">I", body, 0)
    return handle


def build_create_cmd(parent_handle: int, secret: bytes) -> bytes:
    """Build a ``TPM2_Create`` command sealing ``secret`` as a keyedhash data object."""
    if not (1 <= len(secret) <= 128):
        raise ValueError(f"TPM2 sealed secret length must be 1..128 bytes (got {len(secret)})")
    in_sensitive = _tpm2b(struct.pack(">H", 0) + _tpm2b(secret))
    public_area = struct.pack(
        ">HHIHHH",
        TPM_ALG_KEYEDHASH,  # type
        TPM_ALG_SHA256,     # nameAlg
        SEAL_OBJECT_ATTRS,  # objectAttributes
        0,                  # authPolicy.size
        TPM_ALG_NULL,       # parameters.keyedHashDetail.scheme
        0,                  # unique.keyedHash.size
    )
    body = (
        struct.pack(">I", parent_handle)
        + _PW_AUTH_AREA
        + in_sensitive
        + _tpm2b(public_area)
        + struct.pack(">H", 0)  # outsideInfo
        + struct.pack(">I", 0)  # creationPCR.count = 0
    )
    return _build_tpm_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE, body)


def parse_create_resp(resp: bytes) -> tuple[bytes, bytes]:
    """Parse ``TPM2_Create`` response and return ``(out_private, out_public)`` payloads."""
    tag, body = _parse_tpm_resp(resp)
    if tag == TPM_ST_SESSIONS:
        if len(body) < 4:
            raise TPM2Error("truncated TPM2_Create parameterSize")
        (param_size,) = struct.unpack_from(">I", body, 0)
        if 4 + param_size > len(body):
            raise TPM2Error("TPM2_Create parameterSize exceeds response body")
        params = body[4 : 4 + param_size]
    else:
        params = body
    out_private, off = _read_tpm2b(params, 0)
    out_public, _ = _read_tpm2b(params, off)
    if not out_private or not out_public:
        raise TPM2Error("empty outPrivate or outPublic in TPM2_Create response")
    return out_private, out_public


def build_load_cmd(parent_handle: int, out_private: bytes, out_public: bytes) -> bytes:
    """Build a ``TPM2_Load`` command loading a sealed object under ``parent_handle``."""
    body = (
        struct.pack(">I", parent_handle)
        + _PW_AUTH_AREA
        + _tpm2b(out_private)
        + _tpm2b(out_public)
    )
    return _build_tpm_cmd(TPM_ST_SESSIONS, TPM_CC_LOAD, body)


def parse_load_resp(resp: bytes) -> int:
    """Parse ``TPM2_Load`` response and return ``objectHandle``."""
    _tag, body = _parse_tpm_resp(resp)
    if len(body) < 4:
        raise TPM2Error("truncated TPM2_Load response (missing handle)")
    (handle,) = struct.unpack_from(">I", body, 0)
    return handle


def build_unseal_cmd(item_handle: int) -> bytes:
    """Build a ``TPM2_Unseal`` command returning the sealed sensitive data."""
    body = struct.pack(">I", item_handle) + _PW_AUTH_AREA
    return _build_tpm_cmd(TPM_ST_SESSIONS, TPM_CC_UNSEAL, body)


def parse_unseal_resp(resp: bytes) -> bytes:
    """Parse ``TPM2_Unseal`` response and return the unsealed plaintext bytes."""
    tag, body = _parse_tpm_resp(resp)
    if tag == TPM_ST_SESSIONS:
        if len(body) < 4:
            raise TPM2Error("truncated TPM2_Unseal parameterSize")
        (param_size,) = struct.unpack_from(">I", body, 0)
        if 4 + param_size > len(body):
            raise TPM2Error("TPM2_Unseal parameterSize exceeds response body")
        params = body[4 : 4 + param_size]
    else:
        params = body
    out_data, _ = _read_tpm2b(params, 0)
    return out_data


def build_flush_context_cmd(handle: int) -> bytes:
    """Build a ``TPM2_FlushContext`` command releasing a transient TPM handle."""
    return _build_tpm_cmd(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, struct.pack(">I", handle))


def _transact_tpm_device(device_path: str, cmd: bytes, timeout: float = SUBPROCESS_TIMEOUT) -> bytes:
    """Send one TPM 2.0 command over ``/dev/tpmrm0`` (or ``/dev/tpm0``) with a strict timeout."""
    fd = os.open(device_path, os.O_RDWR)
    try:
        return _transact_tpm_fd(fd, cmd, timeout=timeout)
    finally:
        os.close(fd)


def _transact_tpm_fd(fd: int, cmd: bytes, timeout: float = SUBPROCESS_TIMEOUT) -> bytes:
    deadline = time.monotonic() + timeout
    written = 0
    while written < len(cmd):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TPM2Error("TPM2 device write timed out")
        _, wready, _ = select.select([], [fd], [], rem)
        if not wready:
            raise TPM2Error("TPM2 device write timed out")
        n = os.write(fd, cmd[written:])
        if n <= 0:
            raise TPM2Error("TPM2 device short write")
        written += n

    buf = bytearray()
    expected: int | None = None
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TPM2Error("TPM2 device read timed out")
        rready, _, _ = select.select([fd], [], [], rem)
        if not rready:
            raise TPM2Error("TPM2 device read timed out")
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if expected is None and len(buf) >= 10:
            _, expected, _ = struct.unpack_from(">HII", buf, 0)
            if expected < 10 or expected > 65536:
                raise TPM2Error(f"TPM2 device returned invalid header size {expected}")
        if expected is not None and len(buf) >= expected:
            break
    return bytes(buf)


class TPM2RawClient:
    """Pure-Python TPM 2.0 seal/unseal client speaking directly to ``/dev/tpmrm0``."""

    def __init__(
        self,
        device_path: str = TPM_RM_DEVICE,
        *,
        transact: Callable[[bytes], bytes] | None = None,
        timeout: float = SUBPROCESS_TIMEOUT,
    ):
        self._device_path = device_path
        self._custom_transact = transact
        self._timeout = timeout
        self._fd: int | None = None

    def __enter__(self) -> "TPM2RawClient":
        if self._custom_transact is None:
            self._fd = os.open(self._device_path, os.O_RDWR)
        return self

    def __exit__(self, *_exc) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def _send(self, cmd: bytes) -> bytes:
        if self._custom_transact is not None:
            return self._custom_transact(cmd)
        if self._fd is not None:
            return _transact_tpm_fd(self._fd, cmd, timeout=self._timeout)
        return _transact_tpm_device(self._device_path, cmd, timeout=self._timeout)

    def _flush_best_effort(self, handle: int | None) -> None:
        if handle is None:
            return
        try:
            self._send(build_flush_context_cmd(handle))
        except Exception:
            pass

    def seal(self, secret: bytes, *, srk_type: str | None = None) -> tuple[str, bytes, bytes]:
        """Seal ``secret`` under an owner SRK. Returns ``(srk_type, out_private, out_public)``."""
        candidates = (srk_type,) if srk_type else ("ecc_p256", "rsa2048")
        last_err: Exception | None = None
        for kind in candidates:
            srk_handle: int | None = None
            try:
                resp = self._send(build_create_primary_cmd(kind))
                srk_handle = parse_create_primary_resp(resp)
                create_resp = self._send(build_create_cmd(srk_handle, secret))
                out_private, out_public = parse_create_resp(create_resp)
                return kind, out_private, out_public
            except (TPM2Error, OSError) as e:
                last_err = e
            finally:
                self._flush_best_effort(srk_handle)
        raise TPM2Error(f"TPM2 seal failed: {last_err}") from last_err

    def unseal(self, srk_type: str, out_private: bytes, out_public: bytes) -> bytes:
        """Re-derive the owner SRK, load the sealed object, and unseal the secret."""
        srk_handle: int | None = None
        item_handle: int | None = None
        try:
            srk_resp = self._send(build_create_primary_cmd(srk_type))
            srk_handle = parse_create_primary_resp(srk_resp)
            load_resp = self._send(build_load_cmd(srk_handle, out_private, out_public))
            item_handle = parse_load_resp(load_resp)
            unseal_resp = self._send(build_unseal_cmd(item_handle))
            return parse_unseal_resp(unseal_resp)
        finally:
            self._flush_best_effort(item_handle)
            self._flush_best_effort(srk_handle)


# ---------------------------------------------------------------------------
# TPM 2.0 Sealing Paths (A: raw /dev/tpmrm0, B: systemd-creds, C: tpm2-tools)
# ---------------------------------------------------------------------------


def _run_cmd(
    argv: list[str],
    *,
    input_bytes: bytes | None = None,
    timeout: float = SUBPROCESS_TIMEOUT,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _tpm2_raw_seal(key: bytes) -> dict | None:
    dev = accessible_tpm_device()
    if not dev:
        return None
    try:
        with TPM2RawClient(dev) as client:
            srk_type, out_priv, out_pub = client.seal(key)
        return {
            "version": 1,
            "method": "tpm2_raw",
            "srk": srk_type,
            "private_b64": base64.b64encode(out_priv).decode("ascii"),
            "public_b64": base64.b64encode(out_pub).decode("ascii"),
        }
    except (TPM2Error, OSError) as e:
        logger.debug("direct TPM2 seal via %s failed: %s", dev, e)
        return None


def _tpm2_raw_unseal(env: dict) -> bytes:
    dev = accessible_tpm_device()
    if not dev:
        raise TPM2Error("TPM2 device is not readable/writable by the current user")
    try:
        srk_type = str(env.get("srk") or "ecc_p256")
        out_priv = base64.b64decode(env["private_b64"], validate=True)
        out_pub = base64.b64decode(env["public_b64"], validate=True)
    except (KeyError, ValueError, binascii.Error) as e:
        raise TPM2Error(f"corrupt tpm2_raw envelope: {e}") from e
    try:
        with TPM2RawClient(dev) as client:
            return client.unseal(srk_type, out_priv, out_pub)
    except OSError as e:
        raise TPM2Error(f"TPM2 device I/O error: {e}") from e


def _systemd_creds_seal(key: bytes) -> dict | None:
    if not is_tpm_available():
        return None
    binary = shutil.which("systemd-creds")
    if not binary:
        return None
    # Always pass --no-ask-password so we never hang or trigger polkit/root prompts.
    for user_scope in (True, False):
        cmd = [binary, "encrypt", "--no-ask-password", "--name=icp-master-key", "--with-key=tpm2"]
        if user_scope:
            cmd.append("--user")
        cmd.extend(["-", "-"])
        try:
            res = _run_cmd(cmd, input_bytes=key, timeout=SUBPROCESS_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if res.returncode == 0 and res.stdout:
            return {
                "version": 1,
                "method": "systemd_creds",
                "user_scope": user_scope,
                "blob_b64": base64.b64encode(res.stdout).decode("ascii"),
            }
    return None


def _systemd_creds_unseal(env: dict) -> bytes:
    binary = shutil.which("systemd-creds")
    if not binary:
        raise TPM2Error("systemd-creds binary not found")
    try:
        blob = base64.b64decode(env["blob_b64"], validate=True)
    except (KeyError, ValueError, binascii.Error) as e:
        raise TPM2Error(f"corrupt systemd_creds envelope: {e}") from e
    user_scope = bool(env.get("user_scope", True))
    cmd = [binary, "decrypt", "--no-ask-password", "--name=icp-master-key"]
    if user_scope:
        cmd.append("--user")
    cmd.extend(["-", "-"])
    try:
        res = _run_cmd(cmd, input_bytes=blob, timeout=SUBPROCESS_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise TPM2Error(f"systemd-creds decrypt failed: {e}") from e
    if res.returncode != 0:
        raise TPM2Error(f"systemd-creds decrypt exited with code {res.returncode}")
    return res.stdout


def _tpm2_tools_binaries() -> tuple[str, str, str, str] | None:
    bins = tuple(
        shutil.which(name)
        for name in ("tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal")
    )
    if all(bins):
        return bins  # type: ignore[return-value]
    return None


def _tpm2_tools_seal(key: bytes) -> dict | None:
    if not accessible_tpm_device():
        return None
    bins = _tpm2_tools_binaries()
    if not bins:
        return None
    createprimary, create, _load, _unseal = bins
    try:
        with tempfile.TemporaryDirectory(prefix="icp-tpm2-") as tmp:
            os.chmod(tmp, 0o700)
            prim_ctx = os.path.join(tmp, "primary.ctx")
            pub_path = os.path.join(tmp, "seal.pub")
            priv_path = os.path.join(tmp, "seal.priv")
            srk_alg = "ecc"
            r1 = _run_cmd([createprimary, "-Q", "-C", "o", "-G", srk_alg, "-c", prim_ctx])
            if r1.returncode != 0:
                srk_alg = "rsa"
                r1 = _run_cmd([createprimary, "-Q", "-C", "o", "-G", srk_alg, "-c", prim_ctx])
                if r1.returncode != 0:
                    return None
            r2 = _run_cmd(
                [create, "-Q", "-C", prim_ctx, "-i", "-", "-u", pub_path, "-r", priv_path],
                input_bytes=key,
            )
            if r2.returncode != 0:
                return None
            priv_bytes = Path(priv_path).read_bytes()
            pub_bytes = Path(pub_path).read_bytes()
            return {
                "version": 1,
                "method": "tpm2_tools",
                "srk": srk_alg,
                "private_b64": base64.b64encode(priv_bytes).decode("ascii"),
                "public_b64": base64.b64encode(pub_bytes).decode("ascii"),
            }
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.debug("tpm2-tools seal failed: %s", e)
        return None


def _tpm2_tools_unseal(env: dict) -> bytes:
    if not accessible_tpm_device():
        raise TPM2Error("TPM2 device is not readable/writable for tpm2-tools")
    bins = _tpm2_tools_binaries()
    if not bins:
        raise TPM2Error("tpm2-tools binaries not available")
    createprimary, _create, load, unseal = bins
    try:
        srk_alg = str(env.get("srk") or "ecc")
        priv_bytes = base64.b64decode(env["private_b64"], validate=True)
        pub_bytes = base64.b64decode(env["public_b64"], validate=True)
    except (KeyError, ValueError, binascii.Error) as e:
        raise TPM2Error(f"corrupt tpm2_tools envelope: {e}") from e
    try:
        with tempfile.TemporaryDirectory(prefix="icp-tpm2-") as tmp:
            os.chmod(tmp, 0o700)
            prim_ctx = os.path.join(tmp, "primary.ctx")
            pub_path = os.path.join(tmp, "seal.pub")
            priv_path = os.path.join(tmp, "seal.priv")
            seal_ctx = os.path.join(tmp, "seal.ctx")
            Path(priv_path).write_bytes(priv_bytes)
            Path(pub_path).write_bytes(pub_bytes)
            r1 = _run_cmd([createprimary, "-Q", "-C", "o", "-G", srk_alg, "-c", prim_ctx])
            if r1.returncode != 0:
                raise TPM2Error(f"tpm2_createprimary failed ({r1.returncode})")
            r2 = _run_cmd(
                [load, "-Q", "-C", prim_ctx, "-u", pub_path, "-r", priv_path, "-c", seal_ctx]
            )
            if r2.returncode != 0:
                raise TPM2Error(f"tpm2_load failed ({r2.returncode})")
            r3 = _run_cmd([unseal, "-c", seal_ctx])
            if r3.returncode != 0:
                raise TPM2Error(f"tpm2_unseal failed ({r3.returncode})")
            return r3.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        raise TPM2Error(f"tpm2-tools unseal failed: {e}") from e


def tpm2_unseal_from_file(path: Path | None = None) -> bytes:
    """Unseal the 32-byte master key from ``master.key.tpm2``."""
    target = path or paths.tpm_key_file()
    if not target.exists():
        raise TPM2Error(f"TPM2 sealed key file not found: {target}")
    try:
        env = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise TPM2Error(f"cannot parse {target}: {e}") from e
    if not isinstance(env, dict):
        raise TPM2Error(f"invalid TPM2 key envelope in {target}")

    method = env.get("method")
    if method == "tpm2_raw":
        raw = _tpm2_raw_unseal(env)
    elif method == "systemd_creds":
        raw = _systemd_creds_unseal(env)
    elif method == "tpm2_tools":
        raw = _tpm2_tools_unseal(env)
    elif method == "kernel_trusted":
        raw = _kernel_trusted_unseal(env)
    else:
        raise TPM2Error(f"unknown TPM2 sealing method: {method!r}")

    key = _decode_key(raw)
    if key is None:
        raise TPM2Error(f"TPM2 unseal returned invalid key length ({len(raw)} bytes)")
    return key


def tpm2_seal_to_file(key: bytes, path: Path | None = None) -> bool:
    """Attempt to seal ``key`` via TPM 2.0 into ``master.key.tpm2`` (0600) and verify round-trip."""
    if _hw_security_disabled() or len(key) != _KEY_SIZE:
        return False
    target = path or paths.tpm_key_file()
    for seal_fn in (
        _tpm2_raw_seal,
        _systemd_creds_seal,
        _tpm2_tools_seal,
    ):
        env = seal_fn(key)
        if env is None:
            continue
        payload = json.dumps(env, separators=(",", ":")).encode("utf-8") + b"\n"
        _write_private_atomic(target, payload)
        try:
            verified = tpm2_unseal_from_file(target)
        except HardwareSecurityError as e:
            logger.warning("TPM2 round-trip verification failed for %s: %s", env.get("method"), e)
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            continue
        if verified == key:
            return True
        logger.warning("TPM2 round-trip mismatch for %s; discarding blob", env.get("method"))
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
    return False


# ---------------------------------------------------------------------------
# Apple Silicon SEP Sealing Paths
# ---------------------------------------------------------------------------


def _sep_helper_binary() -> str | None:
    override = (os.environ.get("ICP_SEP_HELPER") or "").strip()
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        return None
    return shutil.which("apple-sep-tool")


def _accessible_sep_device() -> str | None:
    for dev in _glob_matches(SEP_DEV_GLOBS):
        if os.path.exists(dev) and os.access(dev, os.R_OK | os.W_OK):
            return dev
    return None


def _sep_tool_seal(key: bytes) -> dict | None:
    tool = _sep_helper_binary()
    if not tool:
        return None
    try:
        res = _run_cmd([tool, "seal"], input_bytes=key, timeout=SUBPROCESS_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.debug("apple-sep-tool seal failed: %s", e)
        return None
    if res.returncode != 0 or not res.stdout:
        return None
    return {
        "version": 1,
        "method": "sep_tool",
        "blob_b64": base64.b64encode(res.stdout).decode("ascii"),
    }


def _sep_tool_unseal(env: dict) -> bytes:
    tool = _sep_helper_binary()
    if not tool:
        raise SEPError("Apple SEP helper (apple-sep-tool / ICP_SEP_HELPER) is unavailable")
    try:
        blob = base64.b64decode(env["blob_b64"], validate=True)
    except (KeyError, ValueError, binascii.Error) as e:
        raise SEPError(f"corrupt sep_tool envelope: {e}") from e
    try:
        res = _run_cmd([tool, "unseal"], input_bytes=blob, timeout=SUBPROCESS_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SEPError(f"Apple SEP helper unseal failed: {e}") from e
    if res.returncode != 0:
        raise SEPError(f"Apple SEP helper unseal exited with code {res.returncode}")
    return res.stdout


def _sep_device_transact(dev: str, op: int, payload: bytes) -> bytes:
    req = _SEP_DEV_MAGIC + struct.pack(">II", op, len(payload)) + payload
    fd = os.open(dev, os.O_RDWR)
    try:
        deadline = time.monotonic() + SUBPROCESS_TIMEOUT
        os.write(fd, req)
        rem = max(0.01, deadline - time.monotonic())
        rready, _, _ = select.select([fd], [], [], rem)
        if not rready:
            raise SEPError("Apple SEP device read timed out")
        resp = os.read(fd, 4096)
    finally:
        os.close(fd)
    if len(resp) < 12 or resp[:4] != _SEP_DEV_MAGIC:
        raise SEPError("unexpected response from Apple SEP device")
    status, length = struct.unpack_from(">II", resp, 4)
    if status != 0 or 12 + length > len(resp):
        raise SEPError(f"Apple SEP device returned status={status}")
    return resp[12 : 12 + length]


def _sep_device_seal(key: bytes) -> dict | None:
    dev = _accessible_sep_device()
    if not dev:
        return None
    try:
        blob = _sep_device_transact(dev, _SEP_DEV_OP_SEAL, key)
    except (SEPError, OSError) as e:
        logger.debug("Apple SEP device seal via %s failed: %s", dev, e)
        return None
    if not blob:
        return None
    return {
        "version": 1,
        "method": "sep_device",
        "device": dev,
        "blob_b64": base64.b64encode(blob).decode("ascii"),
    }


def _sep_device_unseal(env: dict) -> bytes:
    dev = str(env.get("device") or "") or _accessible_sep_device() or ""
    if not dev or not (os.path.exists(dev) and os.access(dev, os.R_OK | os.W_OK)):
        raise SEPError("Apple SEP device is not accessible")
    try:
        blob = base64.b64decode(env["blob_b64"], validate=True)
    except (KeyError, ValueError, binascii.Error) as e:
        raise SEPError(f"corrupt sep_device envelope: {e}") from e
    try:
        return _sep_device_transact(dev, _SEP_DEV_OP_UNSEAL, blob)
    except OSError as e:
        raise SEPError(f"Apple SEP device I/O error: {e}") from e


def _kernel_trusted_desc(source: str) -> str:
    digest = hashlib.sha256(_config_dir_key().encode("utf-8")).hexdigest()[:16]
    return f"icp-trusted-{source}-{digest}"


def _kernel_trusted_seal(expected_source: str) -> tuple[bytes, dict] | None:
    """Create a hardware-backed Linux kernel ``trusted`` key (source ``sep`` or ``tpm``).

    Only succeeds if the kernel/driver actually exposes distinct 32-byte unsealed key material
    on ``load`` (never derives secrets solely from the public on-disk sealed blob).
    """
    if kernel_trusted_source() != expected_source:
        return None
    keyctl = shutil.which("keyctl")
    if not keyctl:
        return None
    desc = _kernel_trusted_desc(expected_source)
    try:
        r_add = _run_cmd([keyctl, "add", "trusted", desc, "new 32", "@u"])
        if r_add.returncode != 0:
            return None
        key_id = r_add.stdout.decode("ascii", errors="ignore").strip()
        if not key_id.isdigit():
            return None
        r_pipe = _run_cmd([keyctl, "pipe", key_id])
        if r_pipe.returncode != 0 or not r_pipe.stdout.strip():
            return None
        blob_hex = r_pipe.stdout.decode("ascii", errors="ignore").strip()
        env = {
            "version": 1,
            "method": "kernel_trusted",
            "source": expected_source,
            "desc": desc,
            "blob_hex": blob_hex,
        }
        key = _kernel_trusted_unseal(env)
        if _decode_key(key) is None:
            return None
        return key, env
    except (OSError, subprocess.TimeoutExpired, HardwareSecurityError):
        return None


def _kernel_trusted_unseal(env: dict) -> bytes:
    keyctl = shutil.which("keyctl")
    if not keyctl:
        raise HardwareSecurityError("keyctl binary not found for kernel trusted key")
    desc = str(env.get("desc") or "")
    blob_hex = str(env.get("blob_hex") or "").strip()
    if not desc or not blob_hex:
        raise HardwareSecurityError("corrupt kernel_trusted envelope")
    try:
        r_load = _run_cmd([keyctl, "add", "trusted", desc, f"load {blob_hex}", "@u"])
        if r_load.returncode != 0:
            raise HardwareSecurityError(f"keyctl trusted load failed ({r_load.returncode})")
        key_id = r_load.stdout.decode("ascii", errors="ignore").strip()
        r_read = _run_cmd([keyctl, "pipe", key_id])
        if r_read.returncode != 0:
            raise HardwareSecurityError(f"keyctl trusted read failed ({r_read.returncode})")
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HardwareSecurityError(f"keyctl trusted unseal error: {e}") from e

    # Security guard: standard Linux kernel trusted keys echo back the public sealed blob hex.
    # Only accept if the driver returned a distinct 32-byte key (raw or base64).
    out = r_read.stdout
    if out.strip().decode("ascii", errors="ignore") == blob_hex:
        raise HardwareSecurityError(
            "kernel trusted key does not export userspace key material; falling back"
        )
    key = _decode_key(out)
    if key is None:
        raise HardwareSecurityError("kernel trusted key did not yield a valid 32-byte key")
    return key


def sep_unseal_from_file(path: Path | None = None) -> bytes:
    """Unseal the 32-byte master key from ``master.key.sep``."""
    target = path or paths.sep_key_file()
    if not target.exists():
        raise SEPError(f"Apple SEP sealed key file not found: {target}")
    try:
        env = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SEPError(f"cannot parse {target}: {e}") from e
    if not isinstance(env, dict):
        raise SEPError(f"invalid Apple SEP key envelope in {target}")

    method = env.get("method")
    if method == "sep_tool":
        raw = _sep_tool_unseal(env)
    elif method == "sep_device":
        raw = _sep_device_unseal(env)
    elif method == "kernel_trusted":
        raw = _kernel_trusted_unseal(env)
    else:
        raise SEPError(f"unknown Apple SEP sealing method: {method!r}")

    key = _decode_key(raw)
    if key is None:
        raise SEPError(f"Apple SEP unseal returned invalid key length ({len(raw)} bytes)")
    return key


def sep_seal_to_file(key: bytes, path: Path | None = None) -> bool:
    """Attempt to seal ``key`` via Apple SEP into ``master.key.sep`` (0600) and verify round-trip."""
    if _hw_security_disabled() or len(key) != _KEY_SIZE:
        return False
    # Only engage SEP sealing when Apple Silicon SEP is present or explicitly configured.
    if not is_sep_available() and not (os.environ.get("ICP_SEP_HELPER") or "").strip():
        return False
    target = path or paths.sep_key_file()
    for seal_fn in (_sep_tool_seal, _sep_device_seal):
        env = seal_fn(key)
        if env is None:
            continue
        payload = json.dumps(env, separators=(",", ":")).encode("utf-8") + b"\n"
        _write_private_atomic(target, payload)
        try:
            verified = sep_unseal_from_file(target)
        except HardwareSecurityError as e:
            logger.warning("Apple SEP round-trip verification failed for %s: %s", env.get("method"), e)
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            continue
        if verified == key:
            return True
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
    return False


def _sep_create_via_kernel_trusted(path: Path | None = None) -> bytes | None:
    if _hw_security_disabled() or not is_sep_available():
        return None
    res = _kernel_trusted_seal("sep")
    if res is None:
        return None
    key, env = res
    target = path or paths.sep_key_file()
    payload = json.dumps(env, separators=(",", ":")).encode("utf-8") + b"\n"
    _write_private_atomic(target, payload)
    return key


# ---------------------------------------------------------------------------
# Linux kernel user keyring (@u) via keyctl
# ---------------------------------------------------------------------------


def _keyctl_user_desc() -> str:
    digest = hashlib.sha256(_config_dir_key().encode("utf-8")).hexdigest()[:16]
    return f"icp:master-key:{digest}"


def keyctl_available() -> bool:
    return shutil.which("keyctl") is not None


def keyctl_load_user_key() -> bytes | None:
    """Load an existing 32-byte master key from the Linux kernel user keyring (@u)."""
    keyctl = shutil.which("keyctl")
    if not keyctl:
        return None
    try:
        res = _run_cmd([keyctl, "search", "@u", "user", _keyctl_user_desc()], timeout=2.0)
        if res.returncode != 0:
            return None
        key_id = res.stdout.decode("ascii", errors="ignore").strip()
        if not key_id.isdigit():
            return None
        pipe = _run_cmd([keyctl, "pipe", key_id], timeout=2.0)
        if pipe.returncode != 0:
            return None
        return _decode_key(pipe.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def keyctl_store_user_key(key: bytes) -> bool:
    """Store a 32-byte master key in the Linux kernel user keyring (@u) via stdin (padd)."""
    if len(key) != _KEY_SIZE:
        return False
    keyctl = shutil.which("keyctl")
    if not keyctl:
        return False
    try:
        res = _run_cmd(
            [keyctl, "padd", "user", _keyctl_user_desc(), "@u"],
            input_bytes=base64.b64encode(key),
            timeout=2.0,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def keyctl_clear_user_key() -> bool:
    """Remove this config dir's master key from the Linux kernel user keyring (@u)."""
    keyctl = shutil.which("keyctl")
    if not keyctl:
        return False
    try:
        res = _run_cmd([keyctl, "search", "@u", "user", _keyctl_user_desc()], timeout=2.0)
        if res.returncode != 0:
            return False
        key_id = res.stdout.decode("ascii", errors="ignore").strip()
        if not key_id.isdigit():
            return False
        inv = _run_cmd([keyctl, "invalidate", key_id], timeout=2.0)
        return inv.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _volatile_keyctl_enabled(override: bool | None) -> bool:
    if override is not None:
        return override
    return (os.environ.get("ICP_KEYCTL_USER_KEYRING") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


# ---------------------------------------------------------------------------
# Master-key resolution, migration, and status reporting
# ---------------------------------------------------------------------------


def _read_fallback_key_file() -> bytes | None:
    f = paths.fallback_key_file()
    if not f.exists():
        return None
    try:
        return _decode_key(f.read_bytes())
    except OSError:
        return None


def _write_fallback_key_file(key: bytes) -> None:
    f = paths.fallback_key_file()
    _write_private_atomic(f, base64.b64encode(key))
    logger.warning("Stored master key at %s (0600) - less safe than hardware or keyring", f)


def _default_secret_service_fn(*, create: bool) -> bytes | None:
    from . import session as _session

    return _session._key_from_secret_service(create=create)


def resolve_master_key(
    *,
    create: bool = True,
    secret_service_fn: Callable[..., bytes | None] | None = None,
    allow_volatile_keyctl: bool | None = None,
) -> tuple[bytes, str]:
    """Return ``(key_32_bytes, backend_name)`` following the hardware-first priority chain.

    Priority order:
      ``tpm2`` -> ``apple_sep`` -> ``secret_service`` -> ``keyctl`` -> ``keyfile``

    Never orphans an existing vault:
      - If ``master.key.tpm2`` or ``master.key.sep`` exists, unseals strictly from it.
      - If any encrypted vault file already exists, never generates a replacement key.
      - On fresh vault creation (no existing vault), seals into hardware when available
        and securely wipes any plaintext ``master.key`` fallback file.
    """
    ss_fn = secret_service_fn or _default_secret_service_fn

    # 1. Existing TPM 2.0 sealed key takes absolute precedence.
    tpm_file = paths.tpm_key_file()
    if tpm_file.exists():
        key = tpm2_unseal_from_file(tpm_file)
        _record_active_backend("tpm2")
        return key, "tpm2"

    # 2. Existing Apple SEP sealed key takes absolute precedence.
    sep_file = paths.sep_key_file()
    if sep_file.exists():
        key = sep_unseal_from_file(sep_file)
        _record_active_backend("apple_sep")
        return key, "apple_sep"

    has_vault = _has_existing_vault()
    effective_create = bool(create and not has_vault)

    # 3. Check existing keys across non-hardware tiers without creating anything yet.
    ss_key = ss_fn(create=False)
    if ss_key is not None:
        _record_active_backend("secret_service")
        return ss_key, "secret_service"

    kc_key = keyctl_load_user_key()
    if kc_key is not None:
        _record_active_backend("keyctl")
        return kc_key, "keyctl"

    file_key = _read_fallback_key_file()
    if file_key is not None:
        # If this is a fresh vault (no encrypted vault files yet) and hardware sealing is
        # available, seamlessly seal the key into hardware and wipe the plaintext keyfile.
        if effective_create:
            if tpm2_seal_to_file(file_key):
                _secure_wipe_file(paths.fallback_key_file())
                _record_active_backend("tpm2")
                return file_key, "tpm2"
            if sep_seal_to_file(file_key):
                _secure_wipe_file(paths.fallback_key_file())
                _record_active_backend("apple_sep")
                return file_key, "apple_sep"
        _record_active_backend("keyfile")
        return file_key, "keyfile"

    if not effective_create:
        raise HardwareSecurityError(
            "The existing ICP master key is unavailable. If the key is lost, "
            "run `icp logout`, then `icp login` to sign in again."
        )

    # 4. Fresh vault creation: try backends in strict priority order.
    fresh_key = nacl.utils.random(_KEY_SIZE)

    # 4a. TPM 2.0
    if tpm2_seal_to_file(fresh_key):
        _secure_wipe_file(paths.fallback_key_file())
        _record_active_backend("tpm2")
        return fresh_key, "tpm2"

    # 4b. Apple SEP (tool / device / kernel trusted sep)
    if sep_seal_to_file(fresh_key):
        _secure_wipe_file(paths.fallback_key_file())
        _record_active_backend("apple_sep")
        return fresh_key, "apple_sep"
    trusted_sep_key = _sep_create_via_kernel_trusted()
    if trusted_sep_key is not None:
        _secure_wipe_file(paths.fallback_key_file())
        _record_active_backend("apple_sep")
        return trusted_sep_key, "apple_sep"

    # 4c. OS Login Keyring (Secret Service)
    created_ss = ss_fn(create=True)
    if created_ss is not None:
        _record_active_backend("secret_service")
        return created_ss, "secret_service"

    # 4d. Linux kernel user keyring (@u) — volatile memory-only tier above raw keyfile.
    # Enabled on creation when explicitly opted-in (ICP_KEYCTL_USER_KEYRING=1 or param) so
    # unattended headless vaults aren't unexpectedly orphaned on reboot.
    if _volatile_keyctl_enabled(allow_volatile_keyctl) and keyctl_store_user_key(fresh_key):
        _record_active_backend("keyctl")
        return fresh_key, "keyctl"

    # 4e. Local 0600 keyfile fallback.
    _write_fallback_key_file(fresh_key)
    _record_active_backend("keyfile")
    return fresh_key, "keyfile"


def upgrade_to_hardware_key(
    *,
    secret_service_fn: Callable[..., bytes | None] | None = None,
) -> tuple[bool, HardwareSecurityInfo]:
    """Migrate an existing master key into TPM 2.0 or Apple SEP without re-encrypting the vault.

    Seals the exact existing 32-byte master key, verifies an unseal round-trip, and only then
    securely wipes ``master.key``. If hardware sealing is unavailable, leaves the vault untouched.
    """
    key, current_backend = resolve_master_key(create=False, secret_service_fn=secret_service_fn)
    if current_backend in ("tpm2", "apple_sep"):
        return True, get_security_info()

    if tpm2_seal_to_file(key):
        _secure_wipe_file(paths.fallback_key_file())
        _record_active_backend("tpm2")
        return True, get_security_info()

    if sep_seal_to_file(key):
        _secure_wipe_file(paths.fallback_key_file())
        _record_active_backend("apple_sep")
        return True, get_security_info()

    return False, get_security_info()


def _probe_secret_service_noninteractive() -> bool:
    """Return True if an unlocked Secret Service already holds the ICP master key (never prompts)."""
    if not (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or "").strip():
        return False
    try:
        import secretstorage
        from jeepney import DBusAddress, new_method_call
    except Exception:
        return False
    try:
        conn = secretstorage.dbus_init()
        # Check NameHasOwner first so we never trigger a slow D-Bus service
        # auto-activation hang on headless/isolated sessions without a keyring.
        dbus_addr = DBusAddress("/org/freedesktop/DBus", bus_name="org.freedesktop.DBus", interface="org.freedesktop.DBus")
        reply = conn.send_and_get_reply(new_method_call(dbus_addr, "NameHasOwner", "s", ("org.freedesktop.secrets",)), timeout=1.0)
        if not reply or not reply.body or not reply.body[0]:
            return False
        coll = secretstorage.get_default_collection(conn)
        if coll.is_locked():
            return False
        for item in coll.search_items({"application": "icp", "type": "master-key"}):
            if _decode_key(item.get_secret()) is not None:
                return True
    except Exception:
        return False
    return False


def get_security_info(
    *,
    secret_service_check_fn: Callable[[], bool] | None = None,
) -> HardwareSecurityInfo:
    """Return the active master-key backend and hardware availability (fast, non-interactive)."""
    tpm_avail = is_tpm_available()
    sep_avail = is_sep_available()

    backend: str | None = None

    # Sealed hardware files on disk are authoritative.
    if paths.tpm_key_file().exists():
        backend = "tpm2"
    elif paths.sep_key_file().exists():
        backend = "apple_sep"
    else:
        with _ACTIVE_BACKEND_LOCK:
            cached = _ACTIVE_BACKEND_BY_DIR.get(_config_dir_key())
        if cached == "keyfile" and paths.fallback_key_file().exists():
            backend = "keyfile"
        elif cached in ("secret_service", "keyctl"):
            backend = cached

    if backend is None:
        ss_check = secret_service_check_fn or _probe_secret_service_noninteractive
        if ss_check():
            backend = "secret_service"
        elif keyctl_load_user_key() is not None:
            backend = "keyctl"
        elif paths.fallback_key_file().exists():
            backend = "keyfile"
        else:
            # Uninitialized vault: report the best currently usable backend or keyfile.
            if not _hw_security_disabled() and accessible_tpm_device() is not None:
                backend = "tpm2"
            elif not _hw_security_disabled() and sep_avail and (
                _sep_helper_binary() is not None or _accessible_sep_device() is not None
            ):
                backend = "apple_sep"
            else:
                backend = "keyfile"

    hardware_backed = backend in ("tpm2", "apple_sep")
    detail = _BACKEND_DETAILS.get(backend, backend)
    return HardwareSecurityInfo(
        backend=backend,
        hardware_backed=hardware_backed,
        tpm_available=tpm_avail,
        sep_available=sep_avail,
        detail=detail,
    )
