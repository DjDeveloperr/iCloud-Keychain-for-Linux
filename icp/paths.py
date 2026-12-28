"""Filesystem locations. Everything lives under $XDG_CONFIG_HOME/icp."""

import os
from pathlib import Path


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    d = Path(base) / "icp"
    d.mkdir(parents=True, exist_ok=True)
    # Tokens and identity are sensitive; keep the directory private.
    os.chmod(d, 0o700)
    return d


def data_dir() -> Path:
    """Directory holding encrypted vault artifacts and sealed master-key blobs."""
    return config_dir()


def device_file() -> Path:
    return config_dir() / "device.json"


def session_file() -> Path:
    return config_dir() / "session.enc"


def fallback_key_file() -> Path:
    return config_dir() / "master.key"


def tpm_key_file() -> Path:
    return data_dir() / "master.key.tpm2"


def sep_key_file() -> Path:
    return data_dir() / "master.key.sep"


def vault_file() -> Path:
    return config_dir() / "vault.enc"


def passkeys_file() -> Path:
    return config_dir() / "passkeys.enc"


def aliases_file() -> Path:
    return config_dir() / "aliases.enc"


def daemon_config_file() -> Path:
    return config_dir() / "daemon.json"


def daemon_socket_path() -> Path:
    override = (
        os.environ.get("ICP_KEYCHAIN_SOCKET")
        or os.environ.get("ICP_ORION_SOCKET")
        or ""
    ).strip()
    if override:
        return Path(override)
    runtime_dir = (os.environ.get("XDG_RUNTIME_DIR") or "").strip()
    if runtime_dir and os.path.isdir(runtime_dir):
        return Path(runtime_dir) / "icp-orion.sock"
    return Path(f"/tmp/icp-orion-{os.getuid()}.sock")


def daemon_socket_alias_path() -> Path:
    """Generic keychain socket alias pointing at the active daemon socket."""
    runtime_dir = (os.environ.get("XDG_RUNTIME_DIR") or "").strip()
    if runtime_dir and os.path.isdir(runtime_dir):
        return Path(runtime_dir) / "icp-keychain.sock"
    return Path(f"/tmp/icp-keychain-{os.getuid()}.sock")


def sync_lock_file() -> Path:
    return config_dir() / "sync.lock"


def sync_attempt_file() -> Path:
    return config_dir() / "sync.attempt"
