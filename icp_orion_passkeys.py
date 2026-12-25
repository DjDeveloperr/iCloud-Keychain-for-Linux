#!/usr/bin/env python3
"""Read-only iCloud Passkeys helper for Orion.

Keeps passkey private keys isolated from the browser process:
  - `list --rp-id <rpId>`: prints JSON array of matching passkey metadata (NO private keys)
  - `sign --rp-id <rpId> --credential-id <b64url> --client-data-json <b64url>`:
      signs the WebAuthn assertion in this helper process and prints
      `{credentialId, authenticatorData, signature, userHandle}` (all base64url)
  - `available`: prints `{"available": bool, "count": int}`
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Ensure the icp package from this repo is importable regardless of cwd.
_REPO_DIR = Path(__file__).resolve().parent
if str(_REPO_DIR) not in sys.path:
    sys.path.insert(0, str(_REPO_DIR))

from icp import paths  # noqa: E402
from icp.vault.passkeys import (  # noqa: E402
    b64url_decode,
    load_passkeys,
    normalize_rp_id,
)


def _cmd_list(args: argparse.Namespace) -> int:
    rp_id = normalize_rp_id(args.rp_id)
    if not rp_id:
        sys.stderr.write("error: missing or invalid --rp-id\n")
        return 2
    store = load_passkeys(strict=False)
    matches = [pk.public_dict() for pk in store.match(rp_id)]
    sys.stdout.write(json.dumps(matches, separators=(",", ":")))
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    rp_id = normalize_rp_id(args.rp_id)
    if not rp_id:
        sys.stderr.write("error: missing or invalid --rp-id\n")
        return 2
    try:
        cred_id = b64url_decode(args.credential_id)
        client_data_json = b64url_decode(args.client_data_json)
    except ValueError as e:
        sys.stderr.write(f"error: {e}\n")
        return 2
    if not cred_id or not client_data_json:
        sys.stderr.write("error: empty credential-id or client-data-json\n")
        return 2

    try:
        client_data = json.loads(client_data_json.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        sys.stderr.write("error: client-data-json is not valid UTF-8 JSON\n")
        return 2
    if not isinstance(client_data, dict) or client_data.get("type") != "webauthn.get":
        sys.stderr.write("error: client-data-json type must be webauthn.get\n")
        return 2

    try:
        store = load_passkeys(strict=True)
    except Exception:
        sys.stderr.write("error: unable to read passkeys store\n")
        return 1

    pk = store.get(rp_id, cred_id)
    if pk is None:
        sys.stderr.write("error: passkey not found for rpId\n")
        return 1

    try:
        assertion = pk.sign_assertion(client_data_json)
    except Exception:
        sys.stderr.write("error: failed to sign assertion\n")
        return 1

    sys.stdout.write(json.dumps(assertion, separators=(",", ":")))
    return 0


def _cmd_available(_args: argparse.Namespace) -> int:
    f = paths.passkeys_file()
    if not f.exists():
        sys.stdout.write(json.dumps({"available": False, "count": 0}, separators=(",", ":")))
        return 0
    try:
        store = load_passkeys(strict=True)
    except Exception:
        sys.stdout.write(json.dumps({"available": False, "count": 0}, separators=(",", ":")))
        return 0
    sys.stdout.write(json.dumps({"available": True, "count": len(store)}, separators=(",", ":")))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="icp-orion-passkeys",
        description="Read-only iCloud Passkeys helper for Orion",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="list matching passkey metadata for an RP ID")
    p_list.add_argument("--rp-id", required=True, help="WebAuthn Relying Party ID")
    p_list.set_defaults(func=_cmd_list)

    p_sign = sub.add_parser("sign", help="sign a WebAuthn assertion for a passkey")
    p_sign.add_argument("--rp-id", required=True, help="WebAuthn Relying Party ID")
    p_sign.add_argument("--credential-id", required=True, help="base64url credentialId")
    p_sign.add_argument("--client-data-json", required=True, help="base64url clientDataJSON")
    p_sign.set_defaults(func=_cmd_sign)

    p_avail = sub.add_parser("available", help="check if encrypted passkeys store is ready")
    p_avail.set_defaults(func=_cmd_available)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
