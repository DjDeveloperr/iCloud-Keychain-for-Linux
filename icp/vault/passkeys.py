"""Read-only iCloud Passkeys (`com.apple.webkit.webauthn`) model, encrypted store, and
WebAuthn assertion signing.

Apple syncs iCloud Keychain passkeys as private key records (`class="keys"`, `kcls=1`,
`agrp="com.apple.webkit.webauthn"`):
  - `v_Data`: 97-byte X9.63 NIST P-256 private key `0x04 || X(32) || Y(32) || D(32)`
  - `klbl` (and `alis`): 20-byte `SHA1(v_Data[:65])`, used as the WebAuthn credential ID
  - `labl`: lowercase Relying Party ID (`rpId`)
  - `atag`: CBOR map `{"id": bytes (userHandle), "name": str (userName),
    "displayName": str (displayName), ...}`

Persisted encrypted in `$XDG_CONFIG_HOME/icp/passkeys.enc` (mode 0600) using the same
libsodium SecretBox + keyring master key as `vault.enc`. Private keys never leave this
module/helper process.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import logging
import os
import struct
import tempfile
from datetime import datetime, timezone

import nacl.exceptions
import nacl.secret
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import paths
from ..auth.session import _master_key
from .host import _to_unix

AGRP_PASSKEY = "com.apple.webkit.webauthn"

# WebAuthn authenticatorData flags for synced iCloud Passkeys:
#   0x01 UP (User Present) | 0x04 UV (User Verified) | 0x08 BE (Backup Eligible) | 0x10 BS (Backup State)
WEBAUTHN_FLAGS_SYNCED_PASSKEY = 0x1D
# Same flags plus 0x40 AT (Attested Credential Data included) for registration (create).
WEBAUTHN_FLAGS_SYNCED_ATTESTED = 0x5D

_APPLE_EPOCH_DT = datetime(2001, 1, 1, 0, 0, 0)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    raw = text.strip().encode("ascii")
    pad = (-len(raw)) % 4
    try:
        return base64.urlsafe_b64decode(raw + (b"=" * pad))
    except (binascii.Error, ValueError) as e:
        raise ValueError("invalid base64url input") from e


def normalize_rp_id(rp_id: str) -> str:
    return (rp_id or "").strip().lower().rstrip(".")


def parse_x963_p256_private_key(raw: bytes) -> ec.EllipticCurvePrivateKey:
    """Validate and import a 97-byte X9.63 NIST P-256 private key (`0x04||X||Y||D`)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 97 or raw[0] != 0x04:
        raise ValueError("expected 97-byte uncompressed X9.63 P-256 private key")
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    d = int.from_bytes(raw[65:97], "big")
    priv = ec.derive_private_key(d, ec.SECP256R1())
    pub_nums = priv.public_key().public_numbers()
    if pub_nums.x != x or pub_nums.y != y:
        raise ValueError("X9.63 P-256 public point does not match private scalar")
    return priv


def generate_x963_p256_private_key() -> bytes:
    """Generate a fresh NIST P-256 private key in Apple X9.63 format (`0x04||X(32)||Y(32)||D(32)`)."""
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_nums = priv.private_numbers()
    pub_nums = priv_nums.public_numbers
    return (
        b"\x04"
        + pub_nums.x.to_bytes(32, "big")
        + pub_nums.y.to_bytes(32, "big")
        + priv_nums.private_value.to_bytes(32, "big")
    )


def _cbor_read_uint(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise ValueError("truncated CBOR uint8")
        return data[pos], pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise ValueError("truncated CBOR uint16")
        return struct.unpack_from(">H", data, pos)[0], pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise ValueError("truncated CBOR uint32")
        return struct.unpack_from(">I", data, pos)[0], pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise ValueError("truncated CBOR uint64")
        return struct.unpack_from(">Q", data, pos)[0], pos + 8
    raise ValueError(f"unsupported CBOR additional info {ai}")


def _decode_cbor_item(data: bytes, pos: int) -> tuple[object, int]:
    if pos >= len(data):
        raise ValueError("truncated CBOR item")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:  # unsigned int
        return _cbor_read_uint(data, pos, ai)
    if major == 1:  # negative int
        val, pos = _cbor_read_uint(data, pos, ai)
        return -1 - val, pos
    if major == 2:  # byte string
        length, pos = _cbor_read_uint(data, pos, ai)
        end = pos + length
        if end > len(data):
            raise ValueError("truncated CBOR byte string")
        return bytes(data[pos:end]), end
    if major == 3:  # UTF-8 text string
        length, pos = _cbor_read_uint(data, pos, ai)
        end = pos + length
        if end > len(data):
            raise ValueError("truncated CBOR text string")
        return data[pos:end].decode("utf-8"), end
    if major == 4:  # array
        count, pos = _cbor_read_uint(data, pos, ai)
        out = []
        for _ in range(count):
            item, pos = _decode_cbor_item(data, pos)
            out.append(item)
        return out, pos
    if major == 5:  # map
        count, pos = _cbor_read_uint(data, pos, ai)
        out = {}
        for _ in range(count):
            key, pos = _decode_cbor_item(data, pos)
            val, pos = _decode_cbor_item(data, pos)
            out[key] = val
        return out, pos
    if major == 6:  # semantic tag
        _, pos = _cbor_read_uint(data, pos, ai)
        return _decode_cbor_item(data, pos)
    if major == 7:  # simple values / floats
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
        if ai == 24:
            if pos + 1 > len(data):
                raise ValueError("truncated CBOR simple")
            return data[pos], pos + 1
        if ai == 25:
            if pos + 2 > len(data):
                raise ValueError("truncated CBOR float16")
            return struct.unpack_from(">e", data, pos)[0], pos + 2
        if ai == 26:
            if pos + 4 > len(data):
                raise ValueError("truncated CBOR float32")
            return struct.unpack_from(">f", data, pos)[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise ValueError("truncated CBOR float64")
            return struct.unpack_from(">d", data, pos)[0], pos + 8
        return ai, pos
    raise ValueError(f"unsupported CBOR major type {major}")


def decode_cbor(data: bytes) -> object:
    """Decode a single definite-length RFC 8949 CBOR data item."""
    val, end = _decode_cbor_item(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes after CBOR item")
    return val


def _cbor_head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 0x100:
        return bytes([prefix | 24, value])
    if value < 0x10000:
        return bytes([prefix | 25]) + struct.pack(">H", value)
    if value < 0x100000000:
        return bytes([prefix | 26]) + struct.pack(">I", value)
    return bytes([prefix | 27]) + struct.pack(">Q", value)


def encode_cbor(value: object) -> bytes:
    """Encode a Python object into CTAP2 / RFC 8949 canonical deterministic CBOR."""
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _cbor_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(encode_cbor(x) for x in value)
    if isinstance(value, dict):
        encoded_items = [(encode_cbor(k), encode_cbor(v)) for k, v in value.items()]
        # CTAP2 canonical map ordering: shorter encoded key first, then bytewise lexicographical.
        encoded_items.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return _cbor_head(5, len(encoded_items)) + b"".join(k + v for k, v in encoded_items)
    raise TypeError(f"unsupported CBOR type: {type(value).__name__}")


def build_webauthn_passkey_plist(*, rp_id: str, user_handle: bytes, user_name: str,
                                 display_name: str | None = None,
                                 private_key_x963: bytes | None = None,
                                 prf_secret: bytes | None = None,
                                 now: datetime | None = None) -> tuple[dict, "Passkey"]:
    """Build an iCloud Keychain `com.apple.webkit.webauthn` (`class='keys'`) plist matching
    Apple's synced passkeys in the `Passwords` CKKS zone. Returns `(plist_dict, Passkey)`."""
    rp = normalize_rp_id(rp_id)
    if not rp:
        raise ValueError("rp_id cannot be empty")
    if not isinstance(user_handle, (bytes, bytearray)) or not (1 <= len(user_handle) <= 64):
        raise ValueError("user_handle must be 1..64 bytes")

    raw_key = generate_x963_p256_private_key() if private_key_x963 is None else bytes(private_key_x963)
    parse_x963_p256_private_key(raw_key)
    cred_id = hashlib.sha1(raw_key[:65]).digest()

    disp = display_name if display_name is not None else user_name
    atag_map: dict[str, object] = {
        "id": bytes(user_handle),
        "name": str(user_name),
        "displayName": str(disp),
    }
    if prf_secret is not None:
        atag_map["prfCredRandomWithUV"] = bytes(prf_secret)
    atag = encode_cbor(atag_map)

    ts = (now or datetime.now(timezone.utc)).replace(tzinfo=None, microsecond=0)
    plist_dict = {
        "agrp": AGRP_PASSKEY,
        "alis": cred_id,
        "asen": 0,
        "atag": atag,
        "bsiz": 256,
        "cdat": ts,
        "class": "keys",
        "crtr": 0,
        "decr": 1,
        "drve": 1,
        "edat": _APPLE_EPOCH_DT,
        "encr": 0,
        "esiz": 256,
        "extr": 1,
        "kcls": 1,
        "klbl": cred_id,
        "labl": rp,
        "mdat": ts,
        "modi": 1,
        "musr": b"",
        "next": 0,
        "pdmn": "ak",
        "perm": 1,
        "priv": 1,
        "sdat": _APPLE_EPOCH_DT,
        "sens": 0,
        "sign": 1,
        "snrc": 0,
        "tomb": 0,
        "type": 73,
        "unwp": 1,
        "v_Data": raw_key,
        "vrfy": 0,
        "vyrc": 0,
        "wrap": 0,
    }
    pk = Passkey.from_item(plist_dict)
    assert pk is not None, "generated passkey failed Passkey.from_item validation"
    return plist_dict, pk


@dataclasses.dataclass(frozen=True)
class Passkey:
    credential_id: bytes
    rp_id: str
    user_handle: bytes
    user_name: str
    display_name: str
    private_key_x963: bytes
    mdat: float = 0.0
    group: str = ""
    record_uuid: str = ""
    etag: str = ""

    def public_dict(self) -> dict:
        """Metadata-only view suitable for listing/UI; never includes private key material."""
        return {
            "credentialId": b64url_encode(self.credential_id),
            "rpId": self.rp_id,
            "userHandle": b64url_encode(self.user_handle),
            "userName": self.user_name,
            "displayName": self.display_name,
        }

    def storage_dict(self) -> dict:
        """Full representation for encrypted local storage (`passkeys.enc`)."""
        return {
            "credentialId": b64url_encode(self.credential_id),
            "rpId": self.rp_id,
            "userHandle": b64url_encode(self.user_handle),
            "userName": self.user_name,
            "displayName": self.display_name,
            "privateKeyX963": base64.b64encode(self.private_key_x963).decode("ascii"),
            "mdat": self.mdat,
            "group": self.group,
            "recordUuid": self.record_uuid,
            "etag": self.etag,
        }

    @classmethod
    def from_storage_dict(cls, data: dict) -> "Passkey":
        raw_key = base64.b64decode(data["privateKeyX963"])
        parse_x963_p256_private_key(raw_key)
        return cls(
            credential_id=b64url_decode(data["credentialId"]),
            rp_id=normalize_rp_id(data["rpId"]),
            user_handle=b64url_decode(data.get("userHandle", "")),
            user_name=str(data.get("userName") or ""),
            display_name=str(data.get("displayName") or ""),
            private_key_x963=raw_key,
            mdat=float(data.get("mdat") or 0.0),
            group=str(data.get("group") or ""),
            record_uuid=str(data.get("recordUuid") or ""),
            etag=str(data.get("etag") or ""),
        )

    @classmethod
    def from_item(cls, item: dict, *, group: str = "") -> "Passkey | None":
        """Parse a decrypted iCloud Keychain `com.apple.webkit.webauthn` item, or None if invalid."""
        if str(item.get("agrp") or "") != AGRP_PASSKEY:
            return None
        if item.get("tomb"):
            return None
        kcls = item.get("kcls")
        if kcls is not None and kcls != 1:
            return None

        raw_key = item.get("v_Data")
        if not isinstance(raw_key, (bytes, bytearray)):
            return None
        raw_key = bytes(raw_key)
        try:
            parse_x963_p256_private_key(raw_key)
        except ValueError:
            return None

        rp_id = normalize_rp_id(str(item.get("labl") or item.get("srvr") or ""))
        if not rp_id:
            return None

        klbl = item.get("klbl")
        if isinstance(klbl, (bytes, bytearray)) and len(klbl) > 0:
            cred_id = bytes(klbl)
        else:
            cred_id = hashlib.sha1(raw_key[:65]).digest()

        user_handle = b""
        user_name = ""
        display_name = ""
        atag = item.get("atag")
        if isinstance(atag, (bytes, bytearray)) and len(atag) > 0:
            try:
                meta = decode_cbor(bytes(atag))
            except ValueError:
                meta = None
            if isinstance(meta, dict):
                uid = meta.get("id")
                if isinstance(uid, (bytes, bytearray)):
                    user_handle = bytes(uid)
                if isinstance(meta.get("name"), str):
                    user_name = meta["name"]
                if isinstance(meta.get("displayName"), str):
                    display_name = meta["displayName"]

        return cls(
            credential_id=cred_id,
            rp_id=rp_id,
            user_handle=user_handle,
            user_name=user_name,
            display_name=display_name,
            private_key_x963=raw_key,
            mdat=_to_unix(item.get("mdat") or item.get("cdat")),
            group=group,
            record_uuid=str(item.get("_ck_uuid") or ""),
            etag=str(item.get("_ck_etag") or ""),
        )

    def public_key(self) -> ec.EllipticCurvePublicKey:
        return parse_x963_p256_private_key(self.private_key_x963).public_key()

    def cose_public_key(self) -> bytes:
        """Encode the P-256 public key as a COSE_Key CBOR map (ES256 / alg -7, crv P-256)."""
        pub_nums = self.public_key().public_numbers()
        return encode_cbor({
            1: 2,                                   # kty: EC2
            3: -7,                                  # alg: ES256
            -1: 1,                                  # crv: P-256
            -2: pub_nums.x.to_bytes(32, "big"),     # x
            -3: pub_nums.y.to_bytes(32, "big"),     # y
        })

    def public_key_spki_der(self) -> bytes:
        """SubjectPublicKeyInfo DER bytes (for WebAuthn AuthenticatorAttestationResponse.getPublicKey())."""
        return self.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def build_authenticator_data(self, *, flags: int = WEBAUTHN_FLAGS_SYNCED_PASSKEY,
                                 sign_count: int = 0) -> bytes:
        rp_id_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        return rp_id_hash + bytes([flags & 0xFF]) + struct.pack(">I", sign_count)

    def build_attestation_object(self, *, aaguid: bytes = b"\x00" * 16,
                                 flags: int = WEBAUTHN_FLAGS_SYNCED_ATTESTED,
                                 sign_count: int = 0) -> tuple[bytes, bytes]:
        """Build WebAuthn registration `(attestationObject, authenticatorData)` with `fmt='none'`."""
        if len(aaguid) != 16:
            raise ValueError("aaguid must be 16 bytes")
        rp_id_hash = hashlib.sha256(self.rp_id.encode("utf-8")).digest()
        attested_cred_data = (
            aaguid
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self.cose_public_key()
        )
        auth_data = (
            rp_id_hash
            + bytes([flags & 0xFF])
            + struct.pack(">I", sign_count)
            + attested_cred_data
        )
        att_obj = encode_cbor({
            "fmt": "none",
            "attStmt": {},
            "authData": auth_data,
        })
        return att_obj, auth_data

    def registration_response(self, *, aaguid: bytes = b"\x00" * 16) -> dict:
        """WebAuthn `navigator.credentials.create()` response payload (base64url-encoded)."""
        att_obj, auth_data = self.build_attestation_object(aaguid=aaguid)
        return {
            "credentialId": b64url_encode(self.credential_id),
            "attestationObject": b64url_encode(att_obj),
            "authenticatorData": b64url_encode(auth_data),
            "publicKey": b64url_encode(self.public_key_spki_der()),
            "publicKeyAlgorithm": -7,
            "transports": ["internal", "hybrid"],
        }

    def sign_assertion(self, client_data_json: bytes) -> dict:
        """Produce a WebAuthn assertion payload (all binary fields base64url-encoded)."""
        if not isinstance(client_data_json, (bytes, bytearray)) or not client_data_json:
            raise ValueError("clientDataJSON must be non-empty bytes")
        client_data_bytes = bytes(client_data_json)
        authenticator_data = self.build_authenticator_data()
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        priv = parse_x963_p256_private_key(self.private_key_x963)
        signature = priv.sign(authenticator_data + client_data_hash, ec.ECDSA(hashes.SHA256()))
        return {
            "credentialId": b64url_encode(self.credential_id),
            "authenticatorData": b64url_encode(authenticator_data),
            "signature": b64url_encode(signature),
            "userHandle": b64url_encode(self.user_handle),
        }


class PasskeyStore:
    """In-memory read-only store of synced iCloud Passkeys."""

    def __init__(self, passkeys: list[Passkey] | None = None):
        dedup: dict[tuple[str, bytes], Passkey] = {}
        for pk in (passkeys or []):
            key = (pk.rp_id, pk.credential_id)
            prev = dedup.get(key)
            if prev is None or pk.mdat >= prev.mdat:
                dedup[key] = pk
        self._passkeys: list[Passkey] = sorted(
            dedup.values(),
            key=lambda p: (-p.mdat, p.rp_id, p.user_name, p.display_name, p.credential_id),
        )

    def __len__(self) -> int:
        return len(self._passkeys)

    def all(self) -> list[Passkey]:
        return list(self._passkeys)

    def match(self, rp_id: str) -> list[Passkey]:
        """Exact RP ID match per WebAuthn §7.2 (case-insensitive, trailing dot stripped)."""
        target = normalize_rp_id(rp_id)
        if not target:
            return []
        return [p for p in self._passkeys if p.rp_id == target]

    def get(self, rp_id: str, credential_id: bytes) -> Passkey | None:
        target = normalize_rp_id(rp_id)
        if not target or not credential_id:
            return None
        for p in self._passkeys:
            if p.rp_id == target and p.credential_id == credential_id:
                return p
        return None

    @classmethod
    def from_items(cls, items, *, group: str = "") -> "PasskeyStore":
        parsed = []
        for it in items:
            pk = Passkey.from_item(it, group=group)
            if pk is not None:
                parsed.append(pk)
        return cls(parsed)


def _write_private_atomic(target, data: bytes) -> None:
    """Write 0600 temp file in the same directory and atomically replace target."""
    fd, tmp_name = tempfile.mkstemp(prefix=".passkeys.", dir=target.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def save_passkeys(store: PasskeyStore) -> None:
    payload = {"version": 1, "passkeys": [p.storage_dict() for p in store.all()]}
    box = nacl.secret.SecretBox(_master_key())
    blob = box.encrypt(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    _write_private_atomic(paths.passkeys_file(), blob)


def load_passkeys(*, strict: bool = False) -> PasskeyStore:
    f = paths.passkeys_file()
    if not f.exists():
        return PasskeyStore([])
    box = nacl.secret.SecretBox(_master_key(create=False))
    try:
        data = json.loads(box.decrypt(f.read_bytes()).decode("utf-8"))
    except nacl.exceptions.CryptoError:
        if strict:
            raise
        logging.getLogger(__name__).warning(
            "cannot decrypt %s with the current master key; discarding it - run `icp sync` to rebuild",
            f,
        )
        f.unlink()
        return PasskeyStore([])
    loaded = []
    for entry in data.get("passkeys", []):
        try:
            loaded.append(Passkey.from_storage_dict(entry))
        except Exception:
            if strict:
                raise
    return PasskeyStore(loaded)
