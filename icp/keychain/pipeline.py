"""Decryption pipeline: composes the primitives into the unwrap chain
tlkshare -> TLK -> class key -> item key -> item plist -> credential. See RESEARCH.md."""

from __future__ import annotations

import base64
import os
import plistlib
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import ec

from ..proto.codec import decode_fields, first, first_str
from ..transport import ckks
from . import crypto as kc, nska
from ..vault.host import CredentialStore

# item-record fields that are NOT part of the per-item authenticated data (everything else is)
_AAD_EXCLUDED = {"gen", "pcspublickey", "UUID", "data", "pcsservice", "pcspublicidentity",
                 "parentkeyref", "uploadver", "wrappedkey", "encver"}


def _le8(n: int) -> bytes:
    """64-bit two's-complement little-endian (Rust i64/u64 `.to_le_bytes`). Masks to 64 bits so
    proto int64 negatives (which arrive as large unsigned varints) don't raise OverflowError."""
    return (int(n) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def authenticated_data_v2(uuid: str, fields: dict, *, encver: int, gen: int,
                          parent_key_id: str) -> list[bytes]:
    """Build the AES-SIV associated-data values for an `item` record (encver 2): the item's
    authenticated metadata as a by-key-sorted map, values in key order (after the leading IV)."""
    aad = {
        "UUID": uuid.encode(),
        "encver": _le8(encver),
        "gen": _le8(gen),
        "wrappedkey": parent_key_id.encode(),  # the parent class key's id, not the wrappedkey field
    }
    # PCS fields are authenticated when present, with specific encodings, so are handled here
    # rather than in the generic loop below.
    if fields.get("pcsservice") is not None:
        aad["pcsservice"] = _le8(fields["pcsservice"])
    for _pcs in ("pcspublicidentity", "pcspublickey"):
        v = fields.get(_pcs)
        if isinstance(v, (bytes, bytearray)):
            aad[_pcs] = bytes(v)
    for name, val in fields.items():
        if name in _AAD_EXCLUDED or name.startswith("server_"):
            continue
        if isinstance(val, str):
            aad[name] = val.encode()
        elif isinstance(val, (bytes, bytearray)):
            aad[name] = bytes(val)
        elif isinstance(val, ckks.CKDate):               # RFC3339 seconds, 'Z' suffix
            dt = datetime.fromtimestamp(int(val.time), tz=timezone.utc)
            aad[name] = dt.strftime("%Y-%m-%dT%H:%M:%SZ").encode()
        elif isinstance(val, bool):                      # before int - bool is an int subclass
            aad[name] = _le8(1 if val else 0)
        elif isinstance(val, float):                     # (value as u64).to_le_bytes()
            aad[name] = (int(val) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        elif isinstance(val, int):                       # signedValue: i64 little-endian
            aad[name] = _le8(val)
    return [aad[k] for k in sorted(aad)]


def unwrap_tlkshares(tlkshares, our_peer_id: str,
                     our_encryption_key: ec.EllipticCurvePrivateKey) -> dict:
    """Return {tlkUuid: TLK key bytes} for every TLKShare addressed to us that we can decrypt.

    A TLKShare's `wrappedkey` ECIES-decrypts (with our peer encryption key) to a
    `CuttlefishSerializedKey` protobuf {uuid(1), zoneName(2), keyclass(3), key(4)} - NOT raw
    TLK bytes - so the TLK uuid comes from field 1 and the key material from field 4."""
    tlks: dict[str, bytes] = {}
    for share in tlkshares:
        if share.get_str("receiver") != our_peer_id:
            continue
        wrapped = share.get_str("wrappedkey")
        if not wrapped:
            continue
        try:
            ies = nska.expand(base64.b64decode(wrapped))
            serialized = kc.ecies_decrypt_sf(our_encryption_key, ies)
        except Exception:
            continue                           # skip a poisoned/foreign share, keep the rest
        f = decode_fields(serialized)
        key_id, tlk = first_str(f, 1), first(f, 4)
        if key_id and tlk:
            tlks[key_id] = tlk
    return tlks


def unwrap_class_keys(synckeys, tlks: dict) -> dict:
    """Return {keyId: class-key (64B SIV)} by unwrapping each synckey with its parent TLK."""
    keys: dict[str, bytes] = {}
    for sk in synckeys:
        parent = sk.get_str("parentkeyref")
        tlk = tlks.get(parent)
        if tlk is None:
            continue
        wrapped = sk.get_str("wrappedkey")
        if not wrapped:
            continue
        key = kc.siv_unwrap(tlk, base64.b64decode(wrapped))
        keys[sk.record_name] = key
    return keys


def decrypt_items(items, class_keys: dict) -> list[dict]:
    """Decrypt each `item` record whose parent class key we hold -> the item plist dict."""
    out = []
    for it in items:
        parent = it.get_str("parentkeyref")
        ck = class_keys.get(parent)
        data = it.get_bytes("data")
        wrapped = it.get_str("wrappedkey")
        if ck is None or data is None or not wrapped:
            continue
        item_key = kc.siv_unwrap(ck, base64.b64decode(wrapped))
        encver = it.fields.get("encver", 2)
        gen = it.fields.get("gen", 0)
        aad = authenticated_data_v2(it.record_name, it.fields, encver=encver, gen=gen,
                                    parent_key_id=parent)
        try:
            plaintext = kc.decrypt_item(item_key, data, aad)
            parsed = plistlib.loads(plaintext)
            if isinstance(parsed, dict):
                parsed["_ck_uuid"] = it.record_name
                parsed["_ck_etag"] = it.etag or ""
            out.append(parsed)
        except Exception:
            continue  # skip an item we can't decrypt, keep the rest
    return out


def build_credential_store(records_by_type: dict, our_peer_id: str,
                           our_encryption_key: ec.EllipticCurvePrivateKey,
                           tlks: dict | None = None) -> CredentialStore:
    """Full pipeline: grouped CKKS records -> decrypted CredentialStore.

    TLKs come from two UNIONed sources: `tlks` supplied pre-computed (from
    `fetchRecoverableTLKShares`, the only source for user-controllable views like Passwords) and the
    plain `tlkshare` records in the fetched zones (always-on views like WiFi)."""
    return CredentialStore.from_items(
        decrypt_all(records_by_type, our_peer_id, our_encryption_key, tlks))


def decrypt_all(records_by_type: dict, our_peer_id: str,
                our_encryption_key: ec.EllipticCurvePrivateKey, tlks: dict | None = None) -> list[dict]:
    """Decrypt all keychain items, including service keys used by shared groups."""
    plain_tlks = unwrap_tlkshares(records_by_type.get("tlkshare", []), our_peer_id,
                                  our_encryption_key)
    merged_tlks = {**plain_tlks, **tlks} if tlks else plain_tlks
    class_keys = unwrap_class_keys(records_by_type.get("synckey", []), merged_tlks)
    return decrypt_items(records_by_type.get("item", []), class_keys)


def build_inet_password_plist(*, domain: str, username: str, password: str,
                              label: str | None = None, protocol: str = "htps",
                              port: int = 0, path: str = "", comment: str = "",
                              cdat: datetime | None = None,
                              mdat: datetime | None = None) -> dict:
    """Build a Keychain `inet` web-form password dictionary matching Apple `com.apple.cfnetwork`
    items in the Passwords CKKS zone."""
    srvr = domain.strip()
    if "://" in srvr:
        scheme, rest = srvr.split("://", 1)
        if scheme.lower() == "http":
            protocol = "http"
        elif scheme.lower() == "https":
            protocol = "htps"
        srvr = rest.split("/", 1)[0]
    if not srvr:
        raise ValueError("domain/server cannot be empty")
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    c_dt = (cdat or now).replace(tzinfo=None)
    m_dt = (mdat or now).replace(tzinfo=None)
    default_label = f"{srvr} ({username})" if username else srvr
    return {
        "acct": username,
        "agrp": "com.apple.cfnetwork",
        "atyp": "form",
        "cdat": c_dt,
        "class": "inet",
        "desc": "Web form password",
        "icmt": comment,
        "labl": label or default_label,
        "mdat": m_dt,
        "musr": b"",
        "path": path,
        "pdmn": "ak",
        "port": int(port),
        "ptcl": protocol,
        "sdmn": "",
        "srvr": srvr,
        "tomb": 0,
        "v_Data": password.encode("utf-8"),
    }


def encrypt_item_record(uuid: str, item_dict: dict, *, parent_key_id: str,
                        parent_class_key64: bytes, encver: int = 2, gen: int = 0,
                        uploadver: str = "macOS 22.3.0 (22D68)",
                        existing_fields: dict | None = None,
                        item_key64: bytes | None = None,
                        iv: bytes | None = None) -> dict:
    """Encrypt a keychain item dictionary into CKKS `item` CloudKit record fields (encver 2).

    Mirrors Apple's `CKKSItemEncrypter +encryptCKKSItem:`:
      1. Generates a fresh 64-byte AES-256-SIV per-item key and wraps it under `parent_class_key64`.
      2. Serializes `item_dict` as binary plist (`bplist00`), applies ISO-7816-4 20-byte block
         padding (with an extra block when `len(v_Data) < 20`).
      3. Authenticates with `authenticated_data_v2` (including any non-excluded existing fields
         when updating an existing record) and AES-256-SIV encrypts under the item key.
    """
    if len(parent_class_key64) != 64:
        raise kc.KeychainCryptoError(
            f"parent class key must be 64 bytes (got {len(parent_class_key64)})")
    if item_dict.get("tomb"):
        raise ValueError("CKKS item records must not be uploaded as tombstones (use RecordDelete)")

    key = os.urandom(64) if item_key64 is None else item_key64
    if len(key) != 64:
        raise kc.KeychainCryptoError(f"item key must be 64 bytes (got {len(key)})")

    wrapped_raw = kc.siv_wrap(parent_class_key64, key)
    wrapped_b64 = base64.b64encode(wrapped_raw).decode("ascii")

    clean_dict = {k: v for k, v in item_dict.items() if not str(k).startswith("_ck_")}
    plist_bytes = plistlib.dumps(clean_dict, fmt=plistlib.FMT_BINARY)
    v_data = clean_dict.get("v_Data", b"")
    extra_block = isinstance(v_data, (bytes, bytearray)) and len(v_data) < kc.CKKS_PADDING_BLOCK_SIZE

    aad = authenticated_data_v2(
        uuid, existing_fields or {}, encver=encver, gen=gen, parent_key_id=parent_key_id)
    enc_data = kc.encrypt_item(key, plist_bytes, aad, extra_block=extra_block, iv=iv)

    return {
        "data": enc_data,
        "encver": int(encver),
        "gen": int(gen),
        "parentkeyref": ckks.CKReference(parent_key_id),
        "uploadver": uploadver,
        "wrappedkey": wrapped_b64,
    }
