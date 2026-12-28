"""Octagon join + keychain sync orchestration: ensure_peer_identity -> fetch_changes ->
join(voucher) -> sync_keychain -> decrypt_to_vault. See RESEARCH.md (Stages 4-5)."""

from __future__ import annotations

import dataclasses
import logging
import time
import uuid as _uuid

from . import keys as ok
from ..vault import passkeys as passkey_store, store as vault
from ..escrow import bottle as escrow, srp as escrow_srp
from ..transport import ckks, cloudkit
from ..keychain import pipeline
from ..proto import cuttlefish as cf
from ..proto.codec import decode_fields, first, first_str
from ..errors import AppleError
from ..sharing import groups as sharing
from ..vault.host import CredentialStore
from ..vault.passkeys import PasskeyStore

log = logging.getLogger(__name__)


# Prevailing builtin Octagon policy version<->hash, declared in our stableInfo; Cuttlefish validates
# them. If Apple bumps the version, refresh via fetchPolicyDocuments.
FROZEN_POLICY_VERSION = 5
FROZEN_POLICY_HASH = "SHA256:O/ECQlWhvNlLmlDNh2+nal/yekUC87bXpV3k+6kznSo="
FLEXIBLE_POLICY_VERSION = 20
FLEXIBLE_POLICY_HASH = "SHA256:OIzjC3WyLGrM8GAd/EyIfVzTJdYmcGoKPFdQeWeRZTY="

PEER_MODEL_ID = "MacBookPro18,3"
PEER_OS_VERSION = "macOS 13.4.1 (22F8)"


def is_joined(record: dict) -> bool:
    oct_state = record.get("octagon") or {}
    return bool(oct_state.get("joined") or oct_state.get("sponsor"))


def ensure_peer_identity(record: dict, device, *, clock: int = 1) -> dict:
    """Generate (once) and persist the Octagon self-peer into the session `record`.

    Stores the two P-384 private keys + the signed permanent/stable/dynamic blobs and the
    peerID, so a later sync reuses the same identity. Returns record['octagon'].

    The stored stableInfo/dynamicInfo here are an initial form (prevailing policy constants,
    clock=1, trusts only self); the live join REGENERATES + re-signs both from the fetchChanges
    trust state (`build_join_peer`), as the real client does.
    """
    oct_state = record.get("octagon")
    if oct_state and oct_state.get("peer_id"):
        return oct_state

    keys = ok.PeerKeySet.generate()
    machine_id = getattr(device, "device_id", "") or record.get("dsid_numeric", "")
    serial = getattr(device, "serial", "") or "0000000000"
    model = PEER_MODEL_ID

    perm = ok.build_permanent_info(keys, machine_id=str(machine_id), model_id=model,
                                   epoch=1, creation_time=int(time.time()))
    stable = ok.build_stable_info(
        keys, clock=clock,
        frozen_policy_version=FROZEN_POLICY_VERSION, frozen_policy_hash=FROZEN_POLICY_HASH,
        flexible_policy_version=FLEXIBLE_POLICY_VERSION, flexible_policy_hash=FLEXIBLE_POLICY_HASH,
        device_name="", serial_number=str(serial), os_version=PEER_OS_VERSION,
        user_controllable_views=ok.UCV_FOLLOWING)
    dynamic = ok.build_dynamic_info(keys, clock=clock, included_peer_ids=[perm.peer_id])

    oct_state = {
        "peer_id": perm.peer_id,
        "keys": keys.to_storage(),
        "permanent": {"data": perm.data.hex(), "sig": perm.sig.hex()},
        "stable": stable.to_storage(),
        "dynamic": dynamic.to_storage(),
        "created_at": int(time.time()),
    }
    record["octagon"] = oct_state
    return oct_state


def load_peer_keys(oct_state: dict) -> ok.PeerKeySet:
    return ok.PeerKeySet.from_storage(oct_state["keys"])


def trust_from_changes(changes: dict, sponsor_peer_id: str) -> tuple[list[str], int, int]:
    """From a fetchChanges result, derive (sponsor's included peerIDs, next stable clock,
    next dynamic clock) for building our joining peer."""
    stable_clocks = [0]
    sponsor_includeds: list[str] = []
    sponsor_dyn_clock = 0
    for p in changes.get("peers", []):
        si = p.get("stable_info")
        if si is not None:
            stable_clocks.append(ok.parse_stable_info_data(si.info).get("clock", 0))
        if p.get("hash") == sponsor_peer_id and p.get("dynamic_info") is not None:
            di = ok.parse_dynamic_info_data(p["dynamic_info"].info)
            sponsor_includeds = di.get("included", [])
            sponsor_dyn_clock = di.get("clock", 0)
    return sponsor_includeds, max(stable_clocks) + 1, sponsor_dyn_clock + 1


def build_join_peer(oct_state: dict, keys: ok.PeerKeySet, voucher: cf.SignedBlob,
                    included_peer_ids: list[str], stable_clock: int, dynamic_clock: int,
                    serial: str) -> bytes:
    """Regenerate + re-sign stableInfo (prevailing policy) and dynamicInfo (sponsor's trusted
    peers + self), then encode the CuttlefishPeer for joinWithVoucher. The permanentInfo is the
    fixed identity; the other two are fresh at join time, as the real client does."""
    our_peer_id = oct_state["peer_id"]
    stable = ok.build_stable_info(
        keys, clock=stable_clock,
        frozen_policy_version=FROZEN_POLICY_VERSION, frozen_policy_hash=FROZEN_POLICY_HASH,
        flexible_policy_version=FLEXIBLE_POLICY_VERSION, flexible_policy_hash=FLEXIBLE_POLICY_HASH,
        device_name="", serial_number=str(serial), os_version=PEER_OS_VERSION,
        user_controllable_views=ok.UCV_FOLLOWING)
    includeds = list(dict.fromkeys(list(included_peer_ids) + [our_peer_id]))  # +self, dedup, order
    dynamic = ok.build_dynamic_info(keys, clock=dynamic_clock, included_peer_ids=includeds)
    return cf.encode_cuttlefish_peer(
        our_peer_id,
        cf.SignedBlob(bytes.fromhex(oct_state["permanent"]["data"]),
                      bytes.fromhex(oct_state["permanent"]["sig"])),
        cf.SignedBlob(stable.data, stable.sig),
        cf.SignedBlob(dynamic.data, dynamic.sig),
        voucher=voucher)


def decrypt_to_vault(records_by_type: dict, oct_state: dict, tlks: dict | None = None,
                     shared=None) -> int:
    """Decrypt CKKS records and any best-effort shared groups into the vault and passkey store."""
    keys = load_peer_keys(oct_state)
    items = pipeline.decrypt_all(records_by_type, oct_state["peer_id"],
                                 keys.encryption.private_key, tlks)
    creds = CredentialStore.from_items(items).all()
    pkeys = PasskeyStore.from_items(items).all()
    if shared is not None:
        try:
            groups = shared(items)
        except (AppleError, ValueError, IndexError) as e:
            log.warning("shared password groups skipped: %s", type(e).__name__)
            groups = []
        for g in groups:
            gname = g["name"] or g["id"]
            creds += [dataclasses.replace(c, group=gname)
                      for c in CredentialStore.from_items(g["items"]).all()]
            pkeys += PasskeyStore.from_items(g["items"], group=gname).all()
    store = CredentialStore(creds)
    vault.save_vault(store)
    passkey_store.save_passkeys(PasskeyStore(pkeys))
    return len(store)


class OctagonError(AppleError):
    pass


def parse_viable_bottles(raw: bytes) -> list[dict]:
    """-> [{id, otbottle bytes}]."""
    out = []
    for ed in decode_fields(raw).get(1, []):
        edf = decode_fields(ed)
        bottle_msg = first(edf, 2)
        otbottle = first(decode_fields(bottle_msg), 2) if bottle_msg is not None else None
        out.append({"id": first_str(edf, 1), "otbottle": otbottle})
    return out


class OctagonClient:
    """Drives the live join + sync from a logged-in session. Each method makes live CloudKit
    calls and raises `cloudkit.CloudKitError`/`OctagonError` on failure."""

    def __init__(self, record: dict, device, anisette):
        self.record = record
        self.device = device
        self.anisette = anisette
        mme = record.get("mme") or {}
        tokens = mme.get("tokens") or {}
        self.ck_token = tokens.get("cloudKitToken")
        self.mme_dsid = str(mme.get("dsid") or record.get("dsid_numeric") or "")
        self.mme_token = mme.get("mmeAuthToken")
        self.adsid = record.get("dsid") or ""   # the GUID adsid (escrow key derivation)
        if not self.ck_token:
            raise OctagonError("no cloudKitToken in session - run `icp login` first")
        # x-cloudkit-userid = per-container cloudKitUserId from ckAppInit (NOT the dsid -> 401). Cached.
        self.user_id = mme.get("cloudKitUserId")
        if not self.user_id:
            if not self.mme_token:
                raise OctagonError("no mmeAuthToken in session - run `icp login`")
            self.user_id = cloudkit.ck_app_init(
                cloudkit.CUTTLEFISH_CONTAINER, cloudkit.CUTTLEFISH_BUNDLE,
                self.mme_dsid, self.mme_token, anisette)
            mme["cloudKitUserId"] = self.user_id
            record["mme"] = mme   # persisted by the caller's next session.save
        dev = cloudkit.DeviceConfig(
            device_uuid=getattr(device, "device_id", ""),
            serial=getattr(device, "serial", "") or "0000000000",
            name=getattr(device, "name", "") or "Mac")
        self.transport = cloudkit.CloudKitTransport(self.ck_token, self.user_id, dev, anisette)

    def fetch_changes(self, sync_token: str | None = None) -> dict:
        result = self.transport.invoke("fetchChanges", cf.encode_fetch_changes_request(sync_token))
        return cf.parse_fetch_changes_response(result.serialized_result)

    def fetch_viable_bottles(self) -> list[dict]:
        result = self.transport.invoke(
            "fetchViableBottles", escrow_srp.encode_fetch_viable_bottles_request())
        return parse_viable_bottles(result.serialized_result)

    def list_recoverable_bottles(self, escrow_host: str, email: str, pet: str,
                                 *, warn=None) -> list[dict]:
        """Correlate the viable bottles (those carrying a decryptable OTBottle)
        with escrowproxy GETRECORDS metadata that names each backed-up device."""
        bottles = [b for b in self.fetch_viable_bottles() if b.get("otbottle")]
        meta_by_label: dict[str, dict] = {}
        try:
            recovery = escrow_srp.EscrowRecovery(escrow_host, email, pet, self.anisette)
            for rec in recovery.list_records():
                meta_by_label[rec["label"]] = rec.get("meta") or {}
        except Exception as e:               # noqa: BLE001 - metadata is best-effort, don't gate a join on it
            if warn:
                warn(f"GETRECORDS device metadata unavailable: {e}")
        out = [{"id": b["id"], "otbottle": b["otbottle"], "meta": meta_by_label.get(b["id"], {})}
               for b in bottles]
        return out

    def sync_keychain(self, zones=ckks.KEYCHAIN_ZONES) -> dict:
        """Fetch every keychain zone's records (live) and group them by CKKS type. A missing or
        empty zone is skipped rather than failing the whole sync."""
        grouped: dict[str, list] = {}
        for zone in zones:
            zid = ckks.record_zone_identifier(zone, self.user_id)
            continuation = None
            try:
                while True:
                    raw = self.transport.fetch_records(
                        ckks.build_retrieve_changes_request(zid, continuation))
                    page = ckks.parse_retrieve_changes_response(raw)
                    for r in page["records"]:
                        grouped.setdefault(r.type, []).append(r)
                    continuation = page.get("continuation_token")
                    if page.get("status") != 1 or not continuation:
                        break
            except cloudkit.CloudKitError:
                continue
        return grouped

    def _recover_sponsor(self, escrow_host: str, email: str, pet: str, passcode: bytes,
                         chosen: dict | None = None, *, confirm_irreversible: bool):
        """Recover the chosen escrow bottle (IRREVERSIBLE) and persist the recovered sponsor
        identity's peerID + encryption key into `octagon['sponsor']`. Returns the
        `RecoveredIdentity`. `chosen` is a `{id, otbottle}` dict picked by the caller (e.g. from
        `list_recoverable_bottles`); when None, falls back to the first viable bottle. The sponsor
        key is what lets a later sync fetch the user-controllable views' TLKs (Passwords/Manatee)
        - a freshly-joined peer isn't entitled to them, but the sponsor is, so
        `fetchRecoverableTLKShares(forPeer=sponsor)` returns them (see `fetch_recoverable_tlks`).
        `confirm_irreversible` MUST be True (set only after the user's typed confirmation), and
        each call spends one of the ~10 escrow attempts."""
        if chosen is None:
            bottles = self.fetch_viable_bottles()
            chosen = next((b for b in bottles if b.get("otbottle")), None)
        if not chosen or not chosen.get("otbottle"):
            raise OctagonError("no viable escrow bottle found for this account")

        recovery = escrow_srp.EscrowRecovery(escrow_host, email, pet, self.anisette)
        entropy = recovery.try_recover_escrow(
            chosen["id"], passcode, confirm_irreversible=confirm_irreversible)

        otbottle = escrow.OTBottle.parse(chosen["otbottle"])
        identity = escrow.recover_identity(otbottle, entropy, self.adsid)
        self.record["octagon"]["sponsor"] = {
            "peer_id": identity.peer_id,
            "encryption_priv_x963": identity.encryption_key.private_x963().hex(),
        }
        return identity

    def join_via_escrow(self, escrow_host: str, email: str, pet: str, passcode: bytes,
                        chosen: dict | None = None, *, confirm_irreversible: bool = False) -> str:
        """Full escrow-recovery join: recover the chosen bottle -> vouch -> join.
        `chosen` is the `{id, otbottle}` bottle the caller selected (from
        `list_recoverable_bottles`); None falls back to the first viable bottle. Returns the
        recovered sponsor peerID. `confirm_irreversible` is forwarded to the escrow SRP and MUST
        be True (set only after the user's typed confirmation)."""
        identity = self._recover_sponsor(escrow_host, email, pet, passcode, chosen,
                                         confirm_irreversible=confirm_irreversible)

        oct_state = self.record["octagon"]
        voucher = identity.make_voucher(oct_state["peer_id"])

        # Rebuild stableInfo + dynamicInfo from the live trust state (prevailing policy, current
        # clock, and the sponsor's trusted peers + self), then join.
        changes = self.fetch_changes()
        includeds, stable_clock, dyn_clock = trust_from_changes(changes, identity.peer_id)
        if not includeds:                       # sponsor not in the page - trust at least it + self
            includeds = [identity.peer_id]
        serial = getattr(self.device, "serial", "") or "0000000000"
        peer = build_join_peer(oct_state, load_peer_keys(oct_state), voucher,
                               includeds, stable_clock, dyn_clock, serial)
        req = cf.encode_join_with_voucher_request(peer, restore_point=changes.get("sync_token"))
        self.transport.invoke("joinWithVoucher", req)   # raises on failure
        self.record["octagon"]["joined"] = True
        return identity.peer_id

    def _fetch_recoverable_for(self, for_peer_id, enc_private_key):
        """fetchRecoverableTLKShares(forPeer=for_peer_id), unwrapped with `enc_private_key`
        (which must be that peer's encryption key). Returns ({tlkUuid: key}, [synckey records])."""
        result = self.transport.invoke(
            "fetchRecoverableTLKShares", cf.encode_fetch_recoverable_tlkshares_request(for_peer_id))
        parsed = cf.parse_recoverable_tlkshares_response(result.serialized_result)
        share_records = [ckks.parse_record(r) for r in parsed["share_records"]]
        view_synckeys = [ckks.parse_record(r) for r in parsed["synckey_records"]]
        tlks = pipeline.unwrap_tlkshares(share_records, for_peer_id, enc_private_key)
        return tlks, view_synckeys

    def fetch_recoverable_tlks(self) -> tuple[dict, list]:
        """Obtain every view's TLK via fetchRecoverableTLKShares, from BOTH our own peer and the
        escrow-recovered sponsor.

        A freshly-joined peer is only entitled to the always-on views (WiFi, Home, ...), so
        `forPeer=us` never returns the user-controllable views (Passwords/Manatee). The sponsor
        identity IS entitled to them, so we also ask `forPeer=sponsor` and unwrap those shares with
        the sponsor's encryption key (persisted at join by `_recover_sponsor`). Both sets are
        UNIONed."""
        oct_state = self.record["octagon"]
        keys = load_peer_keys(oct_state)
        tlks, view_synckeys = self._fetch_recoverable_for(
            oct_state["peer_id"], keys.encryption.private_key)

        sponsor = oct_state.get("sponsor")
        if sponsor:
            sp_key = ok.load_peer_key_x963(bytes.fromhex(sponsor["encryption_priv_x963"]))
            sp_tlks, sp_synckeys = self._fetch_recoverable_for(
                sponsor["peer_id"], sp_key.private_key)
            tlks = {**tlks, **sp_tlks}                 # sponsor adds the user-controllable views
            view_synckeys = view_synckeys + sp_synckeys
        return tlks, view_synckeys

    def sync_and_decrypt(self) -> int:
        """Fetch every view's TLK (via fetchRecoverableTLKShares), then fetch the keychain zones
        and decrypt them into the vault. Returns credential count."""
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        records = self.sync_keychain()
        records.setdefault("synckey", []).extend(view_synckeys)
        return decrypt_to_vault(records, self.record["octagon"], tlks, shared=lambda items:
                                sharing.fetch_groups(self.record, self.device, self.anisette, items))

    def fetch_zone_records(self, zone: str = "Passwords") -> tuple[bytes, list[ckks.CloudKitRecord]]:
        """LIVE. Fetch every record in a single CKKS zone. Returns (zone_id_bytes, records)."""
        zid = ckks.record_zone_identifier(zone, self.user_id)
        continuation = None
        records: list[ckks.CloudKitRecord] = []
        while True:
            raw = self.transport.fetch_records(
                ckks.build_retrieve_changes_request(zid, continuation))
            page = ckks.parse_retrieve_changes_response(raw)
            records.extend(page["records"])
            continuation = page.get("continuation_token")
            if page.get("status") != 1 or not continuation:
                break
        return zid, records

    def resolve_zone_class_key(self, zone: str = "Passwords",
                               key_class: str = "classA") -> tuple[str, bytes, bytes, list[ckks.CloudKitRecord]]:
        """LIVE (read-only). Resolve the active class key (`classA` or `classC`) for `zone`.
        Returns (parent_key_uuid, class_key_64b, zone_id_bytes, zone_records)."""
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        zid, records = self.fetch_zone_records(zone)
        cur_ref = None
        for r in records:
            if r.type == "currentkey" and r.record_name == key_class:
                cur_ref = r.get_str("parentkeyref")
                break
        if not cur_ref:
            raise OctagonError(f"no currentkey/{key_class!r} record found in zone {zone!r}")

        all_synckeys = [r for r in records if r.type == "synckey"] + list(view_synckeys)
        class_keys = pipeline.unwrap_class_keys(all_synckeys, tlks)
        ck = class_keys.get(cur_ref)
        if ck is None or len(ck) != 64:
            raise OctagonError(
                f"could not unwrap current {key_class} key {cur_ref} in zone {zone!r}")
        return cur_ref, ck, zid, records

    def create_password_item(self, *, domain: str, username: str, password: str,
                             label: str | None = None, comment: str = "",
                             zone: str = "Passwords",
                             record_uuid: str | None = None) -> dict:
        """LIVE (WRITE). Create a single new `com.apple.cfnetwork` web login item in `Passwords`.

        Safety guards:
          - Generates a fresh uppercase UUIDv4 and verifies it does not collide with any existing
            record in the zone.
          - Uses `SAVE_SEMANTICS_IF_NOT_EXISTS` so CloudKit refuses to overwrite an existing record.
          - Self-verifies local round-trip decryption before transmitting a single byte.
        """
        parent_id, class_key, zid, existing = self.resolve_zone_class_key(zone, "classA")
        existing_names = {r.record_name for r in existing}
        item_uuid = (record_uuid or str(_uuid.uuid4())).upper()
        if item_uuid in existing_names:
            raise OctagonError(f"refusing to create: record UUID {item_uuid} already exists")

        plist_dict = pipeline.build_inet_password_plist(
            domain=domain, username=username, password=password,
            label=label, comment=comment)
        fields = pipeline.encrypt_item_record(
            item_uuid, plist_dict, parent_key_id=parent_id, parent_class_key64=class_key)
        raw_record = ckks.encode_record(item_uuid, "item", zid, fields)

        # Mandatory pre-flight self-check: parse + decrypt our exact wire record locally first.
        check_rec = ckks.parse_record(raw_record)
        check_items = pipeline.decrypt_items([check_rec], {parent_id: class_key})
        if len(check_items) != 1 or check_items[0].get("v_Data") != password.encode("utf-8"):
            raise OctagonError("pre-flight self-decryption check failed; aborting write")

        save_req = ckks.build_record_save_request(
            raw_record, merge=True, save_semantics=ckks.SAVE_SEMANTICS_IF_NOT_EXISTS)
        resp_bytes = self.transport.save_record(save_req)
        saved = ckks.parse_record_save_response(resp_bytes)
        return {
            "uuid": item_uuid,
            "etag": saved.get("etag") or "",
            "parent_key_id": parent_id,
            "domain": plist_dict["srvr"],
            "username": plist_dict["acct"],
            "title": plist_dict["labl"],
            "mdat": float(time.time()),
            "record": saved.get("record"),
        }

    def update_password_item(self, item_uuid: str, *, expected_etag: str,
                             domain: str | None = None, username: str | None = None,
                             password: str | None = None, label: str | None = None,
                             comment: str | None = None,
                             zone: str = "Passwords") -> dict:
        """LIVE (WRITE). Update a single existing `item` record with strict etag concurrency guard.

        Safety guards:
          - Requires an explicit `expected_etag` and verifies the live server record matches it.
          - Decrypts the existing item plist and overlays only the requested fields (preserving
            `cdat` and all other attributes, mirroring Apple's `CKKSItemEncrypter`).
          - Uses `SAVE_SEMANTICS_IF_UNCHANGED` with `etag` so CloudKit rejects any concurrent change.
          - Self-verifies local round-trip decryption before transmitting.
        """
        if not expected_etag:
            raise OctagonError("expected_etag is required for safe item updates")
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        zid, records = self.fetch_zone_records(zone)
        target = next((r for r in records if r.type == "item" and r.record_name == item_uuid), None)
        if target is None:
            raise OctagonError(f"item {item_uuid} not found in zone {zone!r}")
        if target.etag != expected_etag:
            raise OctagonError(
                f"etag mismatch for {item_uuid}: expected {expected_etag!r}, server has {target.etag!r}")

        all_synckeys = [r for r in records if r.type == "synckey"] + list(view_synckeys)
        class_keys = pipeline.unwrap_class_keys(all_synckeys, tlks)
        decrypted = pipeline.decrypt_items([target], class_keys)
        if len(decrypted) != 1:
            raise OctagonError(f"cannot decrypt existing item {item_uuid}; aborting update")
        item_dict = {k: v for k, v in decrypted[0].items() if not str(k).startswith("_ck_")}

        # Resolve current classA key for re-encryption
        parent_id = next(
            (r.get_str("parentkeyref") for r in records
             if r.type == "currentkey" and r.record_name == "classA"),
            target.get_str("parentkeyref"),
        )
        class_key = class_keys.get(parent_id)
        if not parent_id or class_key is None:
            raise OctagonError("could not resolve classA key for update")

        from datetime import datetime, timezone
        if domain is not None:
            item_dict["srvr"] = domain.strip()
        if username is not None:
            item_dict["acct"] = username
        if password is not None:
            item_dict["v_Data"] = password.encode("utf-8")
        if label is not None:
            item_dict["labl"] = label
        if comment is not None:
            item_dict["icmt"] = comment
        item_dict["mdat"] = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
        item_dict["tomb"] = 0
        # Drop stale local sha1 digest so macOS/iOS securityd recomputes it cleanly on import.
        item_dict.pop("sha1", None)

        encver = int(target.fields.get("encver", 2))
        gen = int(target.fields.get("gen", 0))
        fields = pipeline.encrypt_item_record(
            item_uuid, item_dict, parent_key_id=parent_id, parent_class_key64=class_key,
            encver=encver, gen=gen, existing_fields=target.fields)
        raw_record = ckks.encode_record(item_uuid, "item", zid, fields, etag=expected_etag)

        # Pre-flight self-decryption check
        check_rec = ckks.parse_record(raw_record)
        check_items = pipeline.decrypt_items([check_rec], {parent_id: class_key})
        if len(check_items) != 1 or check_items[0].get("v_Data") != item_dict["v_Data"]:
            raise OctagonError("pre-flight self-decryption check failed; aborting update")

        save_req = ckks.build_record_save_request(
            raw_record, merge=True, save_semantics=ckks.SAVE_SEMANTICS_IF_UNCHANGED)
        resp_bytes = self.transport.save_record(save_req)
        saved = ckks.parse_record_save_response(resp_bytes)
        return {
            "uuid": item_uuid,
            "etag": saved.get("etag") or "",
            "parent_key_id": parent_id,
            "domain": str(item_dict.get("srvr") or ""),
            "username": str(item_dict.get("acct") or ""),
            "title": str(item_dict.get("labl") or ""),
            "mdat": float(time.time()),
            "record": saved.get("record"),
        }

    def delete_password_item(self, item_uuid: str, *, expected_domain: str | None = None,
                             zone: str = "Passwords") -> None:
        """LIVE (WRITE). Delete a single `item` record via CloudKit record/delete (op 214).

        Safety guard: verifies the record exists in `zone` (and if `expected_domain` is given,
        decrypts it first and refuses to delete unless `srvr` matches `expected_domain`!).
        """
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        zid, records = self.fetch_zone_records(zone)
        target = next((r for r in records if r.type == "item" and r.record_name == item_uuid), None)
        if target is None:
            raise OctagonError(f"refusing to delete: item {item_uuid} not found in zone {zone!r}")
        if expected_domain is not None:
            all_synckeys = [r for r in records if r.type == "synckey"] + list(view_synckeys)
            class_keys = pipeline.unwrap_class_keys(all_synckeys, tlks)
            decrypted = pipeline.decrypt_items([target], class_keys)
            if len(decrypted) != 1 or decrypted[0].get("srvr") != expected_domain:
                raise OctagonError(
                    f"refusing to delete {item_uuid}: domain check failed "
                    f"(expected {expected_domain!r})")
        del_req = ckks.build_record_delete_request(item_uuid, zid)
        self.transport.delete_record(del_req)

    def create_passkey_item(self, *, rp_id: str, user_handle: bytes, user_name: str,
                            display_name: str | None = None,
                            private_key_x963: bytes | None = None,
                            prf_secret: bytes | None = None,
                            zone: str = "Passwords",
                            record_uuid: str | None = None) -> dict:
        """LIVE (WRITE). Create a single synced WebAuthn passkey (`com.apple.webkit.webauthn`)
        in the `Passwords` CKKS zone under `currentkey/classA`.

        Safety guards mirror `create_password_item`:
          - Fresh uppercase UUIDv4 checked for zero collision in the zone.
          - `SAVE_SEMANTICS_IF_NOT_EXISTS` so CloudKit refuses to overwrite any existing record.
          - Full pre-flight local round-trip parse + decrypt + `Passkey.from_item` + assertion
            self-verification before transmitting a single byte.
        """
        parent_id, class_key, zid, existing = self.resolve_zone_class_key(zone, "classA")
        existing_names = {r.record_name for r in existing}
        item_uuid = (record_uuid or str(_uuid.uuid4())).upper()
        if item_uuid in existing_names:
            raise OctagonError(f"refusing to create passkey: UUID {item_uuid} already exists")

        plist_dict, pk = passkey_store.build_webauthn_passkey_plist(
            rp_id=rp_id,
            user_handle=user_handle,
            user_name=user_name,
            display_name=display_name,
            private_key_x963=private_key_x963,
            prf_secret=prf_secret,
        )
        fields = pipeline.encrypt_item_record(
            item_uuid, plist_dict, parent_key_id=parent_id, parent_class_key64=class_key)
        raw_record = ckks.encode_record(item_uuid, "item", zid, fields)

        # Mandatory pre-flight self-check
        check_rec = ckks.parse_record(raw_record)
        check_items = pipeline.decrypt_items([check_rec], {parent_id: class_key})
        check_pk = passkey_store.Passkey.from_item(check_items[0]) if len(check_items) == 1 else None
        if check_pk is None or check_pk.credential_id != pk.credential_id:
            raise OctagonError("pre-flight passkey self-decryption check failed; aborting write")

        save_req = ckks.build_record_save_request(
            raw_record, merge=True, save_semantics=ckks.SAVE_SEMANTICS_IF_NOT_EXISTS)
        resp_bytes = self.transport.save_record(save_req)
        saved = ckks.parse_record_save_response(resp_bytes)
        saved_etag = saved.get("etag") or ""
        pk_with_meta = dataclasses.replace(pk, record_uuid=item_uuid, etag=saved_etag)
        return {
            "uuid": item_uuid,
            "etag": saved_etag,
            "parent_key_id": parent_id,
            "passkey": pk_with_meta,
            "registration": pk_with_meta.registration_response(),
            "record": saved.get("record"),
        }

    def delete_passkey_item(self, item_uuid: str, *, expected_rp_id: str | None = None,
                            zone: str = "Passwords") -> None:
        """LIVE (WRITE). Delete a single passkey record via CloudKit record/delete (op 214),
        optionally verifying its decrypted `rpId` before deleting."""
        tlks, view_synckeys = self.fetch_recoverable_tlks()
        zid, records = self.fetch_zone_records(zone)
        target = next((r for r in records if r.type == "item" and r.record_name == item_uuid), None)
        if target is None:
            raise OctagonError(f"refusing to delete: passkey {item_uuid} not found in zone {zone!r}")
        if expected_rp_id is not None:
            all_synckeys = [r for r in records if r.type == "synckey"] + list(view_synckeys)
            class_keys = pipeline.unwrap_class_keys(all_synckeys, tlks)
            decrypted = pipeline.decrypt_items([target], class_keys)
            pk = passkey_store.Passkey.from_item(decrypted[0]) if len(decrypted) == 1 else None
            if pk is None or pk.rp_id != passkey_store.normalize_rp_id(expected_rp_id):
                raise OctagonError(
                    f"refusing to delete {item_uuid}: rpId check failed (expected {expected_rp_id!r})")
        del_req = ckks.build_record_delete_request(item_uuid, zid)
        self.transport.delete_record(del_req)
