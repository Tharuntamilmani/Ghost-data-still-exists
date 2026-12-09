"""Unified parsers for all 94 evidence files (SQL, JSON, LOG, TXT, PDF, PNG) and system_activity.csv."""

import csv
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import fitz  # PyMuPDF


@dataclass
class EvidenceObservation:
    evidence_id: str
    source_kind: str  # "file" or "activity"
    observed_at: str
    file_captured_at: str
    system_id: str
    resource_id: str
    data_category: str
    state: str  # PRESENT, ABSENT, IDENTIFIABLE, ANONYMIZED, REDACTED, ACTIVE, DISABLED, BLOCKED
    user_id: Optional[str] = None
    email: Optional[str] = None
    phone: Optional[str] = None
    name: Optional[str] = None
    email_hash: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


COLLECTION_TO_CATEGORY = {
    "customer_profiles": "USER_PROFILE",
    "customer_search_documents": "SEARCH_INDEX_ENTRY",
    "customer_analytics_reports": "ANALYTICS_PROFILE",
    "customer_analytics_profiles": "ANALYTICS_PROFILE",
    "support_conversations": "SUPPORT_MESSAGE",
    "support_attachments": "SUPPORT_ATTACHMENT",
    "customer_exports": "USER_EXPORT",
    "customer_export_jobs": "USER_EXPORT",
    "connector_configurations": "DATA_FLOW",
    "backup_catalog": "BACKUP_ARCHIVE",
    "security_audit_events": "SECURITY_AUDIT_LOG",
    "account_tombstones": "ACCOUNT_TOMBSTONE",
    "marketing_profiles": "MARKETING_PROFILE",
    "cache_entries": "CACHE_ENTRY",
    "email_delivery_logs": "EMAIL_DELIVERY_LOG",
    "product_telemetry": "PRODUCT_TELEMETRY",
    "secondary_identifiers": "SECONDARY_IDENTIFIER",
    "legal_holds": "LEGAL_HOLD_RECORD",
}


def infer_category(system_id: str, resource_id: str, collection: str = "", explicit_cat: str = "") -> str:
    if explicit_cat:
        return explicit_cat
    if collection in COLLECTION_TO_CATEGORY:
        return COLLECTION_TO_CATEGORY[collection]
    if resource_id.startswith("tombstone_"):
        return "ACCOUNT_TOMBSTONE"
    if resource_id.startswith("account_"):
        return "USER_PROFILE"
    if resource_id.startswith("search_"):
        return "SEARCH_INDEX_ENTRY"
    if resource_id.startswith("analytics_"):
        return "ANALYTICS_PROFILE"
    if resource_id.startswith("support_"):
        return "SUPPORT_MESSAGE"
    if resource_id.startswith("export_"):
        return "USER_EXPORT"
    if resource_id.startswith("backup_"):
        return "BACKUP_ARCHIVE"
    if resource_id.startswith("data_flow_"):
        return "DATA_FLOW"
    if resource_id.startswith("audit_record_"):
        return "SECURITY_AUDIT_LOG"
    if resource_id.startswith("marketing_"):
        return "MARKETING_PROFILE"
    if resource_id.startswith("cache_"):
        return "CACHE_ENTRY"
    if resource_id.startswith("email_delivery_"):
        return "EMAIL_DELIVERY_LOG"
    if resource_id.startswith("telemetry_"):
        return "PRODUCT_TELEMETRY"
    if resource_id.startswith("legal_hold_"):
        return "LEGAL_HOLD_RECORD"
    return "USER_PROFILE"


def _clean(val: Any) -> Optional[str]:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.lower() in ("null", "none", "[redacted]", "no direct identifier"):
        return None
    return s


def _has_direct_pii(rec: dict) -> bool:
    for k in ("email", "phone", "full_name", "display_name", "name", "email_hash", "requester_email", "requester_phone", "requester_name", "owner_email", "owner_phone", "customer_email"):
        v = _clean(rec.get(k))
        if v:
            return True
    msg = _clean(rec.get("message_text") or rec.get("message_excerpt"))
    if msg and ("@" in msg or re.search(r"\+\d{1,3}", msg)):
        return True
    return False


def _obs_from_record_dict(
    file_id: str,
    observed_at: str,
    system_id: str,
    collection: str,
    rec: dict,
    explicit_cat: str = "",
) -> Optional[EvidenceObservation]:
    rid = _clean(rec.get("resource_id"))
    if not rid:
        return None

    doc = rec.get("document") if isinstance(rec.get("document"), dict) else {}
    merged = {**rec, **doc}
    cat = infer_category(system_id, rid, collection, explicit_cat)

    uid = _clean(merged.get("user_id") or merged.get("customer_reference") or merged.get("subject_reference"))
    email = _clean(merged.get("email") or merged.get("requester_email") or merged.get("owner_email") or merged.get("customer_email") or merged.get("subject_selector"))
    if email and "@" not in email and email.startswith("user_"):
        uid = uid or email
        email = None
    phone = _clean(merged.get("phone") or merged.get("requester_phone") or merged.get("owner_phone"))
    name = _clean(merged.get("full_name") or merged.get("display_name") or merged.get("name") or merged.get("requester_name"))
    ehash = _clean(merged.get("email_hash"))

    # Determine state based on category and fields
    if cat == "DATA_FLOW":
        enabled = merged.get("enabled")
        state = "ACTIVE" if enabled in (True, 1, "true", "TRUE") else "DISABLED"
    elif cat == "BACKUP_ARCHIVE":
        allowed = merged.get("restore_allowed")
        state = "ACTIVE" if allowed in (True, 1, "true", "TRUE") else "BLOCKED"
    elif cat == "ANALYTICS_PROFILE" or cat == "PRODUCT_TELEMETRY":
        state = "IDENTIFIABLE" if (uid or _has_direct_pii(merged)) else "ANONYMIZED"
    elif cat == "SUPPORT_MESSAGE":
        state = "IDENTIFIABLE" if _has_direct_pii(merged) else "REDACTED"
    elif cat == "ACCOUNT_TOMBSTONE":
        state = "IDENTIFIABLE" if _has_direct_pii(merged) else "REDACTED"
    elif cat == "USER_EXPORT":
        dl = merged.get("download_available")
        state = "PRESENT" if dl is not False else "ABSENT"
    elif cat == "SECURITY_AUDIT_LOG":
        state = "PRESENT"
    else:
        state = "PRESENT"

    return EvidenceObservation(
        evidence_id=file_id,
        source_kind="file",
        observed_at=observed_at,
        file_captured_at=observed_at,
        system_id=system_id,
        resource_id=rid,
        data_category=cat,
        state=state,
        user_id=uid,
        email=email.lower() if email else None,
        phone=phone,
        name=name,
        email_hash=ehash.lower() if ehash else None,
        details=merged,
    )


def parse_all_evidence_files(
    evidence_manifest_csv: Path,
    dataset_dir: Path,
    image_cache_json: Path,
) -> List[EvidenceObservation]:
    observations: List[EvidenceObservation] = []
    image_cache: Dict[str, List[dict]] = {}
    if image_cache_json.exists():
        image_cache = json.loads(image_cache_json.read_text(encoding="utf-8"))

    with open(evidence_manifest_csv, encoding="utf-8", newline="") as f:
        manifest = list(csv.DictReader(f))

    for row in manifest:
        file_id = row["file_id"].strip()
        rel_path = row["file_path"].strip()
        captured_at = row["captured_at"].strip()
        full_path = dataset_dir / rel_path
        if not full_path.exists():
            continue

        ext = full_path.suffix.lower()
        file_obs: List[EvidenceObservation] = []
        if ext == ".sql":
            file_obs = _parse_sql(file_id, captured_at, full_path)
        elif ext == ".json":
            file_obs = _parse_json(file_id, captured_at, full_path)
        elif ext == ".log":
            file_obs = _parse_log(file_id, captured_at, full_path)
        elif ext == ".txt":
            file_obs = _parse_txt(file_id, captured_at, full_path)
        elif ext == ".pdf":
            file_obs = _parse_pdf(file_id, captured_at, full_path)
        elif ext == ".png":
            file_obs = _parse_png_cache(file_id, captured_at, rel_path, image_cache)

        for o in file_obs:
            o.file_captured_at = captured_at
        observations.extend(file_obs)

    return observations


def _parse_sql(file_id: str, captured_at: str, path: Path) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(path.read_text(encoding="utf-8"))

    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for t in tables:
        if t == "snapshot_scope":
            continue
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM {t}")]
        for r in rows:
            ts = _clean(r.get("updated_at") or r.get("indexed_at")) or captured_at
            if "record_json" in r:
                rec = json.loads(r["record_json"])
                sys_id = r["origin_system"]
                col = r["collection_name"]
                o = _obs_from_record_dict(file_id, ts, sys_id, col, rec)
                if o:
                    o.details["_sql_table"] = t
                    obs.append(o)
            else:
                table_sys_map = {
                    "customer_profiles": ("account_service", "USER_PROFILE"),
                    "customer_profiles_primary": ("account_service", "USER_PROFILE"),
                    "customer_profiles_failover_replica": ("account_service", "USER_PROFILE"),
                    "customer_search_documents": ("search_service", "SEARCH_INDEX_ENTRY"),
                    "search_documents_primary": ("search_service", "SEARCH_INDEX_ENTRY"),
                    "customer_analytics_profiles": ("analytics_platform", "ANALYTICS_PROFILE"),
                    "support_records": ("support_platform", "SUPPORT_MESSAGE"),
                    "customer_exports": ("export_service", "USER_EXPORT"),
                    "connector_subscriptions": ("integration_service", "DATA_FLOW"),
                    "backup_restore_entries": ("backup_service", "BACKUP_ARCHIVE"),
                    "security_audit_records": ("security_service", "SECURITY_AUDIT_LOG"),
                }
                sys_id, cat = table_sys_map.get(t, ("account_service", ""))
                o = _obs_from_record_dict(file_id, ts, sys_id, "", r, explicit_cat=cat)
                if o:
                    o.details["_sql_table"] = t
                    obs.append(o)
    conn.close()
    return obs


def _parse_json(file_id: str, captured_at: str, path: Path) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    data = json.loads(path.read_text(encoding="utf-8"))

    # Schema 1: snapshot bundle
    if "snapshots" in data:
        for snap in data["snapshots"]:
            ts = _clean(snap.get("captured_at")) or captured_at
            sys_id = snap["data_store"]
            col = snap.get("collection", "")
            for rec in snap.get("records", []):
                o = _obs_from_record_dict(file_id, ts, sys_id, col, rec)
                if o:
                    obs.append(o)

    # Schema 2: analytics/export collection
    elif "collection" in data and "records" in data:
        ts = _clean(data.get("captured_at")) or captured_at
        col = data["collection"]
        sys_id = "export_service" if "export" in col else "analytics_platform"
        for rec in data["records"]:
            o = _obs_from_record_dict(file_id, ts, sys_id, col, rec)
            if o:
                obs.append(o)

    # Schema 3: origin + records (connector_configurations, security_audit_ledger, customer_export_manifest)
    elif "origin" in data and "records" in data:
        for rec in data["records"]:
            ts = _clean(rec.get("recorded_at") or data.get("exported_at")) or captured_at
            sys_id = rec["system"]
            rid = rec["resource_id"]
            rtype = rec.get("record_type", "")
            res = rec.get("result", "")
            subj = _clean(rec.get("subject_reference"))
            uid = subj if (subj and subj.startswith("user_")) else None
            email = subj.lower() if (subj and "@" in subj) else None

            state_map = {
                "NOT_FOUND": "ABSENT",
                "ABSENT": "ABSENT",
                "FOUND": "PRESENT",
                "IDENTIFIABLE": "IDENTIFIABLE",
                "ANONYMIZED": "ANONYMIZED",
                "REDACTED": "REDACTED",
                "ACTIVE": "ACTIVE",
                "DISABLED": "DISABLED",
                "BLOCKED": "BLOCKED",
            }
            state = state_map.get(res, "PRESENT")
            cat = infer_category(sys_id, rid, "", rtype)
            obs.append(
                EvidenceObservation(
                    evidence_id=file_id,
                    source_kind="file",
                    observed_at=ts,
                    file_captured_at=captured_at,
                    system_id=sys_id,
                    resource_id=rid,
                    data_category=cat,
                    state=state,
                    user_id=uid,
                    email=email,
                    details=rec,
                )
            )

    # Schema 4: service_resource_export
    elif "service_exports" in data:
        se = data["service_exports"]
        for sys_id, sub in se.items():
            if not isinstance(sub, dict):
                continue
            for list_key, items in sub.items():
                if not isinstance(items, list):
                    continue
                for item in items:
                    ts = _clean(item.get("observed_at") or item.get("recorded_at") or data.get("exported_at")) or captured_at
                    rid = _clean(item.get("resource_id"))
                    if not rid:
                        continue
                    # account_service profile_lookups
                    if sys_id == "account_service" and "status_code" in item:
                        prof = item.get("profile")
                        if item["status_code"] == 404 or prof is None:
                            obs.append(
                                EvidenceObservation(
                                    evidence_id=file_id,
                                    source_kind="file",
                                    observed_at=ts,
                                    file_captured_at=captured_at,
                                    system_id=sys_id,
                                    resource_id=rid,
                                    data_category="USER_PROFILE",
                                    state="ABSENT",
                                    details=item,
                                )
                            )
                        else:
                            rec = {"resource_id": rid, **prof}
                            o = _obs_from_record_dict(file_id, ts, sys_id, "customer_profiles", rec)
                            if o:
                                obs.append(o)
                    elif sys_id == "search_service":
                        hits = item.get("hits")
                        if isinstance(hits, dict):
                            docs = hits.get("documents") or []
                            if hits.get("total", 0) == 0 or not docs:
                                obs.append(
                                    EvidenceObservation(
                                        evidence_id=file_id,
                                        source_kind="file",
                                        observed_at=ts,
                                        file_captured_at=captured_at,
                                        system_id=sys_id,
                                        resource_id=rid,
                                        data_category="SEARCH_INDEX_ENTRY",
                                        state="ABSENT",
                                        details=item,
                                    )
                                )
                            else:
                                for d_item in docs:
                                    rec = {"resource_id": rid, "document": d_item}
                                    o = _obs_from_record_dict(file_id, ts, sys_id, "customer_search_documents", rec)
                                    if o:
                                        obs.append(o)
                        else:
                            doc = item.get("document")
                            if item.get("hit") is False or doc is None:
                                obs.append(
                                    EvidenceObservation(
                                        evidence_id=file_id,
                                        source_kind="file",
                                        observed_at=ts,
                                        file_captured_at=captured_at,
                                        system_id=sys_id,
                                        resource_id=rid,
                                        data_category="SEARCH_INDEX_ENTRY",
                                        state="ABSENT",
                                        details=item,
                                    )
                                )
                            else:
                                rec = {"resource_id": rid, "document": doc}
                                o = _obs_from_record_dict(file_id, ts, sys_id, "customer_search_documents", rec)
                                if o:
                                    obs.append(o)
                    else:
                        o = _obs_from_record_dict(file_id, ts, sys_id, "", item)
                        if o:
                            obs.append(o)

    return obs


def _parse_log(file_id: str, captured_at: str, path: Path) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    # Track trace_id -> correlation/lookup keys within the log file
    trace_keys: Dict[str, Dict[str, Optional[str]]] = {}
    lines = path.read_text(encoding="utf-8").splitlines()

    kv_re = re.compile(r'(\w+)=("([^"]*)"|(\S+))')

    parsed_lines = []
    for line in lines:
        if not line.strip():
            continue
        ts = line.split()[0] if line[0].isdigit() else captured_at
        kv = {}
        for m in kv_re.finditer(line):
            kv[m.group(1)] = m.group(3) if m.group(3) is not None else m.group(4)
        parsed_lines.append((ts, kv))
        tid = kv.get("trace_id")
        if tid:
            tk = trace_keys.setdefault(tid, {})
            for kname in ("lookup_key", "match_key", "subject_key", "scan_key", "subject_ref", "correlation_key", "matched_value"):
                v = _clean(kv.get(kname))
                if v:
                    if v.startswith("user_"):
                        tk["user_id"] = v
                    elif "@" in v:
                        tk["email"] = v.lower()
                    elif v.startswith("+"):
                        tk["phone"] = v

    for ts, kv in parsed_lines:
        rid = _clean(kv.get("resource_id"))
        sys_id = _clean(kv.get("service"))
        if not rid or not sys_id:
            continue
        if sys_id == "support_replica":
            sys_id = "support_platform"
        event = kv.get("event", "")
        if event.endswith("_started") or event in ("connection_acquired", "dependency_retry", "dependency_recovered", "cache_lookup"):
            continue
        tid = kv.get("trace_id", "")
        tk = trace_keys.get(tid, {})

        uid = tk.get("user_id")
        email = tk.get("email")
        phone = tk.get("phone")
        ehash = None

        for kname in ("correlation_key", "matched_value", "subject_ref", "customer_reference", "email", "phone", "email_hash"):
            v = _clean(kv.get(kname))
            if v:
                if v.startswith("user_"):
                    uid = uid or v
                elif "@" in v:
                    email = email or v.lower()
                elif v.startswith("+"):
                    phone = phone or v
                elif re.fullmatch(r"[0-9a-fA-F]{64}", v):
                    ehash = ehash or v.lower()

        cat = infer_category(sys_id, rid)
        # Determine state from log event fields
        state = None
        if event == "profile_lookup_completed":
            state = "ABSENT" if kv.get("rows") == "0" or kv.get("http_status") == "404" else "PRESENT"
        elif event == "analytics_profile_read_completed":
            has_id = any(_clean(kv.get(k)) for k in ("customer_reference", "user_id", "email", "phone", "email_hash"))
            state = "IDENTIFIABLE" if has_id else "ANONYMIZED"
        elif event == "support_message_read_completed":
            has_id = any(_clean(kv.get(k)) for k in ("customer_reference", "email", "phone", "display_name"))
            state = "IDENTIFIABLE" if has_id else "REDACTED"
        elif event == "index_query_completed":
            state = "PRESENT" if kv.get("result") == "hit" else "ABSENT"
        elif event in ("message_pii_scan", "attachment_pii_scan"):
            state = "IDENTIFIABLE" if cat == "SUPPORT_MESSAGE" else "PRESENT"
            if kv.get("file"):
                cat = "SUPPORT_ATTACHMENT"
        elif event == "audit_record_read_completed":
            state = "PRESENT"
        elif "disabled" in event or kv.get("enabled") == "false":
            state = "DISABLED"
        elif "enabled" in event or kv.get("enabled") == "true":
            state = "ACTIVE"
        elif kv.get("restore_allowed") == "false":
            state = "BLOCKED"
        elif kv.get("restore_allowed") == "true":
            state = "ACTIVE"
        elif "anonymized" in event:
            state = "ANONYMIZED"
        elif "redacted" in event:
            state = "REDACTED"
        elif kv.get("rows") == "0" or kv.get("http_status") == "404" or kv.get("result") == "miss":
            state = "ABSENT"
        else:
            state = "PRESENT"

        obs.append(
            EvidenceObservation(
                evidence_id=file_id,
                source_kind="file",
                observed_at=ts,
                file_captured_at=captured_at,
                system_id=sys_id,
                resource_id=rid,
                data_category=cat,
                state=state,
                user_id=uid,
                email=email,
                phone=phone,
                email_hash=ehash,
                details=kv,
            )
        )
    return obs


def _parse_txt(file_id: str, captured_at: str, path: Path) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line.startswith("- "):
            continue
        parts = [p.strip() for p in line[2:].split("|")]
        if len(parts) < 6:
            continue
        ts, sys_id, rid, cat, status, note = parts[:6]
        state_map = {
            "NOT_FOUND": "ABSENT",
            "FOUND": "PRESENT",
            "IDENTIFIABLE": "IDENTIFIABLE",
            "ANONYMIZED": "ANONYMIZED",
            "REDACTED": "REDACTED",
            "ACTIVE": "ACTIVE",
            "DISABLED": "DISABLED",
            "BLOCKED": "BLOCKED",
        }
        state = state_map.get(status, status)
        uid = note if note.startswith("user_") else None
        email = note.lower() if "@" in note else None
        obs.append(
            EvidenceObservation(
                evidence_id=file_id,
                source_kind="file",
                observed_at=ts,
                file_captured_at=captured_at,
                system_id=sys_id,
                resource_id=rid,
                data_category=cat,
                state=state,
                user_id=uid,
                email=email,
                details={"note": note},
            )
        )
    return obs


def _parse_pdf(file_id: str, captured_at: str, path: Path) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    doc = fitz.open(str(path))
    txt = "\n".join(page.get_text() for page in doc)
    name_file = path.name

    if "account_history_report" in name_file:
        uid_m = re.search(r"\b(user_\d+)\b", txt)
        em_m = re.search(r"[\w.+-]+@[\w.-]+\.\w+", txt)
        obs.append(
            EvidenceObservation(
                evidence_id=file_id,
                source_kind="file",
                observed_at=captured_at,
                file_captured_at=captured_at,
                system_id="account_service",
                resource_id=uid_m.group(1) if uid_m else file_id,
                data_category="USER_PROFILE",
                state="PRESENT",
                user_id=uid_m.group(1) if uid_m else None,
                email=em_m.group(0).lower() if em_m else None,
                details={"pdf_type": "account_history_report"},
            )
        )
    elif "delivery_correction_attachment" in name_file:
        rid_m = re.search(r"\b(support_\d+)\b", txt)
        em_m = re.search(r"[\w.+-]+@[\w.-]+\.\w+", txt)
        ph_m = re.search(r"\+\d[\d\s-]+", txt)
        obs.append(
            EvidenceObservation(
                evidence_id=file_id,
                source_kind="file",
                observed_at=captured_at,
                file_captured_at=captured_at,
                system_id="support_platform",
                resource_id=rid_m.group(1) if rid_m else file_id,
                data_category="SUPPORT_ATTACHMENT",
                state="PRESENT",
                email=em_m.group(0).lower() if em_m else None,
                phone=ph_m.group(0).strip() if ph_m else None,
                details={"pdf_type": "delivery_correction_attachment"},
            )
        )
    elif "security_retention_extract" in name_file:
        rid_m = re.search(r"\b(audit_record_\d+)\b", txt)
        uid_m = re.search(r"\b(user_\d+)\b", txt)
        if rid_m:
            obs.append(
                EvidenceObservation(
                    evidence_id=file_id,
                    source_kind="file",
                    observed_at=captured_at,
                    file_captured_at=captured_at,
                    system_id="security_service",
                    resource_id=rid_m.group(1),
                    data_category="SECURITY_AUDIT_LOG",
                    state="PRESENT",
                    user_id=uid_m.group(1) if uid_m else None,
                    details={"pdf_type": "security_retention_extract"},
                )
            )
    return obs


def _parse_png_cache(
    file_id: str, captured_at: str, rel_path: str, cache: Dict[str, List[dict]]
) -> List[EvidenceObservation]:
    obs: List[EvidenceObservation] = []
    for item in cache.get(rel_path, []):
        obs.append(
            EvidenceObservation(
                evidence_id=file_id,
                source_kind="file",
                observed_at=captured_at,
                file_captured_at=captured_at,
                system_id=item["system_id"],
                resource_id=item["resource_id"],
                data_category=item["data_category"],
                state=item["state"],
                user_id=item.get("user_id"),
                email=item.get("email").lower() if item.get("email") else None,
                phone=item.get("phone"),
                name=item.get("name"),
                details=item,
            )
        )
    return obs
