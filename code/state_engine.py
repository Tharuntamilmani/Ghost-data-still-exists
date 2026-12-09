"""Temporal state reconstruction and policy evaluation at audit_at."""

import csv
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from code.evidence_parsers import EvidenceObservation, infer_category
from code.identity_resolver import SubjectIdentity


@dataclass
class ResourceDecision:
    system_id: str
    resource_id: str
    data_category: str
    current_state: str
    required_state: str
    is_compliant: bool
    evidence_id: str


class StateEngine:
    """Links resources to subjects and evaluates compliance at audit_at."""

    def __init__(
        self,
        observations: List[EvidenceObservation],
        system_activity_csv: Path,
    ):
        self.observations = observations
        self.activities: List[dict] = []
        with open(system_activity_csv, encoding="utf-8", newline="") as f:
            self.activities = list(csv.DictReader(f))

        # Global resource_id -> set of linked user_ids / emails
        self.resource_links: Dict[str, Set[str]] = defaultdict(set)
        self.activity_ops: Dict[str, Set[str]] = defaultdict(set)
        self.account_snapshot_files: List[Tuple[str, str]] = []  # (captured_at, file_id)
        self._build_global_links()

    def _build_global_links(self) -> None:
        # 1. From LINK_RESOURCE_IDENTITY and operation types in system_activity.csv
        for act in self.activities:
            rid = act["resource_id"].strip()
            self.activity_ops[rid].add(act["event_type"].strip())
            if act["event_type"] == "LINK_RESOURCE_IDENTITY":
                details = act["details"]
                for m in re.findall(r"\b(user_\d+)\b", details):
                    self.resource_links[rid].add(m)
                for m in re.findall(r"[\w.+-]+@[\w.-]+\.\w+", details):
                    self.resource_links[rid].add(m.lower())

        # 2. From any EvidenceObservation that has identifiers
        seen_acct_files: Dict[str, str] = {}
        seen_analytics_files: Dict[str, str] = {}
        for o in self.observations:
            if o.system_id == "account_service" and o.source_kind == "file":
                seen_acct_files[o.evidence_id] = o.file_captured_at
            if o.system_id == "analytics_platform" and o.source_kind == "file":
                seen_analytics_files[o.evidence_id] = o.file_captured_at
            if o.user_id:
                self.resource_links[o.resource_id].add(o.user_id)
            if o.email:
                self.resource_links[o.resource_id].add(o.email.lower())
            if o.phone:
                self.resource_links[o.resource_id].add(o.phone)
            if o.email_hash:
                self.resource_links[o.resource_id].add(o.email_hash.lower())
        self.account_snapshot_files = sorted((ts, fid) for fid, ts in seen_acct_files.items())
        self.analytics_snapshot_files = sorted((ts, fid) for fid, ts in seen_analytics_files.items())

    def _matches_subject(self, o: EvidenceObservation, subj: SubjectIdentity) -> bool:
        if o.user_id and o.user_id == subj.user_id:
            return True
        if o.email and o.email.lower() in subj.emails:
            return True
        if o.phone and o.phone in subj.phones:
            return True
        if o.email_hash and o.email_hash.lower() in subj.email_hashes:
            return True
        # Check propagated links for anonymized/absent records
        links = self.resource_links.get(o.resource_id, set())
        if subj.user_id in links:
            return True
        if any(e in links for e in subj.emails):
            return True
        if any(p in links for p in subj.phones):
            return True
        if any(h in links for h in subj.email_hashes):
            return True
        return False

    def evaluate_case(
        self,
        subj: Optional[SubjectIdentity],
        requested_at: str,
        reported_at: str,
        audit_at: str,
        reported_status: str = "",
    ) -> List[ResourceDecision]:
        if subj is None:
            return []

        # Filter observations where observed_at <= audit_at and matching subject
        matched_obs = [
            o for o in self.observations
            if o.observed_at <= audit_at and self._matches_subject(o, subj)
        ]

        # Group by (system_id, resource_id)
        by_res: Dict[Tuple[str, str], List[EvidenceObservation]] = defaultdict(list)
        for o in matched_obs:
            by_res[(o.system_id, o.resource_id)].append(o)

        decisions: List[ResourceDecision] = []
        account_decisions: List[Tuple[str, ResourceDecision]] = []
        has_analytics = False
        for (sys_id, rid), obs_list in by_res.items():
            # Prefer files captured <= audit_at when available
            valid_file_obs = [o for o in obs_list if o.file_captured_at <= audit_at]
            pool = valid_file_obs if valid_file_obs else obs_list
            pool.sort(key=lambda x: (x.file_captured_at, x.observed_at))
            latest_file_id = pool[-1].evidence_id
            same_file_obs = [o for o in pool if o.evidence_id == latest_file_id]

            chosen = same_file_obs[-1]
            for o in same_file_obs:
                if o.state in ("PRESENT", "IDENTIFIABLE", "ACTIVE"):
                    chosen = o
                    break

            cat = chosen.data_category
            if rid.startswith("support_") and "DELETE_RECORD" in self.activity_ops.get(rid, set()):
                cat = "SUPPORT_ATTACHMENT"
            elif rid.startswith("analytics_") and "DELETE_RECORD" in self.activity_ops.get(rid, set()):
                cat = "SECONDARY_IDENTIFIER"

            # If only seen in a future-exported file, only keep as retained security audit verification
            if not valid_file_obs and cat != "SECURITY_AUDIT_LOG":
                continue

            state = chosen.state
            ev_id = chosen.evidence_id
            dec = self._apply_policy(sys_id, rid, cat, state, ev_id)
            if sys_id == "account_service":
                account_decisions.append((chosen.observed_at, dec))
            else:
                if sys_id == "analytics_platform":
                    has_analytics = True
                decisions.append(dec)

        # If multiple account_service resources matched (e.g., historical case), keep the latest one
        if account_decisions:
            account_decisions.sort(key=lambda x: x[0])
            decisions.append(account_decisions[-1][1])
            has_account_service = True
        else:
            has_account_service = False

        rep_dt = datetime.fromisoformat(reported_at.replace("Z", "+00:00"))
        win_start = max(requested_at, (rep_dt - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))

        # If account_service wasn't found in observations, resolve from system_activity near reported_at
        if not has_account_service:
            status_to_res = {
                "COMPLETE": "SUCCESS",
                "PARTIALLY_COMPLETE": "PARTIAL",
                "NOT_STARTED": "FAILED",
            }
            expected_res = status_to_res.get(reported_status)
            acct_cands = [
                a for a in self.activities
                if a["resource_id"].startswith("account_")
                and win_start <= a["event_time"] <= reported_at
                and a["event_type"] == "DELETE_RECORD"
                and not (self.resource_links.get(a["resource_id"], set()) - {subj.user_id, *subj.emails, *subj.phones, *subj.email_hashes})
            ]
            if expected_res and len(acct_cands) > 1:
                filtered = [a for a in acct_cands if a["reported_result"] == expected_res]
                if filtered:
                    acct_cands = filtered
            snap_fid = ""
            cited_fids = {d.evidence_id for d in decisions if d.evidence_id}
            for ts, fid in self.account_snapshot_files:
                if ts <= audit_at:
                    snap_fid = fid
            for ts, fid in self.account_snapshot_files:
                if ts <= audit_at and fid in cited_fids:
                    snap_fid = fid
            if len(acct_cands) == 1 and snap_fid:
                decisions.append(
                    self._apply_policy("account_service", acct_cands[0]["resource_id"].strip(), "USER_PROFILE", "ABSENT", snap_fid)
                )

        # If analytics_platform wasn't found in observations (because anonymized to null), check system_activity
        if not has_analytics:
            ana_cands = [
                a for a in self.activities
                if a["resource_id"].startswith("analytics_")
                and win_start <= a["event_time"] <= reported_at
                and a["event_type"] == "ANONYMIZE_RECORD"
                and a["reported_result"] == "SUCCESS"
                and not (self.resource_links.get(a["resource_id"], set()) - {subj.user_id, *subj.emails, *subj.phones, *subj.email_hashes})
            ]
            # Pick evidence file that actually contains this analytics_rid <= audit_at
            if len(ana_cands) == 1:
                ana_rid = ana_cands[0]["resource_id"].strip()
                ana_obs = [o for o in self.observations if o.resource_id == ana_rid and o.file_captured_at <= audit_at]
                if ana_obs:
                    ana_obs.sort(key=lambda x: (x.file_captured_at, x.observed_at))
                    decisions.append(
                        self._apply_policy("analytics_platform", ana_rid, "ANALYTICS_PROFILE", ana_obs[-1].state, ana_obs[-1].evidence_id)
                    )

        return decisions

    def _apply_policy(
        self,
        sys_id: str,
        rid: str,
        cat: str,
        state: str,
        ev_id: str,
    ) -> ResourceDecision:
        if cat in (
            "USER_PROFILE",
            "SECONDARY_IDENTIFIER",
            "SEARCH_INDEX_ENTRY",
            "CACHE_ENTRY",
            "SUPPORT_ATTACHMENT",
            "USER_EXPORT",
            "MARKETING_PROFILE",
        ):
            req = "ABSENT"
            ok = state == "ABSENT"
        elif cat in ("ANALYTICS_PROFILE", "PRODUCT_TELEMETRY"):
            req = "ANONYMIZED"
            ok = state == "ANONYMIZED"
        elif cat in ("SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG", "ACCOUNT_TOMBSTONE"):
            req = "REDACTED"
            ok = state == "REDACTED"
        elif cat == "DATA_FLOW":
            req = "DISABLED"
            ok = state == "DISABLED"
        elif cat == "BACKUP_ARCHIVE":
            req = "BLOCKED"
            ok = state == "BLOCKED"
        elif cat in ("SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"):
            req = "PRESENT"
            ok = state == "PRESENT"
        else:
            req = "ABSENT"
            ok = state == "ABSENT"

        return ResourceDecision(
            system_id=sys_id,
            resource_id=rid,
            data_category=cat,
            current_state=state,
            required_state=req,
            is_compliant=ok,
            evidence_id=ev_id,
        )
