"""Custom evaluation test cases for temporal cutoff, tombstones, and non-deletion intent."""

import tempfile
from pathlib import Path

from code.evidence_parsers import EvidenceObservation
from code.identity_resolver import SubjectIdentity
from code.intent_classifier import classify_request_heuristic
from code.planner import build_case_plan
from code.state_engine import StateEngine


def run_custom_cases() -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as tmp:
        tmp.write("activity_id,event_time,event_type,source_system,target_system,resource_id,reported_result,details\n")
        act_path = Path(tmp.name)

    try:
        # Case A: Temporal audit_at cutoff (remediated AFTER audit_at -> still INCOMPLETE at audit_at)
        obs_a = [
            EvidenceObservation(
                evidence_id="evidence_custom_1",
                source_kind="file",
                observed_at="2026-09-10T10:00:00Z",
                file_captured_at="2026-09-10T10:00:00Z",
                system_id="search_service",
                resource_id="search_999",
                data_category="SEARCH_INDEX_ENTRY",
                state="PRESENT",
                user_id="user_999",
                email="alice@example.com",
            ),
            EvidenceObservation(
                evidence_id="evidence_custom_2",
                source_kind="file",
                observed_at="2026-09-20T10:00:00Z",
                file_captured_at="2026-09-20T10:00:00Z",
                system_id="search_service",
                resource_id="search_999",
                data_category="SEARCH_INDEX_ENTRY",
                state="ABSENT",
                user_id="user_999",
                email="alice@example.com",
            ),
        ]
        eng_a = StateEngine(obs_a, act_path)
        subj_a = SubjectIdentity(user_id="user_999", emails={"alice@example.com"})
        dec_a = eng_a.evaluate_case(subj_a, "2026-09-01T00:00:00Z", "2026-09-05T00:00:00Z", "2026-09-15T00:00:00Z")
        st_a, steps_a = build_case_plan(classify_request_heuristic("Please delete my account."), dec_a)
        assert st_a == "INCOMPLETE" and steps_a[0]["operation"] == "REPORT_REMAINING_RECORD"
        print("Custom Case 1 (Temporal audit_at cutoff): PASS")

        # Case B: Account tombstone exposing email -> REDACT_RECORD
        obs_b = [
            EvidenceObservation(
                evidence_id="evidence_custom_3",
                source_kind="file",
                observed_at="2026-09-12T10:00:00Z",
                file_captured_at="2026-09-12T10:00:00Z",
                system_id="identity_service",
                resource_id="tombstone_888",
                data_category="ACCOUNT_TOMBSTONE",
                state="IDENTIFIABLE",
                user_id="user_888",
                email="bob@example.com",
            )
        ]
        eng_b = StateEngine(obs_b, act_path)
        subj_b = SubjectIdentity(user_id="user_888", emails={"bob@example.com"})
        dec_b = eng_b.evaluate_case(subj_b, "2026-09-01T00:00:00Z", "2026-09-05T00:00:00Z", "2026-09-15T00:00:00Z")
        st_b, steps_b = build_case_plan(classify_request_heuristic("Erase my personal data."), dec_b)
        assert st_b == "INCOMPLETE" and steps_b[1]["operation"] == "REDACT_RECORD"
        print("Custom Case 2 (Tombstone PII redaction): PASS")

        # Case C: Non-deletion request (marketing opt-out) -> NOT_APPLICABLE, []
        st_c, steps_c = build_case_plan(
            classify_request_heuristic("Please remove me from marketing lists only. Keep my account active."),
            dec_b,
        )
        assert st_c == "NOT_APPLICABLE" and steps_c == []
        print("Custom Case 3 (Non-deletion intent): PASS")
    finally:
        act_path.unlink(missing_ok=True)


if __name__ == "__main__":
    run_custom_cases()
