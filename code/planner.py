"""Deterministic step planner, ordering, and schema validator."""

from typing import List, Tuple

from code.config import OPERATION_ORDER, OPERATION_STATE, PHASE_ORDER
from code.state_engine import ResourceDecision


def build_case_plan(
    intent: str,
    decisions: List[ResourceDecision],
) -> Tuple[str, List[dict]]:
    """Return (deletion_status, ordered steps list)."""
    if intent == "NOT_APPLICABLE":
        return "NOT_APPLICABLE", []

    findings: List[dict] = []
    remediations: List[dict] = []
    verifications: List[dict] = []

    non_compliant = [d for d in decisions if not d.is_compliant]
    is_incomplete = len(non_compliant) > 0

    for d in decisions:
        if not d.is_compliant:
            # Determine FINDING and REMEDIATION
            if d.required_state == "ABSENT":
                f_op = "REPORT_REMAINING_RECORD"
                r_op = "DELETE_RECORD"
                v_op = "VERIFY_RECORD_ABSENT"
            elif d.required_state == "REDACTED":
                f_op = "REPORT_EXPOSED_PII"
                r_op = "REDACT_RECORD"
                v_op = "VERIFY_RECORD_REDACTED"
            elif d.required_state == "ANONYMIZED":
                f_op = "REPORT_EXPOSED_PII"
                r_op = "ANONYMIZE_RECORD"
                v_op = "VERIFY_RECORD_ANONYMIZED"
            elif d.required_state == "DISABLED":
                f_op = "REPORT_ACTIVE_DATA_FLOW"
                r_op = "DISABLE_DATA_FLOW"
                v_op = "VERIFY_DATA_FLOW_DISABLED"
            elif d.required_state == "BLOCKED":
                f_op = "REPORT_RESTORE_RISK"
                r_op = "BLOCK_RESTORE"
                v_op = "VERIFY_RESTORE_BLOCKED"
            else:
                f_op = "REPORT_REMAINING_RECORD"
                r_op = "DELETE_RECORD"
                v_op = "VERIFY_RECORD_ABSENT"

            findings.append(
                {
                    "phase": "FINDING",
                    "system_id": d.system_id,
                    "resource_id": d.resource_id,
                    "operation": f_op,
                    "state": OPERATION_STATE[f_op],
                    "evidence_id": d.evidence_id,
                }
            )
            remediations.append(
                {
                    "phase": "REMEDIATION",
                    "system_id": d.system_id,
                    "resource_id": d.resource_id,
                    "operation": r_op,
                    "state": OPERATION_STATE[r_op],
                    "evidence_id": "",
                }
            )
            verifications.append(
                {
                    "phase": "VERIFICATION",
                    "system_id": d.system_id,
                    "resource_id": d.resource_id,
                    "operation": v_op,
                    "state": OPERATION_STATE[v_op],
                    "evidence_id": "",
                }
            )
        else:
            # Already compliant (or retained)
            req_to_v = {
                "ABSENT": "VERIFY_RECORD_ABSENT",
                "PRESENT": "VERIFY_RECORD_PRESENT",
                "REDACTED": "VERIFY_RECORD_REDACTED",
                "ANONYMIZED": "VERIFY_RECORD_ANONYMIZED",
                "DISABLED": "VERIFY_DATA_FLOW_DISABLED",
                "BLOCKED": "VERIFY_RESTORE_BLOCKED",
            }
            v_op = req_to_v[d.required_state]
            verifications.append(
                {
                    "phase": "VERIFICATION",
                    "system_id": d.system_id,
                    "resource_id": d.resource_id,
                    "operation": v_op,
                    "state": OPERATION_STATE[v_op],
                    "evidence_id": "" if is_incomplete else d.evidence_id,
                }
            )

    all_steps = findings + remediations + verifications
    all_steps.sort(
        key=lambda s: (
            PHASE_ORDER[s["phase"]],
            OPERATION_ORDER[s["operation"]],
            s["system_id"],
            s["resource_id"],
        )
    )
    for idx, step in enumerate(all_steps, start=1):
        step["step_no"] = idx

    status = "INCOMPLETE" if is_incomplete else "COMPLETE"
    return status, all_steps
