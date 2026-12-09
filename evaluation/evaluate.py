"""Evaluate pipeline against dataset/sample_output.csv and custom test cases."""

import csv
import json
from pathlib import Path

from code.config import CACHE_DIR, DATASET_DIR
from code.evidence_parsers import parse_all_evidence_files
from code.identity_resolver import IdentityResolver
from code.intent_classifier import classify_requests_batch
from code.planner import build_case_plan
from code.state_engine import StateEngine


def evaluate_samples() -> None:
    ir = IdentityResolver(DATASET_DIR / "user_identities.csv", DATASET_DIR / "user_audit_log.csv")
    obs = parse_all_evidence_files(
        DATASET_DIR / "evidence_files.csv",
        DATASET_DIR,
        CACHE_DIR / "image_extractions.json",
    )
    engine = StateEngine(obs, DATASET_DIR / "system_activity.csv")

    with open(DATASET_DIR / "sample_deletion_requests.csv", encoding="utf-8", newline="") as f:
        reqs = list(csv.DictReader(f))
    with open(DATASET_DIR / "sample_output.csv", encoding="utf-8", newline="") as f:
        gold = {r["case_id"]: r for r in csv.DictReader(f)}

    intents = classify_requests_batch([(r["case_id"], r["request_text"]) for r in reqs])

    status_ok = 0
    seq_ok = 0
    step_total = 0
    step_matched = 0

    for r in reqs:
        cid = r["case_id"]
        subj = ir.resolve(r["email"], r["audit_at"])
        decisions = engine.evaluate_case(
            subj, r["requested_at"], r["reported_at"], r["audit_at"], r["reported_status"]
        )
        pred_status, pred_steps = build_case_plan(intents[cid], decisions)

        g_row = gold[cid]
        g_status = g_row["deletion_status"]
        g_steps = json.loads(g_row["steps_json"])

        if pred_status == g_status:
            status_ok += 1
        if pred_steps == g_steps:
            seq_ok += 1
        else:
            print(f"MISMATCH {cid}: pred_status={pred_status} (gold={g_status}), pred_len={len(pred_steps)} (gold={len(g_steps)})")
            print("  PRED:", [(s["phase"], s["operation"], s["system_id"], s["resource_id"], s["evidence_id"]) for s in pred_steps])
            print("  GOLD:", [(s["phase"], s["operation"], s["system_id"], s["resource_id"], s["evidence_id"]) for s in g_steps])

        step_total += len(g_steps)
        pred_set = {(s["phase"], s["system_id"], s["resource_id"], s["operation"], s["state"], s["evidence_id"]) for s in pred_steps}
        for gs in g_steps:
            key = (gs["phase"], gs["system_id"], gs["resource_id"], gs["operation"], gs["state"], gs["evidence_id"])
            if key in pred_set:
                step_matched += 1

    print(f"\nSUMMARY (32 sample cases):")
    print(f"  Status accuracy:   {status_ok}/{len(reqs)} ({status_ok/len(reqs):.1%})")
    print(f"  Sequence accuracy: {seq_ok}/{len(reqs)} ({seq_ok/len(reqs):.1%})")
    print(f"  Step accuracy:     {step_matched}/{step_total} ({step_matched/step_total:.1%})")


if __name__ == "__main__":
    evaluate_samples()
