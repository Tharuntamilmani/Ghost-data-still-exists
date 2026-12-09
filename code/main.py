"""Main entry point: runs the deletion-audit agent on dataset/deletion_requests.csv and writes output.csv."""

import csv
import json
from pathlib import Path

from code.config import CACHE_DIR, DATASET_DIR, OUTPUT_CSV, REPO_ROOT
from code.evidence_parsers import parse_all_evidence_files
from code.identity_resolver import IdentityResolver
from code.intent_classifier import classify_requests_batch
from code.planner import build_case_plan
from code.state_engine import StateEngine
from code.usage_tracker import UsageTracker


def run_pipeline(
    requests_csv: Path = DATASET_DIR / "deletion_requests.csv",
    output_csv: Path = OUTPUT_CSV,
    usage_report_path: Path = REPO_ROOT / "evaluation" / "usage_report.md",
) -> None:
    tracker = UsageTracker()
    ir = IdentityResolver(DATASET_DIR / "user_identities.csv", DATASET_DIR / "user_audit_log.csv")
    obs = parse_all_evidence_files(
        DATASET_DIR / "evidence_files.csv",
        DATASET_DIR,
        CACHE_DIR / "image_extractions.json",
    )
    engine = StateEngine(obs, DATASET_DIR / "system_activity.csv")

    with open(requests_csv, encoding="utf-8", newline="") as f:
        reqs = list(csv.DictReader(f))

    # Sort deterministically by case_id (numeric suffix if present, else lexicographic)
    def _case_sort_key(r: dict):
        cid = r["case_id"]
        parts = cid.split("_")
        if len(parts) == 2 and parts[1].isdigit():
            return (0, int(parts[1]), cid)
        return (1, 0, cid)

    reqs.sort(key=_case_sort_key)

    intents = classify_requests_batch([(r["case_id"], r["request_text"]) for r in reqs], usage_tracker=tracker)

    out_rows = []
    status_counts = {"COMPLETE": 0, "INCOMPLETE": 0, "NOT_APPLICABLE": 0}
    for r in reqs:
        cid = r["case_id"]
        subj = ir.resolve(r["email"], r["audit_at"])
        decisions = engine.evaluate_case(
            subj, r["requested_at"], r["reported_at"], r["audit_at"], r["reported_status"]
        )
        status, steps = build_case_plan(intents[cid], decisions)
        status_counts[status] += 1
        out_rows.append(
            {
                "case_id": cid,
                "deletion_status": status,
                "steps_json": json.dumps(steps, separators=(",", ":")),
            }
        )

    with open(output_csv, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
        writer.writeheader()
        writer.writerows(out_rows)

    tracker.write_report(usage_report_path, total_requests=len(reqs))
    print(f"Wrote {len(out_rows)} rows to {output_csv}")
    print("Status breakdown:", status_counts)


if __name__ == "__main__":
    run_pipeline()
