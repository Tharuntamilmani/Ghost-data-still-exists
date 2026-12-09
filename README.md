# Ghost Data Still Exists — Deletion Audit Agent

An AI-powered, policy-aware deletion-audit agent for Northstar Shop that audits deletion requests in `dataset/deletion_requests.csv` and produces `output.csv`.

## Architecture

- **`code/identity_resolver.py`**: Builds a current + historical identity graph (`user_id`, `emails`, `phones`, `names`, `email_hashes`) from `user_identities.csv` and `user_audit_log.csv` (case-insensitive).
- **`code/intent_classifier.py`**: Classifies `request_text` into `DELETION` vs `NOT_APPLICABLE` (supports batched OpenAI API calls when `OPENAI_API_KEY` is set, with deterministic multilingual fallback).
- **`code/evidence_parsers.py`**: Unified parser for all 94 evidence files across `.sql` (in-memory SQLite across primary and all replicas), `.json`, `.log`, `.txt`, `.pdf` (PyMuPDF), and cached `.png` extractions (`code/cache/image_extractions.json`).
- **`code/state_engine.py`**: Reconstructs resource state as of `audit_at`, detects replication drift, active data flows, restore risks, and applies `deletion_rules.csv` (including `ACCOUNT_TOMBSTONE` redaction and retained `SECURITY_AUDIT_LOG` verification).
- **`code/planner.py`**: Deterministically generates, orders (`FINDING` → `REMEDIATION` → `VERIFICATION`, then operation rank, `system_id`, `resource_id`), and numbers `steps_json`.
- **`code/usage_tracker.py`**: Tracks model calls, token counts, and estimated costs into `evaluation/usage_report.md`.

## Setup

Requires **Python 3.12+** with `PyMuPDF` (`fitz`) installed:

```bash
pip install pymupdf requests
```

Optional environment variable (for LLM-backed intent classification):

```bash
export OPENAI_API_KEY="your-key-here"
```

## Run

Generate `output.csv` (518 rows) and `evaluation/usage_report.md`:

```bash
python -m code.main
```

Run evaluation on the 32 sample cases and 3 custom edge cases:

```bash
python -m evaluation.evaluate
python -m evaluation.custom_cases
```
