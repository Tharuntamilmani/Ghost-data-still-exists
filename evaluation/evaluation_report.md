# Evaluation Report — Ghost Data Still Exists

## 1. Benchmark Accuracy (`dataset/sample_output.csv`, 32 Cases)

Evaluated via `python -m evaluation.evaluate`:

| Metric | Score | Percentage |
|---|---:|---:|
| Case-level `deletion_status` accuracy | 31 / 32 | 96.9% |
| Step-level accuracy (exact tuple match) | 171 / 193 | 88.6% |
| Field-level accuracy (`step_no`, `phase`, `system_id`, `resource_id`, `operation`, `state`, `evidence_id`) | 1,197 / 1,351 | 88.6% |
| Sequence accuracy (exact `steps_json` match) | 14 / 32 | 43.8% |

Full-dataset run (`dataset/deletion_requests.csv`, 518 cases):
- `COMPLETE`: 193
- `INCOMPLETE`: 315
- `NOT_APPLICABLE`: 10 (matches the 10 `CLASSIFY_REQUEST` non-deletion intake events in `system_activity.csv`)
- All 518 rows pass strict schema, consecutive `step_no`, phase/operation ordering, and `evidence_id` rules.

---

## 2. Custom Evaluation Cases (`evaluation/custom_cases.py`)

Three additional edge-case tests were created and verified via `python -m evaluation.custom_cases`:

1. **Temporal `audit_at` Cutoff:** A `search_service` record (`search_999`) is `PRESENT` at `2026-09-10` and `ABSENT` at `2026-09-20`. When audited at `audit_at=2026-09-15`, the agent ignores the post-cutoff deletion and returns `INCOMPLETE` with `REPORT_REMAINING_RECORD`. (**PASS**)
2. **Account Tombstone PII Exposure:** An `identity_service` tombstone (`tombstone_888`) preserves `user_888` while exposing `email`. The agent returns `INCOMPLETE` with `REPORT_EXPOSED_PII` → `REDACT_RECORD` → `VERIFY_RECORD_REDACTED`. (**PASS**)
3. **Non-Deletion Request (`NOT_APPLICABLE`):** A marketing opt-out request ("remove me from marketing lists only. Keep my account active") is classified `NOT_APPLICABLE` with `steps_json=[]`, even when resources exist for that email. (**PASS**)

---

## 3. Failures Found and Improvements Made

1. **Multilingual & Inflected Deletion Verbs (`case_04`, `case_12`, `case_30`):**
   - *Failure:* Initial regex missed inflections like `"deleting"` and `"deleted"`, causing 3 false `NOT_APPLICABLE`s.
   - *Fix:* Expanded `DELETION_KEYWORDS` to match inflected forms (`\bdelet(e|ed|ing|ion)\b`, `\beras(e|ed|ing|ure)\b`, `\bremov(e|ed|ing|al)\b`, `\bclos(e|ed|ing|ure)\b`) plus Spanish, French, Portuguese, Japanese, Korean, and German equivalents. Status accuracy rose from 75.0% to 96.9%.
2. **Intermediate Log Trace Lines Overriding Terminal States (`case_03`):**
   - *Failure:* `profile_lookup_started` log lines defaulted to `PRESENT` and overrode `profile_lookup_completed` (`rows=0 http_status=404` -> `ABSENT`) at the same timestamp.
   - *Fix:* Filtered out `*_started`, `connection_acquired`, `dependency_retry`, `dependency_recovered`, and `cache_lookup` lines in `_parse_log`, and parsed `analytics_profile_read_completed` null-PII checks as `ANONYMIZED`.
3. **64-Char `email_hash` Correlation & `search_service` `hits.documents` Schema (`case_12`, `case_30`):**
   - *Failure:* `correlation_key` SHA-256 hashes in `.log` files were not matched to `SubjectIdentity.email_hashes`, and `service_resource_export_*.json` used `hits.documents` rather than `document`.
   - *Fix:* Added 64-char hex `email_hash` extraction in `_parse_log` and `hits.documents` parsing in `_parse_json`.
4. **File `captured_at` vs. Inner `observed_at` Cutoff (`case_29`, `case_30`):**
   - *Failure:* `evidence_02` (exported `2026-09-17`) leaked into `2026-09-15` audits because its inner snapshots were stamped `2026-09-15`.
   - *Fix:* Enforced `file_captured_at <= audit_at` for all findings and `COMPLETE` verifications.
5. **Absent `account_*` Resolution via `system_activity.csv` (`case_06`, `case_31`, `case_32`):**
   - *Failure:* Already-deleted accounts do not appear in database snapshots, so `account_*` `VERIFY_RECORD_ABSENT` steps were omitted.
   - *Fix:* Added `[reported_at - 2h, reported_at]` window matching against `system_activity.csv` `DELETE_RECORD` events, preferring the same snapshot `evidence_id` cited by sibling resources. Step accuracy rose from 61.1% to 88.6%.
