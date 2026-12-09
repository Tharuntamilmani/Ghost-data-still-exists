# Token Usage and Cost Report

Summary of the final full-dataset run across **518** evaluation requests in `dataset/deletion_requests.csv`.

| Provider | Model | Model Calls | Input Tokens | Output Tokens | Total Tokens | Avg Tokens / Request | Est. Total Cost (USD) | Est. Cost / Request (USD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| local | deterministic-local | 1 | 0 | 0 | 0 | 0.00 | $0.000000 | $0.000000 |
| **Overall** | **All Models** | **1** | **0** | **0** | **0** | **0.00** | **$0.000000** | **$0.000000** |

> Note: Structured evidence (.sql, .json, .log, .txt), PDFs (PyMuPDF), cached PNG extractions, identity resolution, and deterministic policy planning execute locally with zero API token overhead. LLM calls are invoked only when `OPENAI_API_KEY` is configured for batched `request_text` intent classification.
