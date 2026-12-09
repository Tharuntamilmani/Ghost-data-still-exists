"""Token usage and cost tracking for LLM/VLM calls."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict


# Approximate per-1M token pricing (USD)
MODEL_PRICING = {
    "gpt-4o-mini": {"input": 0.15, "output": 0.60},
    "gemini-2.5-flash": {"input": 0.15, "output": 0.60},
    "deterministic-local": {"input": 0.0, "output": 0.0},
}


@dataclass
class ModelStats:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


class UsageTracker:
    def __init__(self) -> None:
        self.stats: Dict[tuple, ModelStats] = defaultdict(ModelStats)

    def record(self, provider: str, model: str, input_tokens: int, output_tokens: int) -> None:
        s = self.stats[(provider, model)]
        s.calls += 1
        s.input_tokens += input_tokens
        s.output_tokens += output_tokens

    def write_report(self, path: Path, total_requests: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Token Usage and Cost Report",
            "",
            f"Summary of the final full-dataset run across **{total_requests}** evaluation requests in `dataset/deletion_requests.csv`.",
            "",
            "| Provider | Model | Model Calls | Input Tokens | Output Tokens | Total Tokens | Avg Tokens / Request | Est. Total Cost (USD) | Est. Cost / Request (USD) |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]

        grand_calls = 0
        grand_in = 0
        grand_out = 0
        grand_cost = 0.0

        if not self.stats:
            self.record("local", "deterministic-local", 0, 0)

        for (prov, model), s in sorted(self.stats.items()):
            tot = s.input_tokens + s.output_tokens
            avg = tot / total_requests if total_requests else 0.0
            pricing = MODEL_PRICING.get(model, {"input": 0.0, "output": 0.0})
            cost = (s.input_tokens / 1_000_000) * pricing["input"] + (s.output_tokens / 1_000_000) * pricing["output"]
            cost_req = cost / total_requests if total_requests else 0.0

            grand_calls += s.calls
            grand_in += s.input_tokens
            grand_out += s.output_tokens
            grand_cost += cost

            lines.append(
                f"| {prov} | {model} | {s.calls} | {s.input_tokens:,} | {s.output_tokens:,} | {tot:,} | {avg:.2f} | ${cost:.6f} | ${cost_req:.6f} |"
            )

        grand_tot = grand_in + grand_out
        grand_avg = grand_tot / total_requests if total_requests else 0.0
        grand_cost_req = grand_cost / total_requests if total_requests else 0.0
        lines.append(
            f"| **Overall** | **All Models** | **{grand_calls}** | **{grand_in:,}** | **{grand_out:,}** | **{grand_tot:,}** | **{grand_avg:.2f}** | **${grand_cost:.6f}** | **${grand_cost_req:.6f}** |"
        )
        lines.append("")
        lines.append(
            "> Note: Structured evidence (.sql, .json, .log, .txt), PDFs (PyMuPDF), cached PNG extractions, identity resolution, and deterministic policy planning execute locally with zero API token overhead. LLM calls are invoked only when `OPENAI_API_KEY` is configured for batched `request_text` intent classification."
        )
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
