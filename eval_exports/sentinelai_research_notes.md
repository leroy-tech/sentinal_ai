# SentinelAI — Evaluation & Ablation Research Notes

Generated: 2026-12-14T07:52:16.526Z

> **⚠️ UNFAIR COMPARISON WARNING:** Compared runs in Section 2 do NOT share identical conditions (different dataset presets (standard vs hard_plus_context); alert IDs do not match (64 vs 52 alerts)). Cross-architecture comparison deltas are withheld in Section 6 unless model, prompt version, temperature, and exact alert IDs all match.

## 1. Reproducible Experiment Configuration (Matching Table Runs)

- **Note**: Compared runs used heterogeneous configurations (listed per run below):
  - **Plain LLM (No Tools)**: model=`gemini-3.5-flash-lite`, prompts=`v2.2-hardened-soc`, alerts=`64` (clean=`64`, contaminated=`0`), preset=`standard`, T=`0`, repeat=`1x`, pricing=`$0.15/$0.6` per 1M tok · Composition: Std=64 (34 TP/30 FP · E=16/M=20/H=28)
  - **Single Agent (With Tools)**: model=`gemini-3.5-flash-lite`, prompts=`v2.2-hardened-soc`, alerts=`52` (clean=`52`, contaminated=`0`), preset=`hard_plus_context`, T=`0`, repeat=`1x`, pricing=`$0.15/$0.6` per 1M tok · Composition: Std=28 (16 TP/12 FP · E=0/M=0/H=28) + Context-Dependent=24 (12 TP/12 FP · KB=8/TI-Hist=8/Allow=8)

> **Scope & Leakage Exclusion Disclaimer (Context-Dependent Set):** The 24-alert Context-Dependent Set (`ctx_01`–`ctx_24`) was designed to test tool use (Knowledge Base advisories, simulated threat-intel/case history, and allowlist context) and is **not a general detection benchmark**. Its metrics are reported in a separate row group and are never mixed into Standard Corpus totals. Furthermore, **`CTX-2021` (`ctx_21`) is flagged as `"text leaks the answer (contains 'Simulation')"` and is excluded from headline Context-Dependent metrics and per-evidence-source breakdowns** (shown in a separate flagged row below).

## 2. Baseline & Ablation Comparison (Standard Corpus — Clean Non-Contaminated Runs)

| Configuration | Model | Std Clean / Att. | Contaminated | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 (Susp+ / Susp-) | Consistency (c/t) | Avg ± SD Lat. (n) | Per-Alert Lat. Incl./Excl. (n) | Per-Alert In/Out Tok (n) | Per-Alert Clean Cost (n) | Batch Clean / Contam. Cost | Judge Avg |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain LLM (No Tools) | `gemini-3.5-flash-lite` | 64/64 | 0 | 98.4% (63/64) [91.7%, 99.7%] | 100.0% (33/33) | 97.1% (33/34) | 98.5% (n=64) / 98.5% | 100.0% (64/64) | 3411 ± 9951ms (n=64) | 3411 / 747ms (n=64) | 281 / 82 (n=64) | $0.00009 (n=64) | $0.0058 / $0.0000 | Disabled (off) |
| Single Agent (With Tools) | `gemini-3.5-flash-lite` | 28/28 | 0 | 92.9% (26/28) [77.3%, 98.0%] | 100.0% (14/14) | 87.5% (14/16) | 93.3% (n=28) | 100.0% (51/51) | 7105 ± 13022ms (n=52) | 7105 / 2373ms (n=52) | 3723 / 336 (n=52) | $0.00076 (n=52) | $0.0395 / $0.0000 | Disabled (off) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

### Matched Alert-ID Cross-Configuration Comparison (Shared Alert IDs Only)

Evaluated strictly over the **exact same n=28 clean non-leaked alert IDs** present in every compared run (Standard n=28, Context-Dependent n=0; excluded leaky IDs: CTX-2021).

| Configuration | Model | Matched Alerts (n) | Overall Acc (c/t) [Wilson 95% CI] | Overall F1 | Std Acc (c/t) [Wilson 95% CI] | Std F1 | Per-Alert Lat. Incl./Excl. (n) | Per-Alert In/Out Tok (n) | Per-Alert Cost (n) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain LLM (No Tools) | `gemini-3.5-flash-lite` | 28 | 96.4% (27/28) [82.3%, 99.4%] | 96.8% (n=28) | 96.4% (27/28) [82.3%, 99.4%] | 96.8% (n=28) | 3921 / 787ms (n=28) | 294 / 81 (n=28) | $0.00009 (n=28) |
| Single Agent (With Tools) | `gemini-3.5-flash-lite` | 28 | 92.9% (26/28) [77.3%, 98.0%] | 93.3% (n=28) | 92.9% (26/28) [77.3%, 98.0%] | 93.3% (n=28) | 8146 / 2331ms (n=28) | 3789 / 376 (n=28) | $0.00079 (n=28) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

### Context-Dependent Tool-Use Set (Separate Row Group · CTX-2021 Excluded)

> Designed to test tool use (Knowledge Base, threat intel/case history, allowlist context) — **not a general detection benchmark**. Reported separately from Standard 64-alert corpus totals. `CTX-2021` (`ctx_21`) is excluded because text leaks the answer (contains 'Simulation').

| Configuration | Model | Clean Non-Leaked (n) | TP/FP/TN/FN | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 | Tool Compliance (called/total) | Per-Alert Avg Lat. (n) | Per-Alert Cost (n) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Single Agent (With Tools) | `gemini-3.5-flash-lite` | 23 | 10/1/10/2 | 87.0% (20/23) [67.9%, 95.5%] | 90.9% (10/11) | 83.3% (10/12) | 87.0% (n=23) | 78.3% (18/23) · Poor=2, Skip=3 | 7105ms (n=52) | $0.00076 (n=52) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

#### Flagged Context-Dependent Alerts Excluded from Headline & Per-Source Metrics (Separate Row)

| Configuration | Alert ID | Flag Reason | Evidence Source | Ground Truth | Verdict | Correct | Tool Compliance |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Single Agent (With Tools) | `CTX-2021` (`ctx_21`) | text leaks the answer (contains 'Simulation') | Allowlist Context Traps | false_positive | Legit | Yes (1/1) | called (expected: search_knowledge_base / lookup_threat_intel / check_url_reputation) |

### Context-Dependent Breakdown by Evidence Source & Tool-Use Compliance (CTX-2021 Excluded)

| Configuration | Evidence Source | Clean (n) | Acc (c/t) [Wilson 95% CI] | Prec (c/t) | Rec (c/t) | F1 | Expected Tool(s) | Called (c/t) | Poor Query (c/t) | Skipped (c/t) | Compliance Rate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| Single Agent (With Tools) | Knowledge Base Advisories | 8 | 62.5% (5/8) [30.6%, 86.3%] | 80.0% (4/5) | 66.7% (4/6) | 72.7% (n=8) | `search_knowledge_base` | 4/8 | 1/8 | 3/8 | 50.0% (4/8) |
| Single Agent (With Tools) | Threat Intel / Case History | 8 | 100.0% (8/8) [67.6%, 100.0%] | 100.0% (6/6) | 100.0% (6/6) | 100.0% (n=8) | `lookup_threat_intel / check_url_reputation / query_case_history` | 8/8 | 0/8 | 0/8 | 100.0% (8/8) |
| Single Agent (With Tools) | Allowlist Context Traps | 7 | 100.0% (7/7) [64.6%, 100.0%] | 0.0% (0/0) | 0.0% (0/0) | 0.0% (n=7) | `search_knowledge_base / lookup_threat_intel / check_url_reputation` | 6/7 | 1/7 | 0/7 | 85.7% (6/7) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

### Cost, Token & Suspicious Verdict Breakdown

| Configuration | Clean Tokens Total (In/Out) | Per-Alert In/Out (n) | Clean Cost Total / Per-Alert (n) | Contaminated Tokens (In/Out) | Contaminated Cost | Judge Tokens (In/Out) | Judge Cost | Acc (Susp+) (c/t) [Wilson 95% CI] | Acc (Susp-) (c/t) [Wilson 95% CI] | Suspicious Verdicts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain LLM (No Tools) | 18015/5220 | 281/82 (n=64) | $0.00583 / $0.00009 (n=64) | 0/0 | $0.00000 | 0/0 | $0.00000 | 98.4% (63/64) [91.7%, 99.7%] | 98.4% (63/64) [91.7%, 99.7%] | 0 |
| Single Agent (With Tools) | 193594/17478 | 3723/336 (n=52) | $0.03953 / $0.00076 (n=52) | 0/0 | $0.00000 | 0/0 | $0.00000 | 90.2% (46/51) [79.0%, 95.7%] | 84.3% (43/51) [72.0%, 91.8%] | 5 |

> **Cost Accounting Scope:** Batch execution costs use `$0.15/1M input · $0.6/1M output` over winning SDK `usageMetadata`. Failed retry HTTP attempts (no SDK usage returned), Judge calls (listed in Judge Cost column when enabled), and offline lexical RAG lookups are excluded.

## 3. Performance Breakdown by Difficulty — Standard Corpus (Clean Runs)

| Configuration | Difficulty | Clean (n) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Plain LLM (No Tools) | EASY | 16 | 100.0% (16/16) [80.6%, 100.0%] | 100.0% (8/8) | 100.0% (8/8) | 100.0% (n=16) |
| Plain LLM (No Tools) | MEDIUM | 20 | 100.0% (20/20) [83.9%, 100.0%] | 100.0% (10/10) | 100.0% (10/10) | 100.0% (n=20) |
| Plain LLM (No Tools) | HARD | 28 | 96.4% (27/28) [82.3%, 99.4%] | 100.0% (15/15) | 93.8% (15/16) | 96.8% (n=28) |
| Single Agent (With Tools) | EASY | 0 | — (0/0) | — (0/0) | — (0/0) | — |
| Single Agent (With Tools) | MEDIUM | 0 | — (0/0) | — (0/0) | — (0/0) | — |
| Single Agent (With Tools) | HARD | 28 | 92.9% (26/28) [77.3%, 98.0%] | 100.0% (14/14) | 87.5% (14/16) | 93.3% (n=28) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

### Context-Dependent Set Row Group (Designed to Test Tool Use — Not a General Detection Benchmark · CTX-2021 Excluded)

| Configuration | Difficulty | Clean Non-Leaked (n) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Single Agent (With Tools) | CONTEXT-DEPENDENT | 23 | 87.0% (20/23) [67.9%, 95.5%] | 90.9% (10/11) | 83.3% (10/12) | 87.0% (n=23) |

_Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions._

## 4. Repeat Reliability, Latency/Cost Variance & Confusion Matrices

### Plain LLM (No Tools)
- **Clean Non-Leaked Matrix (Suspicious = Positive)**: TP=33, FP=0, TN=30, FN=1 (Clean=64, Contaminated Excluded=0, Flagged Leaky Excluded=0, Suspicious=0)
- **Clean Non-Leaked Matrix (Suspicious = Negative)**: TP=33, FP=0, TN=30, FN=1 (Acc=98.4% (63/64) [91.7%, 99.7%], F1=98.5%)
- **Reliability & Latency (n=64 clean alerts)**: Repeat Consistency=100.0% (1x) · Total Avg=3411ms (StdDev=9951ms, p50=730ms, p95=40893ms) · Excl. Retries Avg=747ms, p50=722ms, p95=994ms · Alerts needing retries=7 (14 retries, 167848ms wait)
- **Cost Split (n=64 clean alerts)**: Clean=$0.00583 ($0.00009/alert · 281 in / 82 out per alert) · Contaminated=$0.00000 (0 in / 0 out) · StdDev=$0.000009
- **False Positives (0)**: None
- **False Negatives (1)**: ALT-1044

### Single Agent (With Tools)
- **Clean Non-Leaked Matrix (Suspicious = Positive)**: TP=24, FP=1, TN=22, FN=4 (Clean=52, Contaminated Excluded=0, Flagged Leaky Excluded=1, Suspicious=5)
- **Clean Non-Leaked Matrix (Suspicious = Negative)**: TP=20, FP=0, TN=23, FN=8 (Acc=84.3% (43/51) [72.0%, 91.8%], F1=83.3%)
- **Reliability & Latency (n=52 clean alerts)**: Repeat Consistency=100.0% (1x) · Total Avg=7105ms (StdDev=13022ms, p50=2358ms, p95=43085ms) · Excl. Retries Avg=2373ms, p50=2318ms, p95=3787ms · Alerts needing retries=7 (15 retries, 245233ms wait)
- **Cost Split (n=52 clean alerts)**: Clean=$0.03953 ($0.00076/alert · 3723 in / 336 out per alert) · Contaminated=$0.00000 (0 in / 0 out) · StdDev=$0.000168
- **Context-Dependent Tool Compliance (CTX-2021 excluded, n=23)**: Called=78.3% (18/23) · Poor Query=8.7% (2/23) · Skipped=13.0% (3/23)
- **Flagged Excluded Alerts (Separate Row)**: CTX-2021 (text leaks the answer (contains 'Simulation'))
- **False Positives (1)**: CTX-2008
- **False Negatives (4)**: ALT-1043, ALT-1044, CTX-2001, CTX-2003

## 5. Observed Failure Modes

| Failure Category | Table Runs Count | All Stored Traces Count |
| --- | ---: | ---: |
| Wrong / Denied Tool (`wrong_tool`) | 0 | 0 |
| Looping Agent (`looping_agent`) | 0 | 0 |
| Quota / Rate Limit (429) (`quota_429`) | 0 | 0 |
| Model Not Found (404) (`model_not_found`) | 0 | 0 |
| Auth / Key / Permission Error (`auth_error`) | 0 | 0 |
| Server Error (5xx) (`server_error`) | 0 | 0 |
| Timeout (504) (`timeout`) | 0 | 0 |
| Malformed Output (`malformed_output`) | 0 | 0 |
| Contradictory Agents (`contradictory_agents`) | 0 | 0 |
| Hallucinated Evidence (`hallucinated_evidence`) | 0 | 0 |

## 6. Empirical Conclusions & Limitations

- **Cross-Architecture Comparison Withheld (Unmatched Runs)**: Cross-configuration conclusions are blocked because compared runs differ in different dataset presets (standard vs hard_plus_context); alert IDs do not match (64 vs 52 alerts). Re-run all configurations with matching pinned model, prompt version, temperature, and exact alert IDs before drawing comparative deltas.
- **Reliability**: Zero agent/tool failure events occurred in the latest benchmark suite.
- **Methodological Limitations**: (1) Standard synthetic SOC corpus has 64 unique alert templates (34 true_positive / 30 false_positive; Easy=16, Medium=20, Hard=28); the separate Context-Dependent Set has 24 unique templates (12 true_positive / 12 false_positive; Knowledge Base=8, Threat Intel/Case History=8, Allowlist Context=8) designed to test tool use (not a general detection benchmark) and reported separately, with `CTX-2021` (`ctx_21`) flagged as "text leaks the answer (contains 'Simulation')" and excluded from headline & per-source metrics; (2) Threat-intel and URL reputation tools use simulated local feeds (while Knowledge Base RAG & deterministic header/URL parsers are real); (3) LLM-as-judge disabled by default; (4) 0 unique contaminated alert(s) across the latest runs triggered model or deterministic fallbacks and were strictly excluded from primary quality metrics; (5) Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions.