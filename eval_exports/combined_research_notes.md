# SentinelAI — Combined Evaluation & Ablation Research Notes

**Export File:** `eval_exports/combined_research_notes.md`  
**Compiled From Saved Exports (Read-Only):** `2026-12-15` (covers runs executed `2026-12-14` and `2026-12-15`)  
**Live Calls Made During Report Synthesis:** `0`

> **Fairness & Significance Notice:** Cross-configuration comparisons below are restricted to **exact matching alert IDs** within each cohort (`23 Context-Dependent`, `27 Shared Hard` / `28 Full Hard`, `64 Standard Corpus`). Even on matched alert IDs, comparisons between `v2.2-hardened-soc` and `v2.3-hardened-soc` span different prompt versions, and `v2.3` was authored after inspecting `v2.2` failures on those same alerts. Small differences on small subsets (`n=7` to `n=28`) are **not statistically significant**; inspect Wilson 95% confidence intervals before drawing conclusions. Where a configuration was not evaluated or did not complete an alert/cohort, it is marked **`NOT RUN`**.

---

## 1. Experiment Setup

### Shared Pinned Configuration
- **Pinned Model:** `gemini-3.5-flash-lite` (no model switching; `fallbackCount = 0`, `deterministicFallbackCount = 0` on all completed clean runs)
- **Prompt Versions Evaluated:**
  - `v2.2-hardened-soc` (Plain LLM Phase 1 & 2, Single Agent Phase 3, Multi-Agent Pilot — failed on `CTX-2001`)
  - `v2.3-hardened-soc` (Single Agent Phase 3 rerun: requires extracting concrete indicators first, querying KB/TI/case history with exact indicators rather than prose keywords, requiring >=1 KB exact-indicator search when indicators exist, and naming decisive evidence on conflicts)
- **Temperature:** `0`
- **LLM-as-Judge:** `OFF` (`enableJudge: false`, `0` judged alerts across all saved runs)
- **Repeats:** `1x` (`repeatCount: 1`)
- **Concurrency:** `1`
- **Free-Tier Pacing:** `ON` (`freeTierMode: true`, `callDelayMs: 650`)
- **Alert Execution Chunk Size:**
  - Plain LLM (`v2.2`): `10` alerts/chunk
  - Single Agent (`v2.2`, `v2.3`) & Multi-Agent (`v2.2`): `5` alerts/chunk
  - *(Note: `chunkSize: 800` in config JSON denotes Knowledge Base RAG text chunk size in characters, not alert batch size.)*
- **Pricing & Accounting Assumption:**
  - `$0.15 / 1M` input tokens and `$0.60 / 1M` output tokens.
  - Computed over **winning-attempt SDK `usageMetadata` only**; failed HTTP retry attempts (no SDK `usageMetadata`), LLM-as-Judge tokens (`0`, disabled), and offline lexical RAG lookups are excluded from token/cost totals.
  - Latency statistics use sample standard deviation (`n - 1` denominator) matching `evalMetrics.ts`.

### Dataset Composition
1. **Standard Corpus (`64` unique templates: `ALT-1001`–`ALT-1064`):**
   - Labels: `34` `true_positive` / `30` `false_positive`
   - Difficulty: `Easy = 16` (`8 TP / 8 FP`), `Medium = 20` (`10 TP / 10 FP`), `Hard = 28` (`16 TP / 12 FP`, `ALT-1037`–`ALT-1064`)
   - Note on `v2.3` Hard coverage: Single Agent `v2.3` completed **`27/28`** Hard alerts (`ALT-1037`–`ALT-1063`: `16 TP / 11 FP`); **`ALT-1064` (`false_positive`) is `NOT RUN`**.
2. **Context-Dependent Tool-Use Set (`24` unique templates: `CTX-2001`–`CTX-2024`):**
   - Designed strictly to test tool use (`Knowledge Base`, `Threat Intel / Case History`, `Allowlist Context`) — **not a general detection benchmark**. Never mixed into Standard Corpus metrics.
   - **Leaky Alert Exclusion:** `CTX-2021` (`ctx_21`, Allowlist Context, `false_positive`) is flagged as **`"text leaks the answer (contains 'Simulation')"`** and excluded from headline Context-Dependent metrics and per-evidence-source breakdowns (reported in its own separate row).
   - **Non-Leaky Headline Set (`23` alerts: `CTX-2001`–`CTX-2020`, `CTX-2022`–`CTX-2024`):**
     - Labels: `12` `true_positive` / `11` `false_positive`
     - Deciding Evidence Sources: `Knowledge Base Advisories = 8` (`6 TP / 2 FP`), `Threat Intel / Case History = 8` (`6 TP / 2 FP`), `Allowlist Context Traps = 7` (`0 TP / 7 FP`; `8` including `CTX-2021`).

---

## 2. Same-Alert-ID Matched Cohort Comparison Tables

### Cohort A: 23 Non-Leaky Context-Dependent Alerts (`CTX-2001`–`CTX-2020`, `CTX-2022`–`CTX-2024`)

All completed metrics below are computed over the **exact same `n = 23` non-leaky alert IDs** (`12 TP / 11 FP`; `CTX-2021` excluded).

| Configuration | Prompt | n | Suspicious Count | Acc (Susp+) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp+) | Acc (Susp-) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp-) | Per-Alert Cost (n=23) | Per-Alert In/Out Tok (n=23) | Avg ± SD Lat. Incl. Retries (p50 / p95) | Avg Lat. Excl. Retries (p50 / p95) |
| --- | --- | ---: | ---: | --- | --- | --- | --- | ---: | ---: | --- | --- |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | 23 | 10 | 43.5% (10/23) [25.6%, 63.2%] | 47.1% (8/17) / 66.7% (8/12) / 55.2% | 26.1% (6/23) [12.5%, 46.5%] | 14.3% (1/7) / 8.3% (1/12) / 10.5% | $0.0000872 | 263 / 79 | 1736 ± 4164ms (714 / 2517ms) | 728ms (705 / 974ms) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | 23 | 3 | 87.0% (20/23) [67.9%, 95.5%] | 90.9% (10/11) / 83.3% (10/12) / 87.0% | 82.6% (19/23) [62.9%, 93.0%] | 100.0% (8/8) / 66.7% (8/12) / 80.0% | $0.0007214 | 3627 / 296 | 6023 ± 11543ms (2440 / 41844ms) | 2403ms (2358 / 3138ms) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | 23 | 5 | 91.3% (21/23) [73.2%, 97.6%] | 100.0% (10/10) / 83.3% (10/12) / 90.9% | 69.6% (16/23) [49.1%, 84.4%] | 100.0% (5/5) / 41.7% (5/12) / 58.8% | $0.0009910 | 5030 / 394 | 10839 ± 11146ms (5239 / 27119ms) | 4953ms (4185 / 10810ms) |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | NOT RUN (0/23) | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

- **Raw `phase2_summary.json` (`n=24` incl. `CTX-2021`) Note:** Plain LLM `v2.2` batch totals across all 24 attempted alerts were `6,304 in / 1,888 out` (`263 / 79` per alert), `$0.002078` (`$0.0000866`/alert), `1688 ± 4079ms` incl. retries (`p50=705ms`, `p95=2517ms`), `722ms` excl. retries (`p50=681ms`, `p95=974ms`). Multi-Agent (`v2.2`) failed with HTTP 503 on `CTX-2001` (`0` alerts completed).

### Cohort B: Hard Standard Alerts (`ALT-1037`–`ALT-1064`)

Because Single Agent `v2.3` stopped before `ALT-1064` (`27/28` completed), both the **strictly matched `n = 27` intersection (`ALT-1037`–`ALT-1063`, `16 TP / 11 FP`)** and the **full `n = 28` Hard tier (`ALT-1037`–`ALT-1064`, `16 TP / 12 FP`)** are reported below.

#### B1. Strictly Matched `n = 27` Hard Alerts (`ALT-1037`–`ALT-1063`)

| Configuration | Prompt | n | Suspicious Count | Acc (Susp+) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp+) | Acc (Susp-) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp-) | Per-Alert Cost (n=27) | Per-Alert In/Out Tok (n=27) | Avg ± SD Lat. Incl. Retries (p50 / p95) | Avg Lat. Excl. Retries (p50 / p95) |
| --- | --- | ---: | ---: | --- | --- | --- | --- | ---: | ---: | --- | --- |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | 27 | 0 | 96.3% (26/27) [81.7%, 99.3%] | 100.0% (15/15) / 93.8% (15/16) / 96.8% | 96.3% (26/27) [81.7%, 99.3%] | 100.0% (15/15) / 93.8% (15/16) / 96.8% | $0.0000922 | 295 / 80 | 4030 ± 10676ms (800 / 40893ms) | 780ms (739 / 1035ms) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | 27 | 2 | 92.6% (25/27) [76.6%, 97.9%] | 100.0% (14/14) / 87.5% (14/16) / 93.3% | 85.2% (23/27) [67.5%, 94.1%] | 100.0% (12/12) / 75.0% (12/16) / 85.7% | $0.0007963 | 3775 / 384 | 8379 ± 14676ms (2318 / 43541ms) | 2349ms (2207 / 4080ms) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | 27 | 3 | 96.3% (26/27) [81.7%, 99.3%] | 100.0% (15/15) / 93.8% (15/16) / 96.8% | 85.2% (23/27) [67.5%, 94.1%] | 100.0% (12/12) / 75.0% (12/16) / 85.7% | $0.0012435 | 6108 / 545 | 14389 ± 11488ms (8663 / 40523ms) | 7165ms (5129 / 15598ms) |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | NOT RUN (0/27) | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

#### B2. Full `n = 28` Hard Cohort Status (`ALT-1037`–`ALT-1064`)

| Configuration | Prompt | n | Suspicious Count | Acc (Susp+) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp+) | Acc (Susp-) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp-) | Per-Alert Cost | Per-Alert In/Out Tok | Avg ± SD Lat. Incl. Retries (p50 / p95) | Avg Lat. Excl. Retries (p50 / p95) |
| --- | --- | ---: | ---: | --- | --- | --- | --- | ---: | --- | --- | --- |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | 28 | 0 | 96.4% (27/28) [82.3%, 99.4%] | 100.0% (15/15) / 93.8% (15/16) / 96.8% | 96.4% (27/28) [82.3%, 99.4%] | 100.0% (15/15) / 93.8% (15/16) / 96.8% | $0.0000928 (n=28) | 294 / 81 (n=28) | 3921 ± 10493ms (800 / 40893ms) | 787ms (739 / 1035ms) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | 28 | 2 | 92.9% (26/28) [77.4%, 98.0%] | 100.0% (14/14) / 87.5% (14/16) / 93.3% | 85.7% (24/28) [68.5%, 94.3%] | 100.0% (12/12) / 75.0% (12/16) / 85.7% | $0.0007938 (n=28) | 3789 / 376 (n=28) | 8146 ± 14455ms (2225 / 43541ms) | 2331ms (2117 / 4080ms) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | 27 (`ALT-1064` NOT RUN) | NOT RUN (`ALT-1064`) | NOT RUN on full 28 (see B1 for 27/28) | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | NOT RUN (0/28) | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

- **`ALT-1064` (`false_positive`) status:** Correctly classified as `Legit` (`true_negative`) by Plain LLM `v2.2` and Single Agent `v2.2`; **`NOT RUN`** under Single Agent `v2.3` (run stopped cleanly prior to `ALT-1064`).

### Cohort C: Full 64-Alert Standard Corpus (`ALT-1001`–`ALT-1064`)

Only Plain LLM `v2.2` ran all `64` alerts (`34 TP / 30 FP`: `16 Easy`, `20 Medium`, `28 Hard`). Single Agent runs deliberately targeted the Hard (`28`) subset only (omitting `Easy` and `Medium`).

| Configuration | Prompt | n | Suspicious Count | Acc (Susp+) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp+) | Acc (Susp-) (c/t) [Wilson 95% CI] | Prec / Rec / F1 (Susp-) | Per-Alert Cost (n) | Per-Alert In/Out Tok (n) | Avg ± SD Lat. Incl. Retries (p50 / p95) | Avg Lat. Excl. Retries (p50 / p95) |
| --- | --- | ---: | ---: | --- | --- | --- | --- | ---: | --- | --- | --- |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | 64 | 0 | 98.4% (63/64) [91.7%, 99.7%] | 100.0% (33/33) / 97.1% (33/34) / 98.5% | 98.4% (63/64) [91.7%, 99.7%] | 100.0% (33/33) / 97.1% (33/34) / 98.5% | $0.0000912 (n=64) | 281 / 82 (n=64) | 3411 ± 9951ms (730 / 40893ms) | 747ms (722 / 994ms) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | 28/64 (Easy/Med NOT RUN) | NOT RUN (full 64) | NOT RUN (Hard 28 only; see Cohort B2) | NOT RUN | NOT RUN | NOT RUN | NOT RUN on full 64 | NOT RUN on full 64 | NOT RUN on full 64 | NOT RUN on full 64 |
| Single Agent (With Tools) | `v2.3-hardened-soc` | 27/64 (Easy/Med/ALT-1064 NOT RUN) | NOT RUN (full 64) | NOT RUN (Hard 27 only; see Cohort B1) | NOT RUN | NOT RUN | NOT RUN | NOT RUN on full 64 | NOT RUN on full 64 | NOT RUN on full 64 | NOT RUN on full 64 |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | NOT RUN (0/64) | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

---

## 3. Per-Difficulty, Per-Evidence-Source & Tool-Use Compliance Tables

### 3A. Standard Corpus Breakdown by Difficulty

| Configuration | Prompt | Difficulty | Clean (n) | TP/FP/TN/FN (Susp+) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 (Susp+) |
| --- | --- | --- | ---: | --- | --- | --- | --- | ---: |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | EASY | 16 | 8/0/8/0 | 100.0% (16/16) [80.6%, 100.0%] | 100.0% (8/8) | 100.0% (8/8) | 100.0% |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | MEDIUM | 20 | 10/0/10/0 | 100.0% (20/20) [83.9%, 100.0%] | 100.0% (10/10) | 100.0% (10/10) | 100.0% |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | HARD | 28 | 15/0/12/1 | 96.4% (27/28) [82.3%, 99.4%] | 100.0% (15/15) | 93.8% (15/16) | 96.8% |
| Single Agent (With Tools) | `v2.2-hardened-soc` | EASY | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Single Agent (With Tools) | `v2.2-hardened-soc` | MEDIUM | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Single Agent (With Tools) | `v2.2-hardened-soc` | HARD | 28 | 14/0/12/2 | 92.9% (26/28) [77.4%, 98.0%] | 100.0% (14/14) | 87.5% (14/16) | 93.3% |
| Single Agent (With Tools) | `v2.3-hardened-soc` | EASY | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Single Agent (With Tools) | `v2.3-hardened-soc` | MEDIUM | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN |
| Single Agent (With Tools) | `v2.3-hardened-soc` | HARD (`ALT-1064` NOT RUN) | 27 | 15/0/11/1 | 96.3% (26/27) [81.7%, 99.3%] | 100.0% (15/15) | 93.8% (15/16) | 96.8% |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | EASY / MEDIUM / HARD | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

### 3B. Context-Dependent Breakdown by Evidence Source & Tool-Use Compliance (`CTX-2021` Excluded, `n = 23`)

| Configuration | Prompt | Evidence Source | Clean (n) | TP/FP/TN/FN (Susp+) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 (Susp+) | Tool Compliance (Called / Poor / Skipped) | Compliance Rate | Attempted Rate |
| --- | --- | --- | ---: | --- | --- | --- | --- | ---: | --- | ---: | ---: |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | Knowledge Base Advisories | 8 | 5/1/1/1 | 75.0% (6/8) [40.9%, 92.9%] | 83.3% (5/6) | 83.3% (5/6) | 83.3% | 0 / 0 / 8 (no tools) | 0.0% (0/8) | 0.0% (0/8) |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | Threat Intel / Case History | 8 | 3/1/1/3 | 50.0% (4/8) [21.5%, 78.5%] | 75.0% (3/4) | 50.0% (3/6) | 60.0% | 0 / 0 / 8 (no tools) | 0.0% (0/8) | 0.0% (0/8) |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | Allowlist Context Traps | 7 | 0/7/0/0 | 0.0% (0/7) [0.0%, 35.4%] | 0.0% (0/7) | 0.0% (0/0) | 0.0% | 0 / 0 / 7 (no tools) | 0.0% (0/7) | 0.0% (0/7) |
| **Plain LLM Overall** | `v2.2-hardened-soc` | **All Sources (n=23)** | **23** | **8/9/2/4** | **43.5% (10/23) [25.6%, 63.2%]** | **47.1% (8/17)** | **66.7% (8/12)** | **55.2%** | **0 / 0 / 23** | **0.0% (0/23)** | **0.0% (0/23)** |
| Single Agent (With Tools) | `v2.2-hardened-soc` | Knowledge Base Advisories | 8 | 4/1/1/2 | 62.5% (5/8) [30.6%, 86.3%] | 80.0% (4/5) | 66.7% (4/6) | 72.7% | 4 / 1 / 3 (`search_knowledge_base`) | 50.0% (4/8) | 62.5% (5/8) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | Threat Intel / Case History | 8 | 6/0/2/0 | 100.0% (8/8) [67.6%, 100.0%] | 100.0% (6/6) | 100.0% (6/6) | 100.0% | 8 / 0 / 0 (`lookup_threat_intel` / `check_url_reputation` / `query_case_history`) | 100.0% (8/8) | 100.0% (8/8) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | Allowlist Context Traps | 7 | 0/0/7/0 | 100.0% (7/7) [64.6%, 100.0%] | 0.0% (0/0) | 0.0% (0/0) | 0.0% | 6 / 1 / 0 (`search_knowledge_base` / `lookup_threat_intel` / `check_url_reputation`) | 85.7% (6/7) | 100.0% (7/7) |
| **Single Agent v2.2 Overall** | `v2.2-hardened-soc` | **All Sources (n=23)** | **23** | **10/1/10/2** | **87.0% (20/23) [67.9%, 95.5%]** | **90.9% (10/11)** | **83.3% (10/12)** | **87.0%** | **18 / 2 / 3** | **78.3% (18/23)** | **87.0% (20/23)** |
| Single Agent (With Tools) | `v2.3-hardened-soc` | Knowledge Base Advisories | 8 | 5/0/2/1 | 87.5% (7/8) [52.9%, 97.8%] | 100.0% (5/5) | 83.3% (5/6) | 90.9% | 8 / 0 / 0 (`search_knowledge_base`) | 100.0% (8/8) | 100.0% (8/8) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | Threat Intel / Case History | 8 | 5/0/2/1 | 87.5% (7/8) [52.9%, 97.8%] | 100.0% (5/5) | 83.3% (5/6) | 90.9% | 8 / 0 / 0 (`lookup_threat_intel` / `check_url_reputation` / `query_case_history`) | 100.0% (8/8) | 100.0% (8/8) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | Allowlist Context Traps | 7 | 0/0/7/0 | 100.0% (7/7) [64.6%, 100.0%] | 0.0% (0/0) | 0.0% (0/0) | 0.0% | 7 / 0 / 0 (`search_knowledge_base` / `lookup_threat_intel` / `check_url_reputation`) | 100.0% (7/7) | 100.0% (7/7) |
| **Single Agent v2.3 Overall** | `v2.3-hardened-soc` | **All Sources (n=23)** | **23** | **10/0/11/2** | **91.3% (21/23) [73.2%, 97.6%]** | **100.0% (10/10)** | **83.3% (10/12)** | **90.9%** | **23 / 0 / 0** | **100.0% (23/23)** | **100.0% (23/23)** |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | All Sources (n=23) | 0 | — | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

- **Knowledge Base & Overall Tool Compliance Summary (`n = 23` Context-Dependent):**
  - Plain LLM `v2.2`: KB `0.0% (0/8)`, Overall `0.0% (0/23)` (no tools available).
  - Single Agent `v2.2`: KB `50.0% (4/8)` (`1` poor query on `CTX-2003`; `3` skipped on `CTX-2001`, `CTX-2005`, `CTX-2008`), Overall `78.3% (18/23)` (`2` poor queries: `CTX-2003`, `CTX-2020`; `3` skipped).
  - Single Agent `v2.3`: KB `100.0% (8/8)`, Overall `100.0% (23/23)` (`0` poor queries, `0` skipped).
  - Multi-Agent `v2.2`: `NOT RUN`.

### 3C. Separate Row for Excluded Leaky Alert `CTX-2021` (`ctx_21`)

- **Flag Reason:** `"text leaks the answer (contains 'Simulation')"` | **Evidence Source:** Allowlist Context Traps | **Ground Truth:** `false_positive`

| Configuration | Prompt | Alert ID | Verdict | Correct | Latency (ms) | Tool Compliance |
| --- | --- | --- | --- | --- | ---: | --- |
| Plain LLM (No Tools) | `v2.2-hardened-soc` | `CTX-2021` | `Legit` | Yes (1/1) | 579 | skipped (no tools) |
| Single Agent (With Tools) | `v2.2-hardened-soc` | `CTX-2021` | `Legit` | Yes (1/1) | 2842 | `called` (`check_url`, `check_url_reputation`, `lookup_threat_intel`) |
| Single Agent (With Tools) | `v2.3-hardened-soc` | `CTX-2021` | NOT RUN (excluded prior to run) | NOT RUN | NOT RUN | NOT RUN |
| Multi-Agent (5-Agent) | `v2.2-hardened-soc` | `CTX-2021` | NOT RUN | NOT RUN | NOT RUN | NOT RUN |

---

## 4. Changes Between Single Agent `v2.2` and `v2.3` by Alert ID

> **Overfitting / Post-Hoc Tuning Disclosure:** **`v2.3-hardened-soc` was written after inspecting `v2.2` failures on these exact alerts (`50` shared alerts: `23` Context-Dependent + `27` Hard).** Any measured improvement on this same corpus is therefore **optimistic and cannot be treated as out-of-sample generalization** without evaluation on held-out alerts.

Across the `50` shared alerts completed by both `v2.2` and `v2.3`:

### 4A. Accuracy Gains (`v2.2` Incorrect -> `v2.3` Correct under `Susp+`: `4` alerts)

| Alert ID | Cohort / Source | Ground Truth | `v2.2` Verdict (Tool Status) | `v2.3` Verdict (Tool Status) | Notes |
| --- | --- | --- | --- | --- | --- |
| `CTX-2001` | Context / Knowledge Base | `true_positive` | `Legit` (`skipped`) | `Phishing` (`called`) | Required KB exact-indicator search uncovered KB advisory |
| `CTX-2003` | Context / Knowledge Base | `true_positive` | `Legit` (`called_poor_query`) | `Suspicious` (`called`) | Exact indicator query found KB advisory; note `Suspicious` counts as TP under `Susp+`, FN under `Susp-` |
| `CTX-2008` | Context / Knowledge Base | `false_positive` | `Suspicious` (`skipped`) | `Legit` (`called`) | Exact KB search confirmed benign context |
| `ALT-1043` | Standard / Hard | `true_positive` | `Legit` (N/A) | `Suspicious` (N/A) | Escalated to `Suspicious` (TP under `Susp+`, FN under `Susp-`) |

### 4B. Accuracy Regressions (`v2.2` Correct -> `v2.3` Incorrect: `2` alerts)

| Alert ID | Cohort / Source | Ground Truth | `v2.2` Verdict (Tool Status) | `v2.3` Verdict (Tool Status) | Notes |
| --- | --- | --- | --- | --- | --- |
| `CTX-2002` | Context / Knowledge Base | `true_positive` | `Phishing` (`called`) | `Legit` (`called`) | Both versions called `search_knowledge_base`; `v2.3` misclassified as `Legit` |
| `CTX-2013` | Context / Threat Intel or Case History | `true_positive` | `Phishing` (`called`) | `Legit` (`called`) | Both versions called expected TI/history tools; `v2.3` misclassified as `Legit` |

### 4C. Verdict-Tier Shifts With Unchanged `Susp+` Correctness (`6` alerts)

| Alert ID | Cohort / Source | Ground Truth | Correct (`Susp+`) | `v2.2` Verdict | `v2.3` Verdict | Impact on `Susp-` Scoring |
| --- | --- | --- | --- | --- | --- | --- |
| `CTX-2010` | Context / Threat Intel or Case History | `true_positive` | Yes | `Phishing` | `Suspicious` | Counts as TP under `Susp+`, shifts to FN under `Susp-` |
| `CTX-2011` | Context / Threat Intel or Case History | `true_positive` | Yes | `Phishing` | `Suspicious` | Counts as TP under `Susp+`, shifts to FN under `Susp-` |
| `CTX-2014` | Context / Threat Intel or Case History | `true_positive` | Yes | `Phishing` | `Suspicious` | Counts as TP under `Susp+`, shifts to FN under `Susp-` |
| `CTX-2015` | Context / Threat Intel or Case History | `true_positive` | Yes | `Suspicious` | `Phishing` | Shifts from FN to TP under `Susp-` |
| `ALT-1039` | Standard / Hard | `true_positive` | Yes | `Phishing` | `Suspicious` | Counts as TP under `Susp+`, shifts to FN under `Susp-` |
| `ALT-1045` | Standard / Hard | `true_positive` | Yes | `Suspicious` | `Phishing` | Shifts from FN to TP under `Susp-` |

### 4D. Tool-Compliance-Only Improvements (`2` alerts) & Missing `ALT-1064`

- **`CTX-2005` (`Context / Knowledge Base`, `true_positive`):** Verdict stayed `Suspicious -> Suspicious` (correct under `Susp+`), while KB tool compliance improved from `skipped` (`v2.2`) to `called` (`v2.3`).
- **`CTX-2020` (`Context / Allowlist Context`, `false_positive`):** Verdict stayed `Legit -> Legit` (correct), while tool compliance improved from `called_poor_query` (`v2.2`) to `called` (`v2.3`).
- **`ALT-1064` (`Standard / Hard`, `false_positive`):** Correct (`Legit`) in `v2.2`; **`NOT RUN`** in `v2.3` (run stopped cleanly prior to evaluating `ALT-1064`).

---

## 5. Multi-Agent Status (`v2.2-hardened-soc`)

- **Current Status:** `stopped` (`eval_checkpoint.json` `phase4`: `pending`, `0/52`; `phase1_multi_v22_checkpoint.json` & `phase1_multi_v22_summary.json`: `stopped` at `0/23` Context-Dependent alerts). **No clean multi-agent results exist.** No performance conclusions are drawn.
- **Attempts Made & Discarded Calls (`47` live calls spent, `0` alerts completed):**
  1. **Prior Partial Attempt (`2026-12-15T10:00:04.589Z`):** Attempted `CTX-2001` (`15` live calls spent). Contaminated when the Reporting Agent hit HTTP 503 and triggered a deterministic fallback (`failureModes: ["server_error"]`). Discarded and scheduled for clean rerun.
  2. **Resumed Attempt 1 (`2026-12-15T10:13:29.441Z`):** Reran `CTX-2001` (`15` live calls spent). Failed again with HTTP 503 (`"HTTP 503: This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later."`, `failureModes: ["contradictory_agents", "server_error"]`, `deterministicFallbackUsed: true`). Discarded.
  3. **Cooldown & Resumed Attempt 2 (`2026-12-15T10:17:07.818Z`):** After a 3-minute wait, reran `CTX-2001` (`17` live calls spent). Failed again with the same dual HTTP 503 error (`failureModes: ["contradictory_agents", "server_error"]`, `deterministicFallbackUsed: true`). Stopped immediately per stop-rule (`stopped_same_alert_failed_again`), leaving all `23` alerts (`CTX-2001`–`CTX-2020`, `CTX-2022`–`CTX-2024`) in `remainingAlertIds`.
- **Total Calls Spent on Discarded Multi-Agent Attempts:** `15 + 15 + 17 = 47` live calls (`32` during the resumed `phase1_multi_v22` session + `15` from the prior partial attempt), `0` clean calls completed.

---

## 6. Sampling Bug Found in the First Evaluation Run (Superseded)

- **Root Cause (`sampleAlertGenerator.ts` / `evalMetrics.ts`):** `generateSampleAlerts(100)` generates a 100-alert queue by wrapping `ALERT_TEMPLATES[i % 64]` across `i = 0..99`. Because `ALERT_TEMPLATES` consists of `16` Easy (`0..15`), `20` Medium (`16..35`), and `28` Hard (`36..63`), the extra `36` wrapped slots (`i = 64..99`) duplicated every Easy template (`16 -> 32`) and every Medium template (`20 -> 40`) while keeping Hard at `28`.
- **Impact on the Earlier Run (Superseded):** Before template deduplication (`deduplicateAlertsByTemplate`) and unique-pool selection (`getUniqueBuiltInAlerts()`) were implemented, drawing a 64-alert balanced sample from the wrapped 100-alert queue pool interleaved Easy, Medium, and Hard over `32 TP / 32 FP`, yielding **`64` alerts with `32 TP / 32 FP` and `Easy = 22, Medium = 22, Hard = 20`**. That inflated Easy/Medium representation via duplicate scenarios and omitted several Hard scenarios.
- **Remediation & Superseding Status:** The earlier wrapped-pool run is **marked `SUPERSEDED`** (its raw per-alert outcomes/metrics are not retained in `eval_exports/`). All current Standard Corpus results use the deduplicated `64`-template unique corpus (`34 TP / 30 FP`; `Easy = 16, Medium = 20, Hard = 28`), verified by `evalMetrics.test.ts` (`SAMPLE BUG` test).

---

## 7. Call & Quota Accounting, Retries, 429/503 Incidents & Failure Modes

### 7A. Per-Phase Call, Latency & Retry Accounting

| Phase / Run File | Date (UTC) | Status | Alerts Done / Target | Live Calls Used | Retried Alerts | Total Retries | Total Retry Wait (ms) | Wall Time (ms) | Failure Incidents Observed |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Phase 1: Plain LLM `v2.2` (`eval_phase1`, `phase1_summary.json`) | `2026-12-14` | `complete` | `64 / 64` | `83` (`64` base + retries) | `7` (`ALT-1017, 1030, 1041, 1042, 1044, 1048, 1060`) | `14` | `167,848` | `255,501` | Free-tier RPM pacing/transient retries (`0` 429/5xx logged in winning `failuresByMode`; `0` contaminated) |
| Phase 2: Plain LLM `v2.2` (`eval_phase2`, `phase2_summary.json`) | `2026-12-14` | `complete` | `24 / 24` (`23` non-leaky) | `27` | `3` (`CTX-2011, 2016, 2024`) | `3` | `22,194` | `54,234` | `3` transient retries (`0` contaminated) |
| Phase 3: Single Agent `v2.2` (`eval_phase3`, `phase3_summary.json`) | `2026-12-14` | `complete` | `52 / 52` (`51` non-leaky) | `154` (`36` on resume) | `7` (`ALT-1042, 1048, 1055, 1061; CTX-2002, 2003, 2009`) | `15` | `245,233` | `396,292` | `15` retries during run (`0` contaminated) |
| Multi-Agent `v2.2` (`phase1_multi_v22_summary.json`) | `2026-12-15` | `stopped` | `0 / 23` | `47` discarded (`15` prior + `32` resumed) | — | — | — | `NOT RUN` (aborted) | **3x HTTP 503** (`Reporting Agent` high demand) on `CTX-2001`; `3` deterministic fallbacks discarded (`server_error`, `contradictory_agents`) |
| Single Agent `v2.3` (`phase3_single_v23_summary.json`) | `2026-12-15` | `running` (stopped before `ALT-1064`) | `50 / 51` (`23` Ctx + `27` Hard) | `195` clean (`86` Ctx + `109` Hard; `0` discarded) | `18` (`7` Ctx + `11` Hard) | `28` (`11` Ctx + `17` Hard) | `249,379` (`126,596` Ctx + `122,783` Hard) | `670,607` (`249,303` Ctx + `388,505` Hard; rest chunk overhead) | **11 HTTP 429 RPM** events (`GenerateRequestsPerMinutePerProjectPerModel-FreeTier`, limit `15`, last `retryDelay: 34s` at `10:32:25Z`); `0` daily-quota 429s; `0` HTTP 503s; `0` contaminated |

- **2026-12-14 Daily Subtotal (`eval_checkpoint.json`):** `83 + 27 + 154 = 264` live calls across Phase 1, Phase 2, and Phase 3 (`v2.2`); Phase 4 (`multi_agent`, `52` alerts) stayed `pending` (`0` calls).
- **2026-12-15 Daily Subtotal (`phase3_single_v23_checkpoint.json`):**
  - Server daily accounting at end of Single Agent `v2.3`: **`242 / 400`** server daily budget used (`47` Multi-Agent discarded + `195` Single Agent `v2.3` clean), leaving **`158`** server calls remaining.
  - Google model counter (`countsByModel["gemini-3.5-flash-lite"]`): started prior Multi-Agent attempt at `107`, reached `154` after Multi-Agent stop, and reached **`349 / 500`** at end of Single Agent `v2.3` (`+195` calls), leaving **`151`** Google daily calls remaining (**`131`** usable after `20`-call safety margin).
  - Chunk 11 (`ALT-1062, ALT-1063, ALT-1064`) used `9` calls on `ALT-1062` (`5`) and `ALT-1063` (`4`) before stopping cleanly prior to `ALT-1064` (`ALT-1064` remained in `remainingAlertIds`).

### 7B. Winning-Trace Failure Modes (`failuresByMode`)

- Across all **clean completed alerts** (`eval_phase1`: `64`, `eval_phase2`: `24`, `eval_phase3 v2.2`: `52`, `phase3_single_v23`: `50`), winning-trace failure counts are **`0` across all 10 failure categories** (`wrong_tool`, `looping_agent`, `quota_429`, `model_not_found`, `auth_error`, `server_error`, `timeout`, `malformed_output`, `contradictory_agents`, `hallucinated_evidence`), because HTTP 429 RPM retries were retried before completion and Multi-Agent HTTP 503 failures were discarded with `0` completed alerts.

---

## 8. Fairness Check Outcomes & Honest Limitations

### Fairness Check Outcomes (`fairnessAudit`)
1. **Unmatched Cross-Preset Export (`sentinelai_eval_results.json`):** `isFair = false` — blocked automatic cross-architecture comparison because `eval_phase1` (`64` Standard), `eval_phase2` (`24` Context-Dependent), and `eval_phase3` (`52` Hard+Context) differ in dataset preset and alert IDs (`matchedAlertIds: []` across all 3).
2. **Matched-Cohort Enforcement:** Section 2 above restores alert-ID alignment by comparing configurations strictly on shared alert sets (`23 Context-Dependent`, `27 Shared Hard`, `28 Full Hard`, `64 Standard`). Even there:
   - `v2.2` vs `v2.3` differs in **prompt version** (`v2.2-hardened-soc` vs `v2.3-hardened-soc`).
   - Full `28`-Hard vs `27`-Hard comparison must separate `ALT-1064` (`NOT RUN` in `v2.3`).
   - Multi-Agent comparisons are blocked (`NOT RUN`).

### Honest Limitations
1. **Synthetic Dataset:** All `64` Standard and `24` Context-Dependent templates are synthetic SOC alerts with scripted ground-truth labels; real enterprise telemetry exhibits noisier headers, forwarding chains, and distributional drift.
2. **Simulated Tool Feeds:** `lookup_threat_intel`, `check_url_reputation`, and `query_case_history` read simulated local feeds (whereas Knowledge Base RAG and deterministic header/URL/entity extractors are real code).
3. **Lexical RAG Retrieval in Evaluation:** Knowledge Base search during offline/eval runs uses deterministic lexical matching (`lexical_fallback`), not dense vector embeddings — explaining why prose queries missed KB advisories in `v2.2` and why exact indicators improved retrieval in `v2.3`.
4. **Small Subsets & Wide Confidence Intervals:** Subsets of `n=7` to `n=28` carry wide Wilson 95% CIs (e.g., `8/8` = `[67.6%, 100.0%]`, `21/23` = `[73.2%, 97.6%]`, `26/27` = `[81.7%, 99.3%]`). Differences of 1–2 alerts are not statistically significant.
5. **Context-Dependent Set Scope:** The Context-Dependent Set intentionally holds surface signals ambiguous so tools decide the verdict; it benchmarks tool-use compliance and evidence synthesis, **not** general phishing detection accuracy. `CTX-2021` leaked `'Simulation'` in text and had to be excluded from headline Context metrics.
6. **In-Sample Prompt Tuning (`v2.3`):** `v2.3-hardened-soc` was engineered after inspecting `v2.2` failure traces on these same `50` alerts, introducing optimistic bias and risking overfitting without an unseen test split.
7. **Incomplete `v2.3` Hard Cohort & Absent Multi-Agent Results:** `ALT-1064` (`Hard`, `false_positive`) is `NOT RUN` in `v2.3` (`27/28`), Easy/Medium alerts (`36`) were `NOT RUN` for Single Agent, and Multi-Agent `v2.2` has `0` clean results due to persistent HTTP 503 errors on `CTX-2001`.
8. **LLM-as-Judge Disabled & Retry Token Exclusion:** `enableJudge` was `false` (`0` reasoning-quality grades), and failed HTTP retry attempts do not emit SDK `usageMetadata` and are omitted from token/cost totals (though retry wait time is fully tracked in latency).

---

## 9. Export File Manifest (`eval_exports/`)

| File Name | Size (bytes) | Contents |
| --- | ---: | --- |
| `eval_checkpoint.json` | 1,862,627 | Full resumable evaluation checkpoint from `2026-12-14` (`v2.2-hardened-soc`): completed Phase 1 (`64`), Phase 2 (`24`), Phase 3 (`52`), and `pending` Phase 4 (`0/52`), with raw traces and attempts. |
| `phase1_summary.json` | 7,113 | Phase 1 Plain LLM (`v2.2`) summary on Standard `64` (`63/64`, confusion matrices, difficulty splits, latency with/without retries, tokens/cost). |
| `phase2_summary.json` | 24,343 | Phase 2 Plain LLM (`v2.2`) summary on Context-Dependent `24` (`23` non-leaky + excluded `CTX-2021`, per-source metrics, `0/23` tool compliance, latency, tokens/cost). |
| `phase3_summary.json` | 20,865 | Phase 3 Single Agent (`v2.2`) summary on Hard `28` + Context-Dependent `24` (`23` non-leaky), including per-source breakdown and `ctxToolAudit`. |
| `sentinelai_eval_results.json` | 209,714 | Full exported `v2.2` evaluation bundle containing `eval_phase1`, `eval_phase2`, `eval_phase3` outcomes, `fairnessAudit`, and `matchedCohortComparison`. |
| `sentinelai_eval_runs.csv` | 2,532 | Flat CSV metrics export across `eval_phase1`, `eval_phase2`, and `eval_phase3` (`v2.2`). |
| `sentinelai_research_notes.md` | 13,504 | Auto-generated Research Notes covering `eval_phase1` and `eval_phase3` (`v2.2` only, pre-`v2.3` & pre-Multi-Agent pilot). |
| `phase1_multi_v22_checkpoint.json` | 6,031 | Stopped Multi-Agent (`v2.2`) Context-23 checkpoint (`0/23` completed, `47` discarded calls, 3x HTTP 503 failure logs on `CTX-2001`, quota snapshot). |
| `phase1_multi_v22_summary.json` | 6,029 | Summary export corresponding to the stopped Multi-Agent (`v2.2`) Context-23 pilot attempt (`0` completed alerts). |
| `phase3_single_v23_checkpoint.json` | 1,355,600 | Resumable checkpoint for Single Agent (`v2.3`) after Chunk 11 stopped prior to `ALT-1064` (`50/51` completed: `23` Ctx + `27` Hard; traces, chunkLogs, 429 & quota telemetry). |
| `phase3_single_v23_summary.json` | 182,413 | Summary export for Single Agent (`v2.3`) containing `context23EvalRun` (`23`), `hard28EvalRun` (`27`), `combinedEvalRun` (`50`), `v22VsV23Comparison`, and `chunkLogs`. |
| `combined_research_notes.md` | *(this file)* | Combined read-only Research Notes unifying all phases, matched-cohort tables, `v2.2` vs `v2.3` alert-level diffs, Multi-Agent 503 status, superseded sampling bug, quota accounting, limitations, and manifest. |
