# SentinelAI — AI-Assisted Security Operations Center (SOC) Prototype

SentinelAI is an educational AI-assisted Security Operations Center prototype combining deterministic security inspection, two-stage alert triage, a 5-agent investigative orchestrator, retrieval-augmented threat intelligence (`gemini-embedding-2`), reproducible evaluation benchmarks, and an OWASP LLM Top 10 security testing lab.

> **Educational Prototype Disclaimer:** Educational prototype. Synthetic data and simulated threat intelligence. A human analyst must verify all results.

---

## Default Models & Environment Configuration

All model defaults, allowlists, and per-model pricing assumptions live in a single source of truth: [`src/config/geminiModels.ts`](./src/config/geminiModels.ts).

- **Default generation model (`DEFAULT_GENERATION_MODEL`)**: `gemini-3.5-flash-lite`
- **Explicit opt-in High-accuracy mode (`HIGH_ACCURACY_GENERATION_MODEL`)**: `gemini-4-hydrogen`
- **Embedding model (`DEFAULT_EMBEDDING_MODEL`, unchanged)**: `gemini-embedding-2`

### Configuring `GEMINI_MODEL`

You can override the server's default generation model via the `GEMINI_MODEL` environment variable (see [`.env.example`](./.env.example)). Values are strictly validated against the allowlist `["gemini-3.5-flash-lite", "gemini-4-hydrogen"]`:

```bash
# Default free-tier Flash-Lite model
GEMINI_MODEL=gemini-3.5-flash-lite

# Optional server default override (explicit opt-in high-accuracy model)
# GEMINI_MODEL=gemini-4-hydrogen
```

Any disallowed `GEMINI_MODEL` value throws an explicit error at validation time rather than silently substituting another model.

### High-Accuracy Mode (`gemini-4-hydrogen`) & No Automatic Switching

- `gemini-4-hydrogen` is available exclusively as an explicit opt-in **High-accuracy mode** toggle in **Settings** (or via per-module model selector).
- SentinelAI **never** switches to or from `gemini-4-hydrogen` automatically—including as an error or quota fallback.
- On 429 rate-limit or transient 503/504 errors, requests retry with bounded backoff on the requested model only and surface structured JSON errors cleanly if exhausted.

---

## Live-Mode Privacy Notice

> Free-tier Gemini API content may be used by Google to improve its products. Do not enter real customer or sensitive data.

Whenever Live mode is active, SentinelAI displays this privacy notice in both the persistent top shell banner and Settings.

---

## Demo Mode vs. Live Mode

- **Demo mode (default ON for public visitors)**: Serves saved real run exports from [`eval_exports/`](./eval_exports) labeled **Recorded demo data** (7 evaluation ablation/subset runs and 4 OWASP Security Lab runs) alongside non-export **Illustrative sample** alerts, investigation cases, execution traces, KB documents, and local RAG benchmark rows at **0 Gemini API quota cost**.
- **Live mode (passcode-gated)**: Unavailable unless `SENTINEL_LIVE_PASSCODE` is set in the server environment. When set, unlocking Live mode in Settings sends requests through the Express `/api/*` proxy using `GEMINI_API_KEY` from the server environment (verified server-side via `X-Sentinel-Live-Passcode`, never stored in browser storage or exposed to client code).

---

## Per-Model Token Pricing & Read-Only Cost Recalculation

Per-1M-token pricing is configured centrally per model in `GEMINI_MODEL_PRICING` (`src/config/geminiModels.ts`):

| Model | Scenario | Input / 1M Tokens | Output / 1M Tokens | Tier & Thinking Note | Last Verified |
| --- | --- | ---: | ---: | --- | --- |
| `gemini-3.5-flash-lite` | `verified from Google's pricing page` | `$0.30` | `$2.50` | Paid tier, standard, text; output price includes thinking tokens | `2026-12-16` |
| `gemini-3.5-flash-lite` | `previous assumption` (comparison) | `$0.15` | `$0.60` | Previous assumed benchmark rates | `2026-12-16` |
| `gemini-4-hydrogen` | `unverified` | `unverified` (`null`) | `unverified` (`null`) | Opt-in only; rates never invented | `unverified` |

- The displayed pricing scenario (`verified from Google's pricing page` vs. `previous assumption`) is switchable in **Settings** and rendered next to every cost figure.
- Saved output token totals across Plain LLM, Single Agent, Multi-Agent, and Judge record `usageMetadata.candidatesTokenCount` only (`thoughtsTokenCount` was not captured), so every recalculated cost is explicitly labelled **`lower bound: may exclude thinking tokens`**.
- All USD figures are estimates at paid-tier list prices; **actual spend on the free tier was $0**.
- Saved evaluation runs preserve their actual `modelUsed`, `requestedModel`, recorded costs, and token totals (`recalculateEvalRunCostReadOnly` in `src/modules/evaluation/evalMetrics.ts` computes hypothetical spend strictly from saved token totals in a dedicated read-only view without mutating any historical record).

---

## Environment Variables

Defined in [`.env.example`](./.env.example):

- `GEMINI_API_KEY` — Server-side Gemini API key (configured via runtime Secrets / environment; never sent to browser).
- `SENTINEL_LIVE_PASSCODE` — Optional server-side access passcode required to unlock Live mode (`X-Sentinel-Live-Passcode`). When unset, Live mode is disabled in the UI and rejected on Live `/api/*` routes (Demo mode and deterministic Security Lab checks remain operational).
- `GEMINI_MODEL` — Optional default generation model (`gemini-3.5-flash-lite` default; strictly validated against `["gemini-3.5-flash-lite", "gemini-4-hydrogen"]`).
- `SENTINEL_GLOBAL_DAILY_BUDGET` — Optional global daily live Gemini HTTP attempt budget across visitors.
- `SENTINEL_QUOTA_STATE_FILE` — Optional path to persisted daily quota telemetry state file.
- `SENTINEL_RATE_LIMIT_PER_HOUR` — Optional per-visitor hourly live endpoint rate limit.
- `SENTINEL_RATE_LIMIT_PER_MIN` — Optional per-visitor per-minute live endpoint rate limit.
- `SENTINEL_SYNC_ALLOWED` — Optional flag gating manual quota counter sync endpoints.

---

## Verification & Local Commands

```bash
# Install dependencies
npm install

# Run unit tests (zero live Gemini API calls)
npx --yes tsx --test src/modules/evaluation/evalMetrics.test.ts src/modules/systemcheck/systemCheck.test.ts

# Production build & lint
npm run build
npm run lint
```

---

## Known limitations / fixed in v1.1 tools

- **Earlier benchmark runs predate `tools-v1.1-email-domain-fix`:** Saved evaluation and agent traces recorded in `eval_exports/` before this fix have no `toolsVersion` field and ran with the pre-fix `lookupSimulatedThreatIntel` behavior, which passed bare email addresses (such as `user@sentinelcorp.com`) into `checkUrl("https://user@host")` and triggered HTTP Basic Auth / `link_mismatch` warnings even for allowlisted senders.
- **Fixed in `tools-v1.1-email-domain-fix`:** `lookupSimulatedThreatIntel` now extracts and checks only the domain portion of email-address inputs while keeping Basic Auth / userinfo detection enabled for real `http://` and `https://` URLs with credentials. All new tool execution records, trace spans, execution traces, and evaluation run configs/results record `toolsVersion: "tools-v1.1-email-domain-fix"`.
- **Sample alert template reuse guard:** `generateSampleAlerts` now defaults to `64` unique templates without silent wrapping; requests above `64` return only the `64` unique scenarios plus a notice unless `allowTemplateReuse: true` is explicitly opted into. Reused alerts carry `isTemplateReuse: true` and `sourceTemplateId`, and evaluation paths exclude or reject them.

