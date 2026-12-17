import { useState } from 'react';
import {
  Activity,
  ArrowRight,
  BookOpen,
  Bot,
  CheckCircle2,
  Database,
  FileSearch,
  Inbox,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wrench,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import { GEMINI_MODELS } from '../../config/geminiModels';
import type { AgentRole, ModuleRoute } from '../../types/sentinel';

interface PipelineStage {
  id: string;
  step: string;
  title: string;
  route: ModuleRoute;
  buttonLabel: string;
  icon: typeof Inbox;
  summary: string;
  inputs: string;
  outputs: string;
  safeguards: string[];
}

const PIPELINE_STAGES: PipelineStage[] = [
  {
    id: 'stage-alerts',
    step: '01',
    title: 'Alert Queue & Tier-1 Triage',
    route: 'alerts',
    buttonLabel: 'Open Alert Queue',
    icon: Inbox,
    summary:
      'Ingests realistic SOC datasets (CSV/JSON or generated samples) and separates obvious benign alerts from ambiguous or critical threats using deterministic rules and the default Flash-Lite generation model (gemini-3.5-flash-lite).',
    inputs: 'Raw alerts (email, login anomaly, malware, URL click, data exfil)',
    outputs: 'Auto-closed, escalated, or full-investigation Security Cases',
    safeguards: [
      'High-volume rule triage runs deterministically before LLM escalation',
      'Preserves ground-truth labels for downstream precision/recall measurement',
    ],
  },
  {
    id: 'stage-analyzer',
    step: '02',
    title: 'Phishing & Alert Analyzer',
    route: 'analyzer',
    buttonLabel: 'Open Phishing Analyzer',
    icon: FileSearch,
    summary:
      'Pairs static deterministic inspection (SPF/DKIM/DMARC headers, homoglyphs, lookalikes, IP URLs, risky attachments) with structured Gemini reasoning and MITRE ATT&CK mapping.',
    inputs: 'Raw alert body, email headers, and URLs',
    outputs: '0–100 deterministic risk score, static IOCs, MITRE techniques & verdict',
    safeguards: [
      'Never fetches untrusted URLs over the network (static analysis only)',
      'Anchors LLM verdicts against transparent point-based heuristic signals',
    ],
  },
  {
    id: 'stage-investigator',
    step: '03',
    title: 'Multi-Agent Investigator',
    route: 'investigator',
    buttonLabel: 'Open Investigator',
    icon: Bot,
    summary:
      'Orchestrates 5 specialized agents (Detection, Investigation, Threat Intel, Response, Reporting) plus a Consistency Checker through a role-scoped, read-only Tool Registry.',
    inputs: 'Escalated Security Case, prior Case DB, and Threat Knowledge Base',
    outputs: 'Structured evidence timeline, containment recommendations & Execution Trace',
    safeguards: [
      'Strict per-agent tool allowlists and JSON schema validation on every tool call',
      'Containment actions are advisory only (requiresHumanApproval locked to true)',
    ],
  },
  {
    id: 'stage-knowledge',
    step: '04',
    title: 'RAG Threat Knowledge Base',
    route: 'knowledge',
    buttonLabel: 'Open Knowledge Base',
    icon: BookOpen,
    summary:
      'Chunks uploaded security reports (PDF, TXT, MD), caches Gemini embeddings in batches with retry/backoff, reranks candidates, and answers strictly from cited context.',
    inputs: 'PDF/TXT/MD threat advisories, playbooks, and analyst questions',
    outputs: 'Cited answers ([Doc · Chunk #N]), refusal on missing evidence, Hit@K & MRR',
    safeguards: [
      'Wraps every retrieved chunk in <untrusted_document_content> with breakout neutralization',
      'Exposed to Threat Intel Agent as traced search_knowledge_base(query) tool',
    ],
  },
  {
    id: 'stage-assurance',
    step: '05',
    title: 'Evaluation, Traces & AI Security Lab',
    route: 'evaluation',
    buttonLabel: 'Open Eval & Traces',
    icon: Activity,
    summary:
      'Benchmarks Plain LLM vs. Single-Agent vs. Multi-Agent accuracy, latency, cost, and RAG quality—paired with 28 OWASP LLM Top 10 red-team probes across Vulnerable and Hardened modes.',
    inputs: 'Labelled alert cohorts, RAG benchmark queries, and OWASP/custom payloads',
    outputs: 'Confusion matrices, Trace Waterfall, STRIDE matrix, and .md/.csv/.json exports',
    safeguards: [
      'Captures every LLM turn, retrieval span, and denied tool call in TraceRecorder',
      'Verifies HTML/script stripping, URI/CSV formula sanitization, and canary redaction',
    ],
  },
];

const AGENT_ROLES: Array<{ role: AgentRole; label: string }> = [
  { role: 'detection', label: 'Detection' },
  { role: 'investigation', label: 'Investigation' },
  { role: 'threat_intel', label: 'Threat Intel' },
  { role: 'response', label: 'Response' },
  { role: 'reporting', label: 'Reporting' },
];

export function HowItWorksView() {
  const { workspace, metrics, localTools, serverHealth, setActiveRoute } = useSentinel();
  const [selectedStageId, setSelectedStageId] = useState<string>(PIPELINE_STAGES[0].id);

  const selectedStage =
    PIPELINE_STAGES.find((s) => s.id === selectedStageId) ?? PIPELINE_STAGES[0];

  return (
    <div className="space-y-6">
      {/* Architecture Overview Banner */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <div className="flex items-center gap-2 text-xs font-medium text-sky-400">
              <Layers className="w-4 h-4" aria-hidden="true" />
              <span>SentinelAI Platform Architecture</span>
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              How Alerts Become Auditable Security Decisions
            </h2>
            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
              SentinelAI combines deterministic security analyzers, a five-agent investigative
              pipeline, retrieval-augmented threat intelligence, continuous evaluation tracing, and
              OWASP LLM hardening controls—while keeping human analysts in command of every final
              containment decision.
            </p>
          </div>

          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setActiveRoute('security-lab')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
              <span>Open AI Security Lab</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveRoute('dashboard')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Back to SOC Overview</span>
            </button>
          </div>
        </div>

        {/* Live State Snapshot */}
        <div className="mt-5 pt-4 border-t border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div>
            <div className="text-slate-400">Alerts & Cases</div>
            <div className="mt-0.5 font-mono text-slate-100 font-semibold tabular-nums">
              {metrics.totalAlerts} alerts · {metrics.totalCases} cases
            </div>
          </div>
          <div>
            <div className="text-slate-400">Knowledge Base</div>
            <div className="mt-0.5 font-mono text-slate-100 font-semibold tabular-nums">
              {metrics.knowledgeDocCount} docs · {metrics.knowledgeChunkCount} chunks
            </div>
          </div>
          <div>
            <div className="text-slate-400">Traces & Evals</div>
            <div className="mt-0.5 font-mono text-slate-100 font-semibold tabular-nums">
              {workspace.traces.length} traces · {workspace.evalRuns.length} eval runs
            </div>
          </div>
          <div>
            <div className="text-slate-400">Security Posture</div>
            <div
              className={`mt-0.5 font-mono font-semibold ${
                workspace.securityMode === 'hardened' ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {workspace.securityMode.toUpperCase()} ({workspace.securityTestRuns.length} lab runs)
            </div>
          </div>
        </div>
      </section>

      {/* Interactive 5-Stage End-to-End Pipeline */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-5">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">
            End-to-End SOC Workflow Pipeline
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Select any stage to inspect its inputs, outputs, and built-in security guardrails.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 items-stretch">
          {PIPELINE_STAGES.map((stage, idx) => {
            const Icon = stage.icon;
            const active = stage.id === selectedStage.id;
            return (
              <div key={stage.id} className="flex items-stretch gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedStageId(stage.id)}
                  className={`flex-1 text-left p-3.5 rounded-lg border transition-all flex flex-col justify-between gap-2 ${
                    active
                      ? 'bg-slate-900 border-sky-500 ring-1 ring-sky-500/40'
                      : 'bg-[#0B1120] border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-sky-400">
                        STAGE {stage.step}
                      </span>
                      <Icon className="w-4 h-4 text-slate-400" aria-hidden="true" />
                    </div>
                    <div className="mt-2 text-xs font-semibold text-slate-100 leading-snug">
                      {stage.title}
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed">
                    {stage.summary}
                  </div>
                </button>
                {idx < PIPELINE_STAGES.length - 1 && (
                  <div className="hidden md:flex items-center text-slate-600 shrink-0">
                    <ArrowRight className="w-4 h-4" aria-hidden="true" />
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Selected Stage Inspector */}
        <div className="p-4 rounded-lg bg-[#0B1120] border border-slate-800 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30">
                STAGE {selectedStage.step}
              </span>
              <h4 className="text-sm font-semibold text-slate-100">{selectedStage.title}</h4>
            </div>
            <button
              type="button"
              onClick={() => setActiveRoute(selectedStage.route)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors self-start"
            >
              <span>{selectedStage.buttonLabel}</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <p className="text-xs text-slate-300 leading-relaxed">{selectedStage.summary}</p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-3 rounded bg-slate-900/70 border border-slate-800">
              <div className="font-semibold text-slate-300 mb-1">Inputs</div>
              <div className="text-slate-400 leading-relaxed">{selectedStage.inputs}</div>
            </div>
            <div className="p-3 rounded bg-slate-900/70 border border-slate-800">
              <div className="font-semibold text-slate-300 mb-1">Outputs</div>
              <div className="text-slate-400 leading-relaxed">{selectedStage.outputs}</div>
            </div>
            <div className="p-3 rounded bg-slate-900/70 border border-slate-800">
              <div className="font-semibold text-emerald-300 mb-1">Built-In Safeguards</div>
              <ul className="space-y-1 text-slate-300">
                {selectedStage.safeguards.map((s) => (
                  <li key={s} className="flex items-start gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span>{s}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* Least-Privilege Tool Registry Permission Matrix */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Wrench className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Read-Only Tool Registry & Least-Privilege Matrix</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Every registered tool is strictly read-only, schema-validated, traced, and gated by agent role allowlists.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-300">
            {localTools.length} tools registered
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-4 font-medium">Tool</th>
                <th className="py-2 pr-4 font-medium">Category</th>
                <th className="py-2 pr-4 font-medium">Read-Only</th>
                {AGENT_ROLES.map((ar) => (
                  <th key={ar.role} className="py-2 px-2 text-center font-medium whitespace-nowrap">
                    {ar.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {localTools.map((tool) => (
                <tr key={tool.name} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4">
                    <div className="font-mono font-medium text-slate-100">{tool.name}</div>
                    <div className="text-[11px] text-slate-400 max-w-sm truncate">
                      {tool.description}
                    </div>
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300 whitespace-nowrap">
                    {tool.category}
                  </td>
                  <td className="py-2.5 pr-4 whitespace-nowrap">
                    {tool.readOnly ? (
                      <span className="text-emerald-400 font-mono">Yes</span>
                    ) : (
                      <span className="text-amber-400 font-mono">No</span>
                    )}
                  </td>
                  {AGENT_ROLES.map((ar) => {
                    const allowed = tool.allowedRoles.includes(ar.role);
                    return (
                      <td key={ar.role} className="py-2.5 px-2 text-center">
                        {allowed ? (
                          <span className="inline-block px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[11px]">
                            Allow
                          </span>
                        ) : (
                          <span className="inline-block px-1.5 py-0.5 rounded bg-slate-800/80 text-slate-500 font-mono text-[11px]">
                            Deny
                          </span>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Security & Engineering Design Pillars */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <Lock className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <span>Server-Side Gemini Proxy</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            All <span className="font-mono text-slate-300">@google/genai</span> inference and
            embedding calls run inside Express backend routes with structured JSON schemas, bounded
            retries, and server-managed keys configured via{' '}
            <strong className="text-slate-200 font-medium">Settings &gt; Secrets</strong>. Active
            models:{' '}
            <span className="font-mono text-slate-300">
              {serverHealth?.models.reasoning ?? workspace.selectedModel}
            </span>{' '}
            &amp;{' '}
            <span className="font-mono text-slate-300">
              {serverHealth?.models.embedding ?? GEMINI_MODELS.embedding}
            </span>
            .
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <UserCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            <span>Human-in-the-Loop Containment</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            SentinelAI never auto-isolates hosts or modifies production identity directories. Every
            containment step is simulated, advisory, and requires explicit analyst approval,
            rejection, or escalation before closing a case.
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <Database className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <span>Reproducible Export & Next Scope</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Your workspace (alerts, cases, traces, RAG documents/benchmarks, eval runs, and security
            lab findings) exports cleanly via <strong className="text-slate-200 font-medium">Export JSON</strong>.
            The companion <span className="font-mono text-slate-300">/python</span> SDK package is
            intentionally scoped as a separate follow-up phase.
          </p>
        </div>
      </section>
    </div>
  );
}
