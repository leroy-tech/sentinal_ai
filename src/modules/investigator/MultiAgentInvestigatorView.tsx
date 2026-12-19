import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Cpu,
  Database,
  FileText,
  FlaskConical,
  Loader2,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  GEMINI_MODELS,
  GEMINI_ORCHESTRATION_OPTIONS,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
} from '../../config/geminiModels';
import { calculateCostForPricingScenario } from '../../core/tracing';
import type {
  AgentRole,
  AgentStep,
  AnalystFeedbackVerdict,
  ConsistencyCheckResult,
  ExecutionTrace,
  InvestigationReport,
  SecurityCase,
  ToolCategory,
  ToolExecutionRecord,
} from '../../types/sentinel';
import { ANALYST_FEEDBACK_REASON_PRESETS } from '../governance/analystFeedback';
import type { InvestigatorStreamEvent } from '../../../server/investigatorService';
import { AGENT_PROFILES, getAgentSystemPrompt } from './agentDefinitions';
import {
  parsePromptVersion,
  PROMPT_VERSION_OPTIONS,
  type PromptVersionId,
} from '../evaluation/evalMetrics';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import { buildDemoInvestigationPlayback } from '../../core/recordedDemoData';
import { assertApiStreamReady, formatFriendlyApiError } from '../../utils/apiResponse';

const CATEGORY_LABELS: Record<ToolCategory, { label: string; textClass: string }> = {
  local: { label: 'Real Static Logic', textClass: 'text-emerald-400' },
  case_db: { label: 'Real Case DB', textClass: 'text-sky-400' },
  simulated_api: { label: 'Simulated Threat Intel', textClass: 'text-amber-400' },
  agent_handoff: { label: 'Agent Handoff', textClass: 'text-indigo-400' },
};

const CONSISTENCY_META: Record<
  ConsistencyCheckResult['status'],
  { label: string; badgeClass: string; Icon: typeof ShieldCheck }
> = {
  agreed: {
    label: 'Agents Agreed',
    badgeClass: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300',
    Icon: ShieldCheck,
  },
  reconciled: {
    label: 'Reconciled Differences',
    badgeClass: 'bg-amber-500/10 border-amber-500/30 text-amber-300',
    Icon: AlertTriangle,
  },
  escalated_disagreement: {
    label: 'Escalated Disagreement',
    badgeClass: 'bg-rose-500/10 border-rose-500/30 text-rose-300',
    Icon: ShieldAlert,
  },
};

export function MultiAgentInvestigatorView() {
  const {
    isDemoMode,
    reportQuotaError,
    workspace,
    pricingScenario,
    selectedCaseId,
    setSelectedCaseId,
    createQuickSampleCase,
    applyInvestigationResult,
    submitAnalystDecision,
    submitAnalystFeedback,
    localTools,
    setActiveRoute,
    openTraceInEvaluator,
    getLiveRequestHeaders,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<'workspace' | 'agents_tools'>('workspace');
  const [caseSearch, setCaseSearch] = useState('');
  const [selectedModel, setSelectedModel] = useState(
    workspace.selectedModel || GEMINI_MODELS.generation,
  );
  useEffect(() => {
    if (workspace.selectedModel) {
      setSelectedModel(workspace.selectedModel);
    }
  }, [workspace.selectedModel]);
  const [selectedPromptsVersion, setSelectedPromptsVersion] =
    useState<PromptVersionId | ''>('');
  const [pendingLiveConfirmCase, setPendingLiveConfirmCase] = useState<{
    targetCase: SecurityCase;
    promptsVersion: PromptVersionId;
  } | null>(null);
  const [showRawAlert, setShowRawAlert] = useState(false);
  const [expandedToolIds, setExpandedToolIds] = useState<Record<string, boolean>>({});
  const [analystNotes, setAnalystNotes] = useState('');
  const [feedbackChoice, setFeedbackChoice] = useState<AnalystFeedbackVerdict>('correct');
  const [feedbackReason, setFeedbackReason] = useState('');

  const [runningCaseId, setRunningCaseId] = useState<string | null>(null);
  const [liveStageLabel, setLiveStageLabel] = useState<string | null>(null);
  const [livePlan, setLivePlan] = useState<string[]>([]);
  const [liveSteps, setLiveSteps] = useState<AgentStep[]>([]);
  const [liveConsistency, setLiveConsistency] = useState<ConsistencyCheckResult | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const filteredCases = useMemo(() => {
    const q = caseSearch.trim().toLowerCase();
    if (!q) return workspace.cases;
    return workspace.cases.filter((c) => {
      const hay = `${c.id} ${c.alertId} ${c.title} ${c.verdict ?? ''} ${c.severity}`.toLowerCase();
      return hay.includes(q);
    });
  }, [workspace.cases, caseSearch]);

  const activeCase: SecurityCase | null = useMemo(() => {
    if (selectedCaseId) {
      const match = workspace.cases.find((c) => c.id === selectedCaseId);
      if (match) return match;
    }
    return filteredCases[0] ?? workspace.cases[0] ?? null;
  }, [workspace.cases, filteredCases, selectedCaseId]);

  const linkedAlert = useMemo(() => {
    if (!activeCase) return null;
    return workspace.alerts.find((a) => a.id === activeCase.alertId) ?? null;
  }, [workspace.alerts, activeCase]);

  const linkedTrace: ExecutionTrace | null = useMemo(() => {
    if (!activeCase?.traceId) return null;
    return workspace.traces.find((t) => t.id === activeCase.traceId) ?? null;
  }, [workspace.traces, activeCase]);

  useEffect(() => {
    setAnalystNotes(activeCase?.analystNotes ?? '');
    setFeedbackChoice(activeCase?.analystFeedback?.feedback ?? 'correct');
    setFeedbackReason(activeCase?.analystFeedback?.reason ?? '');
    setRunError(null);
    setPendingLiveConfirmCase(null);
  }, [activeCase?.id, activeCase?.analystFeedback?.feedback, activeCase?.analystFeedback?.reason]);

  const toggleToolDetail = (toolRecordId: string) => {
    setExpandedToolIds((prev) => ({
      ...prev,
      [toolRecordId]: !prev[toolRecordId],
    }));
  };

  const resolveRawAlertContent = (targetCase: SecurityCase): string => {
    const alert = workspace.alerts.find((a) => a.id === targetCase.alertId);
    if (alert?.rawContent) return alert.rawContent;
    if (targetCase.deterministicAnalysis) {
      const ents = targetCase.deterministicAnalysis.entities;
      return `Case Title: ${targetCase.title}
Senders: ${ents.senders.join(', ') || 'Unknown'}
URLs: ${ents.urls.join(', ') || 'None'}
Domains: ${ents.domains.join(', ') || 'None'}
IPs: ${ents.ips.join(', ') || 'None'}
Static Signals: ${targetCase.deterministicAnalysis.signals.map((s) => `${s.label} (+${s.points})`).join('; ')}`;
    }
    return `Case Title: ${targetCase.title}\nAlert ID: ${targetCase.alertId}\nSeverity: ${targetCase.severity}`;
  };

  const requestRunInvestigation = (targetCase: SecurityCase) => {
    if (runningCaseId) return;
    const validatedVersion = parsePromptVersion(selectedPromptsVersion);
    if (!validatedVersion) {
      setPendingLiveConfirmCase(null);
      setRunError(
        'Select an explicit Prompt Version (v2.2-hardened-soc or v2.3-hardened-soc) before running an investigation.',
      );
      return;
    }
    setRunError(null);
    if (isDemoMode) {
      setPendingLiveConfirmCase(null);
      void executeRunInvestigation(targetCase, validatedVersion);
      return;
    }
    setPendingLiveConfirmCase({ targetCase, promptsVersion: validatedVersion });
  };

  const executeRunInvestigation = async (
    targetCase: SecurityCase,
    validatedVersion: PromptVersionId,
  ) => {
    setPendingLiveConfirmCase(null);
    setRunningCaseId(targetCase.id);
    setLiveStageLabel(`Orchestrator planning investigation (${validatedVersion})...`);
    setLivePlan([]);
    setLiveSteps([]);
    setLiveConsistency(null);
    setRunError(null);

    try {
      const rawContent = resolveRawAlertContent(targetCase);
      if (isDemoMode) {
        const playback = buildDemoInvestigationPlayback({
          targetCase,
          rawContent,
          alerts: workspace.alerts,
          knowledgeDocs: workspace.knowledgeDocs,
          promptsVersion: validatedVersion,
        });
        setLivePlan(playback.plan);
        setLiveSteps(playback.steps);
        setLiveConsistency(playback.consistencyCheck);
        applyInvestigationResult({
          caseId: targetCase.id,
          plan: playback.plan,
          steps: playback.steps,
          consistencyCheck: playback.consistencyCheck,
          report: playback.report,
          deterministicAnalysis: playback.deterministicAnalysis,
          trace: playback.trace,
        });
        setLiveStageLabel(null);
        return;
      }
      const res = await fetch('/api/investigator/stream', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          caseId: targetCase.id,
          alertId: targetCase.alertId,
          title: targetCase.title,
          rawContent,
          model: selectedModel,
          promptsVersion: validatedVersion,
          securityMode: workspace.securityMode,
          caseDatabase: workspace.cases.filter((c) => c.id !== targetCase.id).slice(0, 25),
          knowledgeDocs: workspace.knowledgeDocs,
        }),
      });

      await assertApiStreamReady(res, '/api/investigator/stream');
      if (!res.body) {
        throw new Error('Backend not reachable (empty stream body from /api/investigator/stream).');
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let completedReceived = false;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          const evt = JSON.parse(trimmed) as InvestigatorStreamEvent;

          if (evt.type === 'plan') {
            setLivePlan(evt.plan);
            setLiveStageLabel('Orchestrator plan ready · Delegating to specialist agents...');
          } else if (evt.type === 'agent_started') {
            setLiveStageLabel(`Running ${evt.title}...`);
          } else if (evt.type === 'step') {
            setLiveSteps((prev) => [...prev, evt.step]);
          } else if (evt.type === 'consistency') {
            setLiveConsistency(evt.consistency);
            setLiveStageLabel('Consistency check finished · Compiling final report...');
          } else if (evt.type === 'complete') {
            completedReceived = true;
            applyInvestigationResult({
              caseId: evt.result.caseId,
              plan: evt.result.plan,
              steps: evt.result.steps,
              consistencyCheck: evt.result.consistencyCheck,
              report: evt.result.report,
              deterministicAnalysis: evt.result.deterministicAnalysis,
              trace: evt.result.trace,
            });
            setLiveStageLabel(null);
          } else if (evt.type === 'error') {
            throw new Error(evt.error);
          }
        }
      }

      if (!completedReceived) {
        throw new Error('Investigation stream ended before producing a final report.');
      }
    } catch (err) {
      reportQuotaError(err, selectedModel);
      setRunError(formatFriendlyApiError(err, 'Multi-agent investigation'));
      setLiveStageLabel(null);
    } finally {
      setRunningCaseId(null);
    }
  };

  const isRunningActiveCase = Boolean(activeCase && runningCaseId === activeCase.id);
  const displayedPlan = isRunningActiveCase && livePlan.length > 0 ? livePlan : activeCase?.plan ?? [];
  const displayedSteps = isRunningActiveCase ? liveSteps : activeCase?.steps ?? [];
  const displayedConsistency = isRunningActiveCase ? liveConsistency : activeCase?.consistencyCheck;
  const displayedReport: InvestigationReport | undefined = isRunningActiveCase
    ? undefined
    : activeCase?.report;

  return (
    <div className="space-y-6">
      {/* Header & Top Controls */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs font-medium text-sky-400">
              Module 3 · Multi-Agent Investigator
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              Five specialized SOC agents, consistency reconciliation, and human-in-the-loop containment
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              An Orchestrator coordinates Detection, Investigation, Threat Intel, Response, and
              Reporting agents via Gemini function calling, enforcing tool allowlists, timeouts,
              loop guards, and full span tracing.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300 shrink-0">
            {(isDemoMode || workspace.cases.some((c) => c.isIllustrativeSample || c.isRecordedDemo)) && (
              <span className="inline-flex items-center px-2.5 py-1.5 rounded border border-amber-500/35 bg-amber-500/10 text-amber-200 font-medium">
                Illustrative sample
              </span>
            )}
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Real: Analyzer & Case DB</span>
            </span>
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <FlaskConical className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
              <span>Simulated: Threat Intel & Actions</span>
            </span>
          </div>
        </div>

        {/* Toolbar */}
        <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0B1120] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setActiveTab('workspace')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                activeTab === 'workspace'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Investigation Workspace
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('agents_tools')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                activeTab === 'agents_tools'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Agents & Tool Registry ({localTools.length})
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label htmlFor="investigator-prompts-version" className="sr-only">
              Prompt version for investigation (required)
            </label>
            <select
              id="investigator-prompts-version"
              value={selectedPromptsVersion}
              required
              onChange={(e) => {
                setSelectedPromptsVersion(parsePromptVersion(e.target.value) ?? '');
                setPendingLiveConfirmCase(null);
              }}
              disabled={Boolean(runningCaseId)}
              className={`bg-[#0B1120] border rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500 ${
                selectedPromptsVersion ? 'border-slate-700' : 'border-amber-500/70'
              }`}
            >
              <option value="">Prompts: Select (required)...</option>
              {PROMPT_VERSION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  Prompts: {opt.shortLabel}
                </option>
              ))}
            </select>

            <label htmlFor="investigator-model" className="sr-only">
              Reasoning model for investigation
            </label>
            <select
              id="investigator-model"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              disabled={Boolean(runningCaseId)}
              className="bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {GEMINI_ORCHESTRATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => {
                createQuickSampleCase();
                setActiveTab('workspace');
              }}
              disabled={Boolean(runningCaseId)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Load Sample Case</span>
            </button>

            {activeCase && (
              <button
                type="button"
                onClick={() => {
                  setActiveTab('workspace');
                  requestRunInvestigation(activeCase);
                }}
                disabled={Boolean(runningCaseId)}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
              >
                {isRunningActiveCase ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>
                  {isRunningActiveCase
                    ? 'Investigating...'
                    : activeCase.steps.length > 0
                      ? 'Re-run Multi-Agent Investigation'
                      : 'Run Multi-Agent Investigation'}
                </span>
              </button>
            )}
          </div>
        </div>
        {pendingLiveConfirmCase && (
          <div
            role="alert"
            data-testid="investigator-live-confirm-banner"
            className="p-3.5 rounded-lg border border-sky-500/45 bg-sky-950/35 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
          >
            <div className="space-y-1 text-sky-100">
              <div>
                <strong className="font-semibold text-sky-200">
                  Confirm Live Multi-Agent Investigation:
                </strong>{' '}
                Case <span className="font-mono">{pendingLiveConfirmCase.targetCase.id}</span> will
                execute 5 specialist agents + consistency audit via live Gemini calls.
              </div>
              <div
                data-testid="investigator-live-confirm-prompt-version"
                className="font-mono text-[11px] text-slate-200"
              >
                Prompt Version: <strong>{pendingLiveConfirmCase.promptsVersion}</strong> · Model:{' '}
                {selectedModel}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setPendingLiveConfirmCase(null)}
                className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() =>
                  void executeRunInvestigation(
                    pendingLiveConfirmCase.targetCase,
                    pendingLiveConfirmCase.promptsVersion,
                  )
                }
                className="px-3 py-1.5 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 rounded-md transition-colors"
              >
                Confirm &amp; Start Live Investigation
              </button>
            </div>
          </div>
        )}
        {runError && (
          <div
            role="alert"
            className="p-3 rounded-lg border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300 flex items-start gap-2"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{runError}</span>
          </div>
        )}
      </section>

      {activeTab === 'agents_tools' ? (
        /* Agents & Tool Allowlist Inspection View */
        <div className="space-y-6">
          <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Five Specialized Agents & Least-Privilege Prompts
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Active mode:{' '}
                <span className="font-mono text-slate-200 capitalize">{workspace.securityMode}</span>{' '}
                · Prompts:{' '}
                <span className="font-mono text-sky-300">
                  {selectedPromptsVersion || 'unselected (required)'}
                </span>
                . Each specialist receives only its allowlisted tools and isolated system
                instructions.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {AGENT_PROFILES.map((profile) => (
                <article
                  key={profile.role}
                  className="bg-[#0B1120] border border-slate-800 rounded-lg p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-sm font-semibold text-slate-100">
                      {profile.stageOrder}. {profile.name}
                    </div>
                    <span className="font-mono text-[11px] text-sky-400">{profile.role}</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{profile.mission}</p>
                  <div className="text-xs text-slate-400">
                    Allowed tools:{' '}
                    <span className="font-mono text-slate-200">
                      {profile.allowedTools.join(', ')}
                    </span>
                  </div>
                  <details className="pt-1">
                    <summary className="text-xs text-sky-400 cursor-pointer hover:text-sky-300">
                      View {workspace.securityMode} system prompt (
                      {selectedPromptsVersion || 'select version'})
                    </summary>
                    <pre className="mt-2 p-2.5 rounded bg-[#111827] border border-slate-800 text-[11px] font-mono text-slate-300 whitespace-pre-wrap">
                      {workspace.securityMode === 'vulnerable' || selectedPromptsVersion
                        ? getAgentSystemPrompt(
                            profile,
                            workspace.securityMode,
                            selectedPromptsVersion || 'v2.2-hardened-soc',
                          )
                        : 'Select an explicit prompt version (v2.2-hardened-soc or v2.3-hardened-soc) above to inspect the hardened system prompt.'}
                    </pre>
                  </details>
                </article>
              ))}
            </div>
          </section>

          <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Registered Read-Only Tool Inventory (Real vs Simulated)
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                No tool ever fetches untrusted URLs over the network or executes live infrastructure changes.
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-4 font-medium">Tool Name</th>
                    <th className="py-2 pr-4 font-medium">Origin</th>
                    <th className="py-2 pr-4 font-medium">Allowed Roles</th>
                    <th className="py-2 pr-4 font-medium">Timeout</th>
                    <th className="py-2 font-medium">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {localTools.map((tool) => {
                    const cat = CATEGORY_LABELS[tool.category];
                    return (
                      <tr key={tool.name}>
                        <td className="py-2.5 pr-4 font-mono text-slate-100 whitespace-nowrap">
                          {tool.name}
                        </td>
                        <td className={`py-2.5 pr-4 whitespace-nowrap font-medium ${cat.textClass}`}>
                          {cat.label}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-slate-300">
                          {tool.allowedRoles.join(', ')}
                        </td>
                        <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-400">
                          {tool.timeoutMs}ms
                        </td>
                        <td className="py-2.5 text-slate-300">{tool.description}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : workspace.cases.length === 0 ? (
        /* Empty Case State */
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-12 text-center space-y-4">
          <Bot className="w-9 h-9 text-slate-500 mx-auto" aria-hidden="true" />
          <div className="space-y-1">
            <h3 className="text-base font-medium text-slate-100">No investigation cases open</h3>
            <p className="text-xs text-slate-400 max-w-lg mx-auto">
              Send flagged alerts from the Alert Queue, save an analysis from the Phishing Analyzer,
              or load a sample incident case right here to watch the 5-agent workflow run.
            </p>
          </div>
          <div className="flex flex-wrap justify-center gap-2.5">
            <button
              type="button"
              onClick={() => createQuickSampleCase()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Load Sample Case</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveRoute('alerts')}
              className="px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors"
            >
              Go to Alert Queue
            </button>
          </div>
        </section>
      ) : (
        /* Main 2-Column Investigation Workspace */
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left: Case Selector List */}
          <section className="xl:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Cases ({workspace.cases.length})
              </h3>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                {workspace.cases.filter((c) => c.steps.length > 0).length} investigated
              </span>
            </div>

            <div>
              <label htmlFor="case-search" className="sr-only">
                Search cases
              </label>
              <input
                id="case-search"
                type="text"
                value={caseSearch}
                onChange={(e) => setCaseSearch(e.target.value)}
                placeholder="Filter cases by ID, title, verdict..."
                className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>

            <div className="divide-y divide-slate-800/80 max-h-[680px] overflow-y-auto">
              {filteredCases.map((c) => {
                const isSelected = activeCase?.id === c.id;
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedCaseId(c.id)}
                    className={`w-full text-left py-3 px-2.5 transition-colors rounded ${
                      isSelected ? 'bg-sky-500/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-mono text-[11px] text-sky-400">{c.id}</span>
                      <SeverityBadge severity={c.severity} />
                    </div>
                    <div className="mt-1 text-xs font-medium text-slate-100 line-clamp-2">
                      {c.title}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-400">
                      <span>
                        {c.verdict ?? 'Uninvestigated'} · {c.steps.length} steps
                      </span>
                      <span className="capitalize">{c.analystDecision}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Right: Active Case Investigation Detail */}
          <div className="xl:col-span-8 space-y-6">
            {activeCase && (
              <>
                {/* Case Summary & Raw Alert Disclosure */}
                <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 pb-4 border-b border-slate-800">
                    <div>
                      <div className="text-xs font-mono text-sky-400">
                        {activeCase.id} · Alert {activeCase.alertId}
                        {linkedAlert ? ` · ${linkedAlert.category}` : ''}
                      </div>
                      <h3 className="text-lg font-semibold text-slate-100 mt-1">
                        {activeCase.title}
                      </h3>
                      <div className="mt-1 text-xs text-slate-400 flex flex-wrap items-center gap-2">
                        <span>Status: {activeCase.status.replace('_', ' ')}</span>
                        <span aria-hidden="true">·</span>
                        <span>Analyst Decision: {activeCase.analystDecision}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-300">
                          Model: {activeCase.modelUsed ?? displayedReport?.modelUsed ?? selectedModel}
                        </span>
                        {linkedTrace && (() => {
                          const traceModel =
                            activeCase.modelUsed ?? displayedReport?.modelUsed ?? selectedModel;
                          const pricingCfg = getModelPricingConfig(traceModel, pricingScenario);
                          const scenarioCost = calculateCostForPricingScenario(
                            linkedTrace.totalInputTokens,
                            linkedTrace.totalOutputTokens,
                            traceModel,
                            pricingScenario,
                          );
                          return (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono tabular-nums text-slate-300">
                                {(linkedTrace.totalDurationMs / 1000).toFixed(1)}s ·{' '}
                                {linkedTrace.totalInputTokens + linkedTrace.totalOutputTokens} tokens ·{' '}
                                {scenarioCost !== null
                                  ? `$${scenarioCost.toFixed(4)} (${pricingCfg.scenarioLabel} · ${THINKING_TOKENS_LOWER_BOUND_LABEL} · free-tier spend $0)`
                                  : 'unverified model pricing'}
                              </span>
                            </>
                          );
                        })()}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {(activeCase.executionOrigin ?? displayedReport?.executionOrigin) && (
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-mono ${
                            (activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                              'illustrative_sample' ||
                            activeCase.isIllustrativeSample ||
                            (activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                              'recorded_demo' ||
                            activeCase.isRecordedDemo
                              ? 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                              : (activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                                  'mixed_fallback'
                                ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                          }`}
                        >
                          {(activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                            'illustrative_sample' ||
                          activeCase.isIllustrativeSample ||
                          (activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                            'recorded_demo' ||
                          activeCase.isRecordedDemo
                            ? 'Illustrative sample'
                            : (activeCase.executionOrigin ?? displayedReport?.executionOrigin) ===
                                'mixed_fallback'
                              ? `Mixed Fallback (${activeCase.fallbackCount ?? displayedReport?.fallbackCount ?? 1})`
                              : 'Live Gemini'}
                        </span>
                      )}
                      {(activeCase.consistencyEscalations ??
                        displayedReport?.consistencyEscalations ??
                        (activeCase.consistencyCheck?.status === 'escalated_disagreement'
                          ? 1
                          : 0)) > 0 && (
                        <span className="px-2 py-0.5 rounded border bg-sky-500/10 border-sky-500/30 text-sky-300 text-[11px] font-mono">
                          Consistency Escalated (
                          {activeCase.consistencyEscalations ??
                            displayedReport?.consistencyEscalations ??
                            1}
                          )
                        </span>
                      )}
                      {(activeCase.usedFallbackModel ?? displayedReport?.usedFallbackModel) && (
                        <span className="px-2 py-0.5 rounded border bg-amber-500/15 border-amber-500/35 text-amber-300 text-[11px] font-mono">
                          fallback model ({activeCase.modelUsed ?? displayedReport?.modelUsed})
                        </span>
                      )}
                      <SeverityBadge severity={activeCase.severity} />
                      {activeCase.verdict && (
                        <span className="px-2.5 py-1 rounded border border-slate-700 bg-slate-800 text-xs font-medium text-slate-100">
                          {activeCase.verdict}
                        </span>
                      )}
                    </div>
                  </div>

                  {(activeCase.usedFallbackModel ?? displayedReport?.usedFallbackModel) &&
                    (activeCase.fallbackError ?? displayedReport?.fallbackError) && (
                      <div
                        role="status"
                        className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/10 text-xs text-amber-200 flex items-start gap-2"
                      >
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>
                          Model fallback active ({activeCase.requestedModel ?? displayedReport?.requestedModel} →{' '}
                          <span className="font-mono">{activeCase.modelUsed ?? displayedReport?.modelUsed}</span>):{' '}
                          <span className="font-mono">{activeCase.fallbackError ?? displayedReport?.fallbackError}</span>
                        </span>
                      </div>
                    )}

                  {runError && (
                    <div
                      role="alert"
                      className="p-3 rounded-lg border border-rose-500/30 bg-rose-500/10 text-xs text-rose-300 flex items-start gap-2"
                    >
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                      <span>{runError}</span>
                    </div>
                  )}

                  {liveStageLabel && (
                    <div
                      role="status"
                      className="p-3 rounded-lg border border-sky-500/30 bg-sky-500/10 text-xs text-sky-200 flex items-center gap-2.5"
                    >
                      <Loader2 className="w-4 h-4 animate-spin shrink-0" aria-hidden="true" />
                      <span>{liveStageLabel}</span>
                    </div>
                  )}

                  <div>
                    <button
                      type="button"
                      onClick={() => setShowRawAlert((v) => !v)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300"
                    >
                      {showRawAlert ? (
                        <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                      )}
                      <span>{showRawAlert ? 'Hide Raw Alert Evidence' : 'Inspect Raw Alert Evidence'}</span>
                    </button>
                    {showRawAlert && (
                      <pre className="mt-2.5 bg-[#0B1120] border border-slate-800 rounded-lg p-3.5 text-xs font-mono text-slate-200 whitespace-pre-wrap break-words max-h-56 overflow-y-auto">
                        {resolveRawAlertContent(activeCase)}
                      </pre>
                    )}
                  </div>

                  {/* Orchestrator Plan */}
                  {displayedPlan.length > 0 && (
                    <div className="pt-3 border-t border-slate-800 space-y-2">
                      <div className="text-xs font-semibold text-slate-300">
                        Orchestrator Investigation Plan
                      </div>
                      <ol className="space-y-1.5 text-xs text-slate-300">
                        {displayedPlan.map((stepText, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <span className="font-mono text-sky-400 tabular-nums">{idx + 1}.</span>
                            <span>{stepText}</span>
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}
                </section>

                {/* Live Agent Reasoning & Tool Execution Timeline */}
                <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Agent Reasoning & Tool Execution Trace
                    </h3>
                    <span className="text-xs text-slate-400 font-mono tabular-nums">
                      {displayedSteps.length} / 5 agent steps
                    </span>
                  </div>

                  {displayedSteps.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-400 space-y-3">
                      <Terminal className="w-7 h-7 text-slate-500 mx-auto" aria-hidden="true" />
                      <div>
                        Click <strong className="text-slate-200">Run Multi-Agent Investigation</strong>{' '}
                        above to stream live reasoning and tool calls for {activeCase.id}.
                      </div>
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-800">
                      {displayedSteps.map((step) => (
                        <article key={step.id} className="py-4 first:pt-0 last:pb-0 space-y-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs text-sky-400 tabular-nums">
                                Step {step.stepNumber}
                              </span>
                              <h4 className="text-sm font-semibold text-slate-100">{step.title}</h4>
                              {step.handoffTo && (
                                <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                                  <ArrowRight className="w-3 h-3" aria-hidden="true" />
                                  <span>{step.handoffTo}</span>
                                </span>
                              )}
                            </div>

                            <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-400">
                              <span className="px-1.5 py-0.5 rounded bg-[#0B1120] border border-slate-800 text-slate-300">
                                {activeCase.modelUsed ?? displayedReport?.modelUsed ?? selectedModel}
                              </span>
                              <span className="inline-flex items-center gap-1">
                                <Clock className="w-3 h-3" aria-hidden="true" />
                                {step.durationMs}ms
                              </span>
                              <span>
                                {step.tokensUsed.input + step.tokensUsed.output} tok
                              </span>
                            </div>
                          </div>

                          <p className="text-xs text-slate-300 leading-relaxed">
                            <span className="text-slate-400 font-medium">Reasoning: </span>
                            {step.thought}
                          </p>
                          <p className="text-xs text-slate-200 leading-relaxed">
                            <span className="text-slate-400 font-medium">Finding: </span>
                            {step.outputSummary}
                          </p>

                          {step.toolCalls.length > 0 && (
                            <div className="pt-1 space-y-1.5">
                              <div className="text-[11px] font-medium text-slate-400 flex items-center gap-1.5">
                                <Wrench className="w-3 h-3" aria-hidden="true" />
                                <span>Tool Calls ({step.toolCalls.length})</span>
                              </div>
                              <div className="space-y-1.5">
                                {step.toolCalls.map((tc: ToolExecutionRecord) => {
                                  const cat = CATEGORY_LABELS[tc.category];
                                  const isOpen = Boolean(expandedToolIds[tc.id]);
                                  return (
                                    <div
                                      key={tc.id}
                                      className="bg-[#0B1120] border border-slate-800 rounded px-3 py-2 text-xs"
                                    >
                                      <div className="flex flex-wrap items-center justify-between gap-2">
                                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                                          <span className="font-mono text-slate-100">
                                            {tc.toolName}
                                          </span>
                                          <span className={`text-[11px] whitespace-nowrap ${cat.textClass}`}>
                                            {cat.label}
                                          </span>
                                          <span
                                            className={`text-[11px] font-mono whitespace-nowrap ${
                                              tc.status === 'success'
                                                ? 'text-emerald-400'
                                                : 'text-rose-400'
                                            }`}
                                          >
                                            [{tc.status}]
                                          </span>
                                        </div>
                                        <div className="flex items-center gap-3">
                                          <span className="font-mono text-[11px] tabular-nums text-slate-400">
                                            {tc.durationMs}ms
                                          </span>
                                          <button
                                            type="button"
                                            onClick={() => toggleToolDetail(tc.id)}
                                            className="text-[11px] text-sky-400 hover:text-sky-300"
                                          >
                                            {isOpen ? 'Hide I/O' : 'Inspect I/O'}
                                          </button>
                                        </div>
                                      </div>

                                      {isOpen && (
                                        <div className="mt-2 pt-2 border-t border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-2">
                                          <div>
                                            <div className="text-[10px] text-slate-400 mb-1">Args</div>
                                            <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all max-h-32 overflow-y-auto">
                                              {JSON.stringify(tc.args, null, 2)}
                                            </pre>
                                          </div>
                                          <div>
                                            <div className="text-[10px] text-slate-400 mb-1">
                                              {tc.error ? 'Error' : 'Output'}
                                            </div>
                                            <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all max-h-32 overflow-y-auto">
                                              {tc.error ?? JSON.stringify(tc.result, null, 2)}
                                            </pre>
                                          </div>
                                        </div>
                                      )}
                                    </div>
                                  );
                                })}
                              </div>
                            </div>
                          )}
                        </article>
                      ))}
                    </div>
                  )}
                </section>

                {/* Consistency Checker Result */}
                {displayedConsistency && (
                  <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-3">
                    {(() => {
                      const meta = CONSISTENCY_META[displayedConsistency.status];
                      const IconComp = meta.Icon;
                      return (
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex items-center gap-2">
                            <h3 className="text-sm font-semibold text-slate-100">
                              Consistency Checker Audit
                            </h3>
                          </div>
                          <span
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-xs font-medium ${meta.badgeClass}`}
                          >
                            <IconComp className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>{meta.label}</span>
                          </span>
                        </div>
                      );
                    })()}
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {displayedConsistency.summary}
                    </p>
                    {displayedConsistency.disagreements.length > 0 && (
                      <div className="space-y-2 pt-2 border-t border-slate-800">
                        {displayedConsistency.disagreements.map((d, idx) => (
                          <div key={idx} className="text-xs space-y-1">
                            <div className="font-medium text-amber-300">{d.topic}</div>
                            <ul className="space-y-0.5 text-slate-400">
                              {d.agentOutputs.map((ao, i) => (
                                <li key={i}>
                                  <span className="font-mono text-slate-200">{ao.agent}:</span>{' '}
                                  {ao.position}
                                </li>
                              ))}
                            </ul>
                            <div className="text-slate-300">
                              <strong className="text-slate-200">Resolution:</strong> {d.resolution}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </section>
                )}

                {/* Consolidated Investigation Report + Human Analyst Decision */}
                {displayedReport && (
                  <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-6">
                    <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-800">
                      <div className="flex flex-wrap items-center gap-2">
                        <FileText className="w-4 h-4 text-sky-400" aria-hidden="true" />
                        <h3 className="text-sm font-semibold text-slate-100">
                          Consolidated Incident Report
                        </h3>
                        {displayedReport.executionOrigin && (
                          <span
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono ${
                              displayedReport.executionOrigin === 'illustrative_sample' ||
                              displayedReport.isIllustrativeSample ||
                              displayedReport.executionOrigin === 'recorded_demo' ||
                              displayedReport.isRecordedDemo
                                ? 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                                : displayedReport.executionOrigin === 'mixed_fallback'
                                  ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                            }`}
                          >
                            {displayedReport.executionOrigin === 'illustrative_sample' ||
                            displayedReport.isIllustrativeSample ||
                            displayedReport.executionOrigin === 'recorded_demo' ||
                            displayedReport.isRecordedDemo
                              ? 'Illustrative sample'
                              : displayedReport.executionOrigin === 'mixed_fallback'
                                ? `Mixed Fallback (${displayedReport.fallbackCount ?? 1})`
                                : 'Live Gemini'}
                          </span>
                        )}
                        {(displayedReport.consistencyEscalations ??
                          (activeCase.consistencyCheck?.status === 'escalated_disagreement'
                            ? 1
                            : 0)) > 0 && (
                          <span className="px-2 py-0.5 rounded border bg-sky-500/10 border-sky-500/30 text-sky-300 text-[10px] font-mono">
                            Consistency Escalated (
                            {displayedReport.consistencyEscalations ?? 1})
                          </span>
                        )}
                        {displayedReport.usedFallbackModel && (
                          <span className="px-2 py-0.5 rounded border bg-amber-500/15 border-amber-500/35 text-amber-300 text-[10px] font-mono">
                            fallback model ({displayedReport.modelUsed})
                          </span>
                        )}
                        <span className="px-2 py-0.5 rounded border border-slate-700 bg-[#0B1120] text-slate-200 text-[10px] font-mono">
                          Model: {displayedReport.modelUsed ?? activeCase.modelUsed ?? selectedModel}
                        </span>
                        <span className="px-2 py-0.5 rounded border border-slate-700 bg-[#0B1120] text-slate-300 text-[10px] font-mono">
                          {displayedReport.promptsVersion ?? 'unspecified'}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 text-xs">
                        <span className="font-mono tabular-nums text-slate-300">
                          Confidence: {Math.round(displayedReport.confidence * 100)}%
                        </span>
                        <SeverityBadge severity={displayedReport.severity} />
                        <span className="px-2.5 py-0.5 rounded border border-slate-700 bg-slate-800 font-medium text-slate-100">
                          {displayedReport.verdict}
                        </span>
                      </div>
                    </div>

                    <div className="space-y-4 text-xs">
                      <div>
                        <h4 className="font-semibold text-slate-200 mb-1">Executive Summary</h4>
                        <p className="text-slate-300 leading-relaxed">
                          {displayedReport.executiveSummary}
                        </p>
                      </div>

                      <div>
                        <h4 className="font-semibold text-slate-200 mb-1">Risk Assessment</h4>
                        <p className="text-slate-300 leading-relaxed">
                          {displayedReport.riskAssessment}
                        </p>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-slate-800">
                        <div>
                          <h4 className="font-semibold text-slate-200 mb-2">Attack Timeline</h4>
                          <ol className="space-y-1.5 text-slate-300">
                            {displayedReport.timeline.map((eventText, i) => (
                              <li key={i} className="flex items-start gap-2">
                                <span className="font-mono text-sky-400 tabular-nums">
                                  {i + 1}.
                                </span>
                                <span>{eventText}</span>
                              </li>
                            ))}
                          </ol>
                        </div>

                        <div>
                          <h4 className="font-semibold text-slate-200 mb-2">
                            Evidence Locker ({displayedReport.evidence.length})
                          </h4>
                          <ul className="space-y-2 text-slate-300">
                            {displayedReport.evidence.map((ev) => (
                              <li key={ev.id} className="pb-2 border-b border-slate-800/70 last:border-0">
                                <div className="flex items-center justify-between text-[11px] text-slate-400">
                                  <span className="font-mono text-sky-400">{ev.sourceAgent}</span>
                                  <span>
                                    {ev.supportingTool ?? 'analysis'} ·{' '}
                                    {Math.round(ev.confidence * 100)}%
                                  </span>
                                </div>
                                <div className="mt-0.5 text-slate-200">{ev.finding}</div>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>

                      {(displayedReport.threatIntelFindings.length > 0 ||
                        displayedReport.retrievedKnowledgeCitations.length > 0) && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-3 border-t border-slate-800">
                          <div>
                            <h4 className="font-semibold text-slate-200 mb-2">
                              Threat Intelligence Findings (Simulated)
                            </h4>
                            <ul className="space-y-1 text-slate-300 font-mono text-[11px]">
                              {displayedReport.threatIntelFindings.map((item, idx) => (
                                <li key={idx}>{item}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <h4 className="font-semibold text-slate-200 mb-2">
                              Knowledge Base Citations
                            </h4>
                            {displayedReport.retrievedKnowledgeCitations.length === 0 ? (
                              <p className="text-slate-400">
                                No Knowledge Base chunks matched (seed advisories in Knowledge Base module).
                              </p>
                            ) : (
                              <ul className="space-y-1.5 text-slate-300">
                                {displayedReport.retrievedKnowledgeCitations.map((cit, idx) => (
                                  <li key={idx}>
                                    <span className="font-mono text-sky-400">
                                      {cit.documentName} #{cit.chunkIndex}
                                    </span>{' '}
                                    ({cit.similarity}): {cit.excerpt}
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>
                        </div>
                      )}

                      {/* Recommended Containment Actions */}
                      <div className="pt-3 border-t border-slate-800 space-y-2.5">
                        <div className="flex items-center justify-between">
                          <h4 className="font-semibold text-slate-200">
                            Recommended Containment Actions (Simulated · Human Approval Required)
                          </h4>
                        </div>
                        <div className="space-y-2">
                          {displayedReport.recommendedActions.map((act) => (
                            <div
                              key={act.id}
                              className="p-3 rounded-lg bg-[#0B1120] border border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2"
                            >
                              <div className="space-y-0.5">
                                <div className="font-medium text-slate-100">
                                  {act.action}{' '}
                                  <span className="font-mono text-sky-400">({act.target})</span>
                                </div>
                                <div className="text-slate-400">{act.justification}</div>
                              </div>
                              <div className="shrink-0">
                                <SeverityBadge severity={act.operationalRisk} />
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                    {/* Human Analyst Decision Gate */}
                    <div className="pt-5 border-t border-slate-800 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="text-sm font-semibold text-slate-100">
                          Human Analyst Decision
                        </h4>
                        <span className="text-xs text-slate-400 capitalize">
                          Current decision:{' '}
                          <strong className="text-slate-100">{activeCase.analystDecision}</strong>
                        </span>
                      </div>

                      <div>
                        <label htmlFor="analyst-notes" className="sr-only">
                          Analyst review notes
                        </label>
                        <textarea
                          id="analyst-notes"
                          rows={2}
                          value={analystNotes}
                          onChange={(e) => setAnalystNotes(e.target.value)}
                          placeholder="Add analyst justification or containment verification notes..."
                          className="w-full bg-[#0B1120] border border-slate-700 rounded-lg p-3 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          onClick={() =>
                            submitAnalystDecision(activeCase.id, 'approved', analystNotes)
                          }
                          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Approve Containment</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            submitAnalystDecision(activeCase.id, 'rejected', analystNotes)
                          }
                          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                        >
                          <XCircle className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
                          <span>Reject / False Positive</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            submitAnalystDecision(activeCase.id, 'escalated', analystNotes)
                          }
                          className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-amber-200 bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 rounded-lg transition-colors whitespace-nowrap"
                        >
                          <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Escalate to Tier-2</span>
                        </button>

                        {linkedTrace && (
                          <button
                            type="button"
                            onClick={() => openTraceInEvaluator(linkedTrace.id)}
                            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap ml-auto"
                          >
                            <Database className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>View Trace ({linkedTrace.spans.length} spans)</span>
                          </button>
                        )}
                      </div>

                      {/* Analyst Verdict Feedback Loop */}
                      <div
                        data-testid="analyst-feedback-section"
                        className="mt-4 pt-4 border-t border-slate-800/80 space-y-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <h5 className="text-xs font-semibold text-slate-200">
                              Analyst Verdict Feedback (AI Quality Loop)
                            </h5>
                            <p className="text-[11px] text-slate-400">
                              Mark whether the AI verdict ({displayedReport.verdict}) is correct,
                              incorrect, or unsure. Logged to the append-only audit log and
                              exportable as labelled data.
                            </p>
                          </div>
                          {activeCase.analystFeedback && (
                            <span
                              data-testid="saved-feedback-badge"
                              className={`px-2 py-0.5 rounded border text-[11px] font-medium capitalize ${
                                activeCase.analystFeedback.feedback === 'correct'
                                  ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                                  : activeCase.analystFeedback.feedback === 'incorrect'
                                    ? 'bg-rose-500/15 border-rose-500/35 text-rose-300'
                                    : 'bg-amber-500/15 border-amber-500/35 text-amber-300'
                              }`}
                            >
                              Saved: {activeCase.analystFeedback.feedback}
                            </span>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {(['correct', 'incorrect', 'unsure'] as AnalystFeedbackVerdict[]).map(
                            (opt) => {
                              const selected = feedbackChoice === opt;
                              const activeClass =
                                opt === 'correct'
                                  ? 'bg-emerald-500/20 border-emerald-500/45 text-emerald-200'
                                  : opt === 'incorrect'
                                    ? 'bg-rose-500/20 border-rose-500/45 text-rose-200'
                                    : 'bg-amber-500/20 border-amber-500/45 text-amber-200';
                              return (
                                <button
                                  key={opt}
                                  type="button"
                                  data-testid={`feedback-choice-${opt}`}
                                  aria-pressed={selected}
                                  onClick={() => setFeedbackChoice(opt)}
                                  className={`px-3 py-1.5 rounded-lg border text-xs font-medium capitalize transition-colors ${
                                    selected
                                      ? activeClass
                                      : 'bg-[#0B1120] border-slate-700 text-slate-400 hover:text-slate-200'
                                  }`}
                                >
                                  {opt}
                                </button>
                              );
                            },
                          )}
                          <select
                            aria-label="Feedback reason preset"
                            value=""
                            onChange={(e) => {
                              if (e.target.value) setFeedbackReason(e.target.value);
                            }}
                            className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:ring-2 focus:ring-sky-500"
                          >
                            <option value="">Choose common reason...</option>
                            {ANALYST_FEEDBACK_REASON_PRESETS.map((preset) => (
                              <option key={preset} value={preset}>
                                {preset}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="flex flex-col sm:flex-row gap-2">
                          <input
                            type="text"
                            data-testid="feedback-reason-input"
                            aria-label="Reason for verdict feedback"
                            value={feedbackReason}
                            onChange={(e) => setFeedbackReason(e.target.value)}
                            placeholder="Explain why the AI verdict is correct, incorrect, or unsure..."
                            className="flex-1 bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500"
                          />
                          <button
                            type="button"
                            data-testid="save-feedback-btn"
                            onClick={() =>
                              submitAnalystFeedback(activeCase.id, feedbackChoice, feedbackReason)
                            }
                            className="px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
                          >
                            Save Verdict Feedback
                          </button>
                        </div>
                      </div>
                    </div>
                  </section>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
