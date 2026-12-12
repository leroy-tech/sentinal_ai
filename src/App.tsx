import { useState } from 'react';
import {
  HelpCircle,
  ShieldAlert,
  X,
} from 'lucide-react';
import { SentinelProvider, useSentinel } from './context/SentinelContext';
import { Sidebar } from './components/layout/Sidebar';
import { TopBar } from './components/layout/TopBar';
import { DashboardOverview } from './components/dashboard/DashboardOverview';
import { ModuleShell } from './components/common/ModuleShell';
import { AlertQueueView } from './modules/alerts/AlertQueueView';
import { PhishingAnalyzerView } from './modules/analyzer/PhishingAnalyzerView';
import { MultiAgentInvestigatorView } from './modules/investigator/MultiAgentInvestigatorView';
import { EvaluationObservabilityView } from './modules/evaluation/EvaluationObservabilityView';
import { KnowledgeBaseView } from './modules/knowledge/KnowledgeBaseView';

function ActiveModuleView() {
  const { activeRoute } = useSentinel();

  switch (activeRoute) {
    case 'dashboard':
      return <DashboardOverview />;
    case 'alerts':
      return <AlertQueueView />;
    case 'analyzer':
      return <PhishingAnalyzerView />;
    case 'investigator':
      return <MultiAgentInvestigatorView />;
    case 'knowledge':
      return <KnowledgeBaseView />;
    case 'evaluation':
      return <EvaluationObservabilityView />;
    case 'security-lab':
      return (
        <ModuleShell
          moduleNumber="Module 4"
          title="AI Security Testing Lab"
          subtitle="Test the Multi-Agent Investigator and RAG assistant against 25+ OWASP LLM Top 10 payloads across Vulnerable and Hardened modes, scored by Gemini-as-judge."
          icon={ShieldAlert}
          inputs="OWASP LLM01/02/06/08 test suites and custom security payloads"
          outputs="Before/after pass rates, STRIDE threat model, findings register, and security assessment export"
          capabilities={[
            'Direct & indirect prompt injection, sensitive data disclosure, excessive agency, and unsafe output tests',
            'Vulnerable vs Hardened mode toggle enforcing delimiting, allowlists, validation, and output encoding',
            'Interactive data-flow trust boundary diagram and findings register',
          ]}
          nextStepLabel="Scheduled for Step 7 of the build plan."
        />
      );
    case 'how-it-works':
      return (
        <ModuleShell
          moduleNumber="Architecture"
          title="How SentinelAI Works"
          subtitle="End-to-end architecture overview showing how Alerts become Cases across the five interconnected SentinelAI modules and the companion /python implementation."
          icon={HelpCircle}
          inputs="Raw alerts, threat reports, OWASP test payloads, and analyst feedback"
          outputs="Auditable security cases, traces, benchmarks, and security posture reports"
          capabilities={[
            'Shared Case pipeline: Alert Queue -> Triage -> Multi-Agent Investigation -> Analyst Decision',
            'Read-only Tool Registry connecting Analyzer, Case DB, Simulated Intel, and RAG Knowledge Base',
            'Mirrored Python SDK package in /python with CLI, RAG, evaluation, and security test runner',
          ]}
          nextStepLabel="Scheduled for Step 9 (Final Polish) after all modules and /python are complete."
        />
      );
  }
}

function SentinelShell() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const { notification, dismissNotification } = useSentinel();

  return (
    <div className="min-h-screen flex bg-[#0B1120] text-slate-100">
      <Sidebar mobileOpen={mobileNavOpen} onCloseMobile={() => setMobileNavOpen(false)} />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar onOpenMobileNav={() => setMobileNavOpen(true)} />

        {notification && (
          <div
            role="status"
            className={`mx-4 sm:mx-6 mt-4 px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
              notification.type === 'error'
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                : 'bg-sky-500/10 border-sky-500/30 text-sky-200'
            }`}
          >
            <span>{notification.message}</span>
            <button
              type="button"
              onClick={dismissNotification}
              aria-label="Dismiss notification"
              className="p-1 hover:bg-slate-800 rounded"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          <ActiveModuleView />
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <SentinelProvider>
      <SentinelShell />
    </SentinelProvider>
  );
}
