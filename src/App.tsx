import { useState } from 'react';
import { Lock, ShieldAlert, X } from 'lucide-react';
import { SentinelProvider, useSentinel } from './context/SentinelContext';
import { LIVE_MODE_PRIVACY_NOTICE } from './config/geminiModels';
import { Sidebar } from './components/layout/Sidebar';
import { TopBar } from './components/layout/TopBar';
import { SettingsModal } from './components/layout/SettingsModal';
import { DashboardOverview } from './components/dashboard/DashboardOverview';
import { HowItWorksView } from './components/architecture/HowItWorksView';
import { AlertQueueView } from './modules/alerts/AlertQueueView';
import { PhishingAnalyzerView } from './modules/analyzer/PhishingAnalyzerView';
import { MultiAgentInvestigatorView } from './modules/investigator/MultiAgentInvestigatorView';
import { EvaluationObservabilityView } from './modules/evaluation/EvaluationObservabilityView';
import { KnowledgeBaseView } from './modules/knowledge/KnowledgeBaseView';
import { SecurityLabView } from './modules/security/SecurityLabView';
import { SystemCheckView } from './modules/systemcheck/SystemCheckView';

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
      return <SecurityLabView />;
    case 'system-check':
      return <SystemCheckView />;
    case 'how-it-works':
      return <HowItWorksView />;
  }
}

function SentinelShell() {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const { notification, dismissNotification, isDemoMode, healthError } = useSentinel();

  return (
    <div className="min-h-screen flex bg-[#0B1120] text-slate-100">
      <Sidebar mobileOpen={mobileNavOpen} onCloseMobile={() => setMobileNavOpen(false)} />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar onOpenMobileNav={() => setMobileNavOpen(true)} />

        {/* Persistent Educational & Human-in-the-Loop Disclaimer Banner */}
        <div
          role="note"
          aria-label="Prototype disclaimer"
          className="bg-amber-500/10 border-b border-amber-500/25 px-4 sm:px-6 py-2 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2"
        >
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0" aria-hidden="true" />
            <span>
              Educational prototype. Synthetic data and simulated threat intelligence. A human
              analyst must verify all results.
            </span>
          </div>
          {isDemoMode ? (
            <span className="px-2 py-0.5 rounded border border-sky-500/35 bg-sky-500/15 text-sky-300 font-medium whitespace-nowrap">
              Recorded demo data · 0 API quota used
            </span>
          ) : healthError ? (
            <span className="px-2 py-0.5 rounded border border-rose-500/35 bg-rose-500/15 text-rose-300 font-medium whitespace-nowrap">
              {healthError}
            </span>
          ) : null}
        </div>

        {/* Live-Mode Privacy Notice (displayed whenever Live mode is active) */}
        {!isDemoMode && (
          <div
            role="note"
            aria-label="Live mode data privacy notice"
            className="bg-sky-950/60 border-b border-sky-500/30 px-4 sm:px-6 py-2 text-xs text-sky-100 flex items-center gap-2"
          >
            <Lock className="w-3.5 h-3.5 text-sky-400 shrink-0" aria-hidden="true" />
            <span>{LIVE_MODE_PRIVACY_NOTICE}</span>
          </div>
        )}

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

      <SettingsModal />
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
