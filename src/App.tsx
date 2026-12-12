import { useState } from 'react';
import { X } from 'lucide-react';
import { SentinelProvider, useSentinel } from './context/SentinelContext';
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
