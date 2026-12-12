import { useRef } from 'react';
import { Download, Menu, RotateCcw, Settings, Upload } from 'lucide-react';
import type { ModuleRoute } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';

const ROUTE_TITLES: Record<ModuleRoute, string> = {
  dashboard: 'SOC Overview',
  alerts: 'Alert Queue & Triage',
  analyzer: 'Phishing & Alert Analyzer',
  investigator: 'Multi-Agent Investigator',
  knowledge: 'Security Knowledge Base',
  evaluation: 'Evaluation & Observability',
  'security-lab': 'AI Security Testing Lab',
  'system-check': 'System Check & Readiness',
  'how-it-works': 'How SentinelAI Works',
};

export function TopBar({ onOpenMobileNav }: { onOpenMobileNav: () => void }) {
  const {
    activeRoute,
    workspace,
    setFreeTierMode,
    serverHealth,
    geminiProbeResult,
    setSettingsOpen,
    exportWorkspaceJson,
    importWorkspaceJson,
    resetWorkspace,
  } = useSentinel();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleImportClick = () => {
    fileInputRef.current?.click();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    importWorkspaceJson(text);
    e.target.value = '';
  };

  const isConfigured = Boolean(serverHealth?.geminiConfigured);
  const isVerifiedLive = Boolean(isConfigured && geminiProbeResult?.ok);
  const probeFailed = Boolean(geminiProbeResult && !geminiProbeResult.ok);

  const modeBadge = isVerifiedLive
    ? {
        dot: 'bg-emerald-400',
        cls: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300',
        shortLabel: 'Live Gemini',
        fullLabel: 'Live Gemini Mode',
      }
    : isConfigured && !probeFailed
      ? {
          dot: 'bg-sky-400',
          cls: 'bg-sky-500/10 border-sky-500/30 text-sky-300',
          shortLabel: 'Live Gemini',
          fullLabel: 'Live Gemini (Unprobed)',
        }
      : {
          dot: 'bg-amber-400',
          cls: 'bg-amber-500/10 border-amber-500/30 text-amber-300',
          shortLabel: 'Fallback',
          fullLabel: 'Deterministic / Fallback',
        };

  return (
    <header className="h-16 bg-[#0F172A] border-b border-slate-800 px-4 sm:px-6 flex items-center justify-between gap-3 shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
        >
          <Menu className="w-5 h-5" aria-hidden="true" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-400 hidden sm:inline whitespace-nowrap">SentinelAI</span>
          <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
            /
          </span>
          <h1 className="font-semibold text-slate-100 truncate">
            {ROUTE_TITLES[activeRoute]}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          role="switch"
          aria-checked={workspace.freeTierMode}
          onClick={() => setFreeTierMode(!workspace.freeTierMode)}
          title="Toggle Free-tier mode (caps eval alerts, repeats, concurrency, and adds pacing delay)"
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
            workspace.freeTierMode
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300 hover:brightness-110'
              : 'bg-slate-800/80 border-slate-700 text-slate-300 hover:bg-slate-800'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
              workspace.freeTierMode ? 'bg-emerald-400' : 'bg-slate-500'
            }`}
            aria-hidden="true"
          />
          <span className="hidden md:inline">
            Free-tier {workspace.freeTierMode ? 'ON' : 'OFF'}
          </span>
          <span className="md:hidden">Free {workspace.freeTierMode ? 'ON' : 'OFF'}</span>
        </button>

        <button
          type="button"
          onClick={() => setSettingsOpen(true)}
          title="Runtime mode status — open Settings & Gemini connection probe"
          className={`inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 hover:brightness-110 ${modeBadge.cls}`}
        >
          <span className={`w-2 h-2 rounded-full shrink-0 ${modeBadge.dot}`} aria-hidden="true" />
          <span className="sm:hidden">{modeBadge.shortLabel}</span>
          <span className="hidden sm:inline">{modeBadge.fullLabel}</span>
        </button>

        <button
          type="button"
          onClick={() => setSettingsOpen(true)}
          aria-label="Open Settings"
          title="Platform Settings & Test Gemini connection"
          className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Settings className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden md:inline">Settings</span>
        </button>

        <input
          ref={fileInputRef}
          type="file"
          accept="application/json,.json"
          onChange={handleFileChange}
          aria-label="Import workspace JSON file"
          className="hidden"
        />
        <button
          type="button"
          onClick={handleImportClick}
          aria-label="Import workspace JSON"
          title="Import workspace JSON"
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Upload className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden lg:inline">Import JSON</span>
        </button>
        <button
          type="button"
          onClick={exportWorkspaceJson}
          aria-label="Export workspace JSON"
          title="Export workspace JSON"
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden lg:inline">Export JSON</span>
        </button>
        <button
          type="button"
          onClick={resetWorkspace}
          aria-label="Reset in-memory workspace"
          title="Reset in-memory workspace"
          className="p-2 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg border border-transparent hover:border-slate-700 transition-colors shrink-0"
        >
          <RotateCcw className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
