import { useEffect, useRef, useState } from 'react';
import {
  ChevronDown,
  Database,
  Download,
  FileText,
  Menu,
  Radio,
  RotateCcw,
  Settings,
  Upload,
} from 'lucide-react';
import type { ModuleRoute } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';
import { GEMINI_MODELS, isHighAccuracyModel } from '../../config/geminiModels';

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
    appMode,
    isDemoMode,
    liveModeAvailable,
    liveUnlocked,
    switchAppMode,
    exportPortfolioResults,
    workspace,
    serverHealth,
    healthError,
    geminiProbeResult,
    setSettingsOpen,
    exportWorkspaceJson,
    importWorkspaceJson,
    resetWorkspace,
  } = useSentinel();
  const activeModel = workspace.selectedModel || GEMINI_MODELS.generation;
  const highAccuracyActive = isHighAccuracyModel(activeModel);
  const serverDefaultModel = serverHealth?.models?.defaultGeneration ?? GEMINI_MODELS.generation;
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);

  useEffect(() => {
    if (!exportMenuOpen) return;
    const handleOutside = (event: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(event.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [exportMenuOpen]);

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

  const liveStatusBadge = healthError
    ? {
        dot: 'bg-rose-400',
        cls: 'bg-rose-500/10 border-rose-500/30 text-rose-300',
        shortLabel: 'Offline',
        fullLabel: 'Backend Unreachable',
      }
    : isVerifiedLive
      ? {
          dot: 'bg-emerald-400',
          cls: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300',
          shortLabel: 'Live Key OK',
          fullLabel: 'Live Gemini Ready',
        }
      : isConfigured && !probeFailed
        ? {
            dot: 'bg-emerald-400',
            cls: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300',
            shortLabel: 'Key Ready',
            fullLabel: 'Live Key Configured',
          }
        : {
            dot: 'bg-amber-400',
            cls: 'bg-amber-500/10 border-amber-500/30 text-amber-300',
            shortLabel: 'No Key',
            fullLabel: 'Key Missing (Deterministic)',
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
        {/* Demo Mode / Live Mode Switcher */}
        <div
          role="group"
          aria-label="Application Mode"
          className="inline-flex items-center rounded-lg bg-[#0B1120] p-0.5 border border-slate-700 shrink-0"
        >
          <button
            type="button"
            aria-pressed={appMode === 'demo'}
            onClick={() => switchAppMode('demo')}
            title="Demo mode (default): recorded eval_exports runs + illustrative workspace samples with zero API quota spend"
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
              isDemoMode
                ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Database className="w-3 h-3 shrink-0" aria-hidden="true" />
            <span>Demo mode</span>
          </button>
          <button
            type="button"
            aria-pressed={appMode === 'live'}
            aria-disabled={!liveModeAvailable}
            disabled={!liveModeAvailable}
            onClick={() => switchAppMode('live')}
            title={
              !liveModeAvailable
                ? 'Live mode disabled: SENTINEL_LIVE_PASSCODE is not configured on the server'
                : !liveUnlocked
                  ? 'Live mode locked — enter passcode in Settings to unlock'
                  : 'Live mode: runs requests against the server-side Gemini API (requires GEMINI_API_KEY)'
            }
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
              !liveModeAvailable
                ? 'text-slate-600 border border-transparent cursor-not-allowed'
                : !isDemoMode
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Radio className="w-3 h-3 shrink-0" aria-hidden="true" />
            <span>
              {!liveModeAvailable
                ? 'Live (Disabled)'
                : liveUnlocked
                  ? 'Live mode'
                  : 'Live (Locked)'}
            </span>
          </button>
        </div>

        {/* Active Generation Model Badge */}
        <button
          type="button"
          onClick={() => setSettingsOpen(true)}
          title={`Active generation model: ${activeModel}${highAccuracyActive ? ' (High-accuracy opt-in)' : ' (Default)'} · Server default: ${serverDefaultModel} · Embedding: ${GEMINI_MODELS.embedding}. Click to configure.`}
          className={`hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono transition-colors whitespace-nowrap shrink-0 hover:brightness-110 ${
            highAccuracyActive
              ? 'bg-purple-500/15 border-purple-500/40 text-purple-200'
              : 'bg-[#0B1120] border-slate-700 text-slate-200'
          }`}
        >
          <span className="text-slate-400 font-sans">Model:</span>
          <span className="font-semibold">{activeModel}</span>
          {highAccuracyActive && (
            <span className="px-1 py-0.2 rounded bg-purple-500/20 text-[10px] font-sans text-purple-200">
              High-accuracy
            </span>
          )}
        </button>

        {/* Status Indicator (Recorded Demo vs Live Key Status) */}
        <button
          type="button"
          onClick={() => setSettingsOpen(true)}
          title={
            isDemoMode
              ? 'Demo mode active — open Settings to configure or test Live mode'
              : 'Live mode status — open Settings & Gemini connection probe'
          }
          className={`hidden xl:inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 hover:brightness-110 ${
            isDemoMode
              ? 'bg-sky-500/10 border-sky-500/30 text-sky-300'
              : liveStatusBadge.cls
          }`}
        >
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              isDemoMode ? 'bg-sky-400' : liveStatusBadge.dot
            }`}
            aria-hidden="true"
          />
          <span>{isDemoMode ? 'Demo mode (0 quota)' : liveStatusBadge.fullLabel}</span>
        </button>

        {/* Export Results Dropdown (Markdown / JSON for README & portfolio) */}
        <div className="relative" ref={exportMenuRef}>
          <button
            type="button"
            onClick={() => setExportMenuOpen((prev) => !prev)}
            aria-haspopup="menu"
            aria-expanded={exportMenuOpen}
            title="Export latest Evaluation results, Research Notes, and Security Lab findings as Markdown or JSON"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <FileText className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export results</span>
            <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
          </button>

          {exportMenuOpen && (
            <div
              role="menu"
              aria-label="Export results options"
              className="absolute right-0 mt-1.5 w-60 rounded-lg bg-[#111827] border border-slate-700 shadow-xl py-1 z-40 text-xs"
            >
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  exportPortfolioResults('markdown');
                  setExportMenuOpen(false);
                }}
                className="w-full px-3 py-2 text-left text-slate-200 hover:bg-slate-800 flex items-center justify-between gap-2"
              >
                <span>Export results (.md)</span>
                <span className="font-mono text-[10px] text-sky-300">README</span>
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  exportPortfolioResults('json');
                  setExportMenuOpen(false);
                }}
                className="w-full px-3 py-2 text-left text-slate-200 hover:bg-slate-800 flex items-center justify-between gap-2"
              >
                <span>Export results (.json)</span>
                <span className="font-mono text-[10px] text-slate-400">JSON</span>
              </button>
              <div className="my-1 border-t border-slate-800" />
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  exportWorkspaceJson();
                  setExportMenuOpen(false);
                }}
                className="w-full px-3 py-2 text-left text-slate-300 hover:bg-slate-800 flex items-center gap-2"
              >
                <Download className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                <span>Export Full Workspace JSON</span>
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setExportMenuOpen(false);
                  handleImportClick();
                }}
                className="w-full px-3 py-2 text-left text-slate-300 hover:bg-slate-800 flex items-center gap-2"
              >
                <Upload className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                <span>Import Workspace JSON</span>
              </button>
            </div>
          )}
        </div>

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
          onClick={() => setSettingsOpen(true)}
          aria-label="Open Settings"
          title="Platform Settings & Test Gemini connection"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Settings className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden md:inline">Settings</span>
        </button>

        <button
          type="button"
          onClick={resetWorkspace}
          aria-label="Reset workspace"
          title={isDemoMode ? 'Restore default Demo workspace' : 'Reset in-memory live workspace'}
          className="p-1.5 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg border border-transparent hover:border-slate-700 transition-colors shrink-0"
        >
          <RotateCcw className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}
