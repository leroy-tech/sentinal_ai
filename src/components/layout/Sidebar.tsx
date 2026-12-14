import {
  Activity,
  BookOpen,
  Bot,
  CheckSquare,
  FileSearch,
  HelpCircle,
  Inbox,
  LayoutDashboard,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { ModuleRoute } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';

interface NavItem {
  id: ModuleRoute;
  label: string;
  section: 'core' | 'platform';
  icon: typeof LayoutDashboard;
  countKey?: 'alerts' | 'cases' | 'docs' | 'traces';
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'SOC Overview', section: 'core', icon: LayoutDashboard },
  { id: 'alerts', label: 'Alert Queue', section: 'core', icon: Inbox, countKey: 'alerts' },
  { id: 'analyzer', label: 'Phishing & Analyzer', section: 'core', icon: FileSearch },
  { id: 'investigator', label: 'Agent Investigator', section: 'core', icon: Bot, countKey: 'cases' },
  { id: 'knowledge', label: 'Knowledge Base', section: 'core', icon: BookOpen, countKey: 'docs' },
  { id: 'evaluation', label: 'Eval & Traces', section: 'platform', icon: Activity, countKey: 'traces' },
  { id: 'security-lab', label: 'AI Security Lab', section: 'platform', icon: ShieldAlert },
  { id: 'system-check', label: 'System Check', section: 'platform', icon: CheckSquare },
  { id: 'how-it-works', label: 'How It Works', section: 'platform', icon: HelpCircle },
];

interface SidebarProps {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({ mobileOpen, onCloseMobile }: SidebarProps) {
  const { activeRoute, setActiveRoute, workspace, serverHealth, isDemoMode, healthError } =
    useSentinel();

  const getCount = (key?: NavItem['countKey']): number | null => {
    if (!key) return null;
    if (key === 'alerts') return workspace.alerts.length;
    if (key === 'cases') return workspace.cases.length;
    if (key === 'docs') return workspace.knowledgeDocs.length;
    if (key === 'traces') return workspace.traces.length;
    return null;
  };

  const handleSelect = (route: ModuleRoute) => {
    setActiveRoute(route);
    onCloseMobile();
  };

  const renderGroup = (section: 'core' | 'platform', heading: string) => {
    const items = NAV_ITEMS.filter((item) => item.section === section);
    return (
      <div className="space-y-1">
        <div className="px-3 pb-1.5 text-xs font-medium text-slate-400">{heading}</div>
        {items.map((item) => {
          const Icon = item.icon;
          const isActive = activeRoute === item.id;
          const count = getCount(item.countKey);
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleSelect(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 ${
                isActive
                  ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                  : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100 border border-transparent'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <Icon
                  className={`w-4 h-4 shrink-0 ${isActive ? 'text-sky-400' : 'text-slate-400'}`}
                  aria-hidden="true"
                />
                <span className="truncate">{item.label}</span>
              </span>
              {count !== null && (
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#0F172A] border-r border-slate-800 w-64">
      <div className="flex items-center justify-between px-4 h-16 border-b border-slate-800 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400 shrink-0">
            <ShieldCheck className="w-4 h-4" aria-hidden="true" />
          </div>
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            SentinelAI
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <nav aria-label="Primary SOC Navigation" className="flex-1 overflow-y-auto px-3 py-5 space-y-6">
        {renderGroup('core', 'Operations')}
        {renderGroup('platform', 'Assurance & Architecture')}
      </nav>

      <div className="p-4 border-t border-slate-800 space-y-2 text-xs text-slate-400 shrink-0">
        <div className="flex items-center justify-between">
          <span>Reasoning Model</span>
          <span className="font-mono text-slate-200 truncate max-w-[120px]">
            {workspace.selectedModel}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span>Security Posture</span>
          <span
            className={`font-medium ${
              workspace.securityMode === 'hardened' ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {workspace.securityMode === 'hardened' ? 'Hardened' : 'Vulnerable'}
          </span>
        </div>
        <div className="flex items-center justify-between">
          <span>Runtime Mode</span>
          <span
            className={
              isDemoMode
                ? 'text-sky-400'
                : healthError
                  ? 'text-rose-400'
                  : serverHealth?.geminiConfigured
                    ? 'text-emerald-400'
                    : 'text-amber-400'
            }
          >
            {isDemoMode
              ? 'Demo (Recorded)'
              : healthError
                ? 'Backend Offline'
                : serverHealth
                  ? serverHealth.geminiConfigured
                    ? 'Live Gemini'
                    : 'Key Missing'
                  : 'Checking'}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0 h-screen sticky top-0">{sidebarContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/75"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full">{sidebarContent}</aside>
        </div>
      )}
    </>
  );
}
