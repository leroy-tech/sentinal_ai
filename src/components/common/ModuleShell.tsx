import type { LucideIcon } from 'lucide-react';
import { ArrowRight } from 'lucide-react';
import type { ModuleRoute } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';

interface ModuleShellProps {
  moduleNumber: string;
  title: string;
  subtitle: string;
  icon: LucideIcon;
  capabilities: string[];
  inputs: string;
  outputs: string;
  nextStepLabel?: string;
}

export function ModuleShell({
  moduleNumber,
  title,
  subtitle,
  icon: Icon,
  capabilities,
  inputs,
  outputs,
  nextStepLabel,
}: ModuleShellProps) {
  const { setActiveRoute } = useSentinel();

  const navigateBack = (route: ModuleRoute) => setActiveRoute(route);

  return (
    <div className="space-y-6">
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
          <div className="flex items-start gap-4">
            <div className="p-2.5 rounded-lg bg-sky-500/10 border border-sky-500/20 text-sky-400 shrink-0">
              <Icon className="w-6 h-6" aria-hidden="true" />
            </div>
            <div>
              <div className="text-xs font-medium text-sky-400">
                {moduleNumber} · Scheduled Build Module
              </div>
              <h2 className="text-xl font-semibold text-slate-100 mt-1">{title}</h2>
              <p className="text-sm text-slate-400 mt-1.5 max-w-2xl leading-relaxed">
                {subtitle}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => navigateBack('dashboard')}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start"
          >
            <span>Return to Overview</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-6 pt-6 border-t border-slate-800">
          <div>
            <h3 className="text-xs font-semibold text-slate-300 tracking-wide">
              Shared Case Pipeline Integration
            </h3>
            <dl className="mt-3 space-y-2.5 text-sm">
              <div className="flex items-start gap-2">
                <dt className="text-slate-400 shrink-0 w-16">Inputs:</dt>
                <dd className="text-slate-200">{inputs}</dd>
              </div>
              <div className="flex items-start gap-2">
                <dt className="text-slate-400 shrink-0 w-16">Outputs:</dt>
                <dd className="text-slate-200">{outputs}</dd>
              </div>
            </dl>
          </div>

          <div>
            <h3 className="text-xs font-semibold text-slate-300 tracking-wide">
              Planned Capabilities
            </h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-300">
              {capabilities.map((cap) => (
                <li key={cap} className="flex items-start gap-2">
                  <span className="text-sky-400 mt-1 text-xs" aria-hidden="true">
                    •
                  </span>
                  <span>{cap}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        {nextStepLabel && (
          <div className="mt-6 pt-4 border-t border-slate-800/80 text-xs text-slate-400">
            {nextStepLabel}
          </div>
        )}
      </section>
    </div>
  );
}
