import { AlertOctagon, AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import type { Severity } from '../../types/sentinel';

const SEVERITY_STYLES: Record<
  Severity,
  { text: string; bg: string; border: string; bar: string; Icon: typeof Info }
> = {
  Low: {
    text: 'text-emerald-400',
    bg: 'bg-emerald-500/10',
    border: 'border-emerald-500/25',
    bar: 'bg-emerald-500',
    Icon: Info,
  },
  Medium: {
    text: 'text-amber-400',
    bg: 'bg-amber-500/10',
    border: 'border-amber-500/25',
    bar: 'bg-amber-500',
    Icon: AlertTriangle,
  },
  High: {
    text: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/25',
    bar: 'bg-orange-500',
    Icon: ShieldAlert,
  },
  Critical: {
    text: 'text-rose-400',
    bg: 'bg-rose-500/10',
    border: 'border-rose-500/25',
    bar: 'bg-rose-500',
    Icon: AlertOctagon,
  },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLES[severity];
  const Icon = style.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap shrink-0 ${style.text} ${style.bg} ${style.border}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}

export function getSeverityBarClass(severity: Severity): string {
  return SEVERITY_STYLES[severity].bar;
}
