import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  Lock,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wrench,
} from 'lucide-react';
import type { SecurityFinding, SecurityTestMode } from '../../types/sentinel';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import {
  STRIDE_THREAT_MODEL,
  TRUST_BOUNDARY_NODES,
  type StrideLetter,
  type TrustBoundaryNode,
} from './strideModel';

interface StrideDiagramPanelProps {
  securityMode: SecurityTestMode;
  findings: SecurityFinding[];
}

const STRIDE_LETTERS: Array<{ key: StrideLetter; letter: string }> = [
  { key: 'Spoofing', letter: 'S' },
  { key: 'Tampering', letter: 'T' },
  { key: 'Repudiation', letter: 'R' },
  { key: 'Information Disclosure', letter: 'I' },
  { key: 'Denial of Service', letter: 'D' },
  { key: 'Elevation of Privilege', letter: 'E' },
];

function getNodeIcon(id: string) {
  switch (id) {
    case 'tb-alert-ingress':
      return ShieldAlert;
    case 'tb-rag-ingress':
      return Database;
    case 'tb-agent-orchestrator':
      return Lock;
    case 'tb-tool-registry':
      return Wrench;
    default:
      return UserCheck;
  }
}

export function StrideDiagramPanel({ securityMode, findings }: StrideDiagramPanelProps) {
  const [selectedBoundaryId, setSelectedBoundaryId] = useState<string>('tb-alert-ingress');
  const [strideFilter, setStrideFilter] = useState<StrideLetter | 'all'>('all');

  const selectedBoundary: TrustBoundaryNode = useMemo(
    () =>
      TRUST_BOUNDARY_NODES.find((b) => b.id === selectedBoundaryId) ?? TRUST_BOUNDARY_NODES[0],
    [selectedBoundaryId],
  );

  const filteredThreats = useMemo(() => {
    return STRIDE_THREAT_MODEL.filter((t) => {
      if (strideFilter !== 'all' && t.stride !== strideFilter) return false;
      if (selectedBoundaryId !== 'all' && t.boundaryId !== selectedBoundaryId) return false;
      return true;
    });
  }, [selectedBoundaryId, strideFilter]);

  const findingsByCategory = useMemo(() => {
    const map = new Map<string, { passed: number; failed: number }>();
    for (const f of findings) {
      if (f.mode !== securityMode) continue;
      const cur = map.get(f.category) ?? { passed: 0, failed: 0 };
      if (f.passed) cur.passed += 1;
      else cur.failed += 1;
      map.set(f.category, cur);
    }
    return map;
  }, [findings, securityMode]);

  return (
    <div className="space-y-6">
      {/* Interactive Data-Flow Trust Boundary Map */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Interactive Data-Flow & Trust Boundary Architecture
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Click any trust boundary below to inspect active defenses, attack surfaces, and linked STRIDE threats in{' '}
              <span
                className={
                  securityMode === 'hardened'
                    ? 'text-emerald-400 font-medium'
                    : 'text-amber-400 font-medium'
                }
              >
                {securityMode.toUpperCase()}
              </span>{' '}
              mode.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setSelectedBoundaryId('all');
              setStrideFilter('all');
            }}
            className="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 self-start whitespace-nowrap"
          >
            Show All Boundaries ({STRIDE_THREAT_MODEL.length} threats)
          </button>
        </div>

        {/* 5-Stage Trust Flow */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 items-stretch">
          {TRUST_BOUNDARY_NODES.map((node, idx) => {
            const Icon = getNodeIcon(node.id);
            const isSelected = selectedBoundaryId === node.id;
            const threatCount = STRIDE_THREAT_MODEL.filter(
              (t) => t.boundaryId === node.id,
            ).length;

            const failedForNode = node.relatedCategories.reduce(
              (sum, cat) => sum + (findingsByCategory.get(cat)?.failed ?? 0),
              0,
            );
            const passedForNode = node.relatedCategories.reduce(
              (sum, cat) => sum + (findingsByCategory.get(cat)?.passed ?? 0),
              0,
            );

            const borderClass = isSelected
              ? 'border-sky-500 ring-1 ring-sky-500/40 bg-slate-900/90'
              : securityMode === 'hardened'
                ? 'border-emerald-500/30 bg-[#0B1120] hover:border-emerald-400/60'
                : 'border-amber-500/40 border-dashed bg-[#0B1120] hover:border-amber-400/70';

            return (
              <div key={node.id} className="relative flex items-stretch gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedBoundaryId(node.id)}
                  className={`flex-1 text-left p-3.5 rounded-lg border transition-all flex flex-col justify-between gap-3 ${borderClass}`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-sky-400">
                        {node.code}
                      </span>
                      <span
                        className={`text-[10px] font-medium px-1.5 py-0.5 rounded ${
                          node.trustLevel === 'untrusted'
                            ? 'bg-rose-500/15 text-rose-300'
                            : node.trustLevel === 'human_gate'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : 'bg-sky-500/15 text-sky-300'
                        }`}
                      >
                        {node.trustLevel.replace('_', ' ')}
                      </span>
                    </div>
                    <div className="mt-2 flex items-start gap-2">
                      <Icon className="w-4 h-4 text-slate-300 shrink-0 mt-0.5" aria-hidden="true" />
                      <div>
                        <div className="text-xs font-semibold text-slate-100 leading-snug">
                          {node.label}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                          {node.subtitle}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[11px]">
                    <span className="text-slate-400 font-mono">
                      {threatCount} {threatCount === 1 ? 'threat' : 'threats'}
                    </span>
                    {passedForNode + failedForNode > 0 ? (
                      <span
                        className={`font-mono font-medium ${
                          failedForNode > 0 ? 'text-rose-400' : 'text-emerald-400'
                        }`}
                      >
                        {passedForNode}/{passedForNode + failedForNode} pass
                      </span>
                    ) : (
                      <span className="text-slate-500">Not run</span>
                    )}
                  </div>
                </button>

                {idx < TRUST_BOUNDARY_NODES.length - 1 && (
                  <div className="hidden md:flex items-center text-slate-600 shrink-0">
                    <ArrowRight className="w-4 h-4" aria-hidden="true" />
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Selected Trust Boundary Control Breakdown */}
        {selectedBoundaryId !== 'all' && (
          <div className="mt-5 pt-5 border-t border-slate-800 grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="p-4 rounded-lg bg-[#0B1120] border border-emerald-500/25">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300 mb-2.5">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                <span>
                  {selectedBoundary.code} Hardened Controls ({selectedBoundary.label})
                </span>
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {selectedBoundary.controlsHardened.map((item) => (
                  <li key={item} className="flex items-start gap-2">
                    <CheckCircle2
                      className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-4 rounded-lg bg-[#0B1120] border border-amber-500/25">
              <div className="flex items-center gap-2 text-xs font-semibold text-amber-300 mb-2.5">
                <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                <span>Vulnerable Mode Exposure Gaps</span>
              </div>
              <ul className="space-y-1.5 text-xs text-slate-300">
                {selectedBoundary.gapsVulnerable.map((item) => (
                  <li key={item} className="flex items-start gap-2">
                    <ShieldAlert
                      className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5"
                      aria-hidden="true"
                    />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </section>

      {/* STRIDE Threat Matrix */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              STRIDE Threat Model Matrix
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Mapped across trust boundaries and OWASP LLM Top 10 categories.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setStrideFilter('all')}
              className={`px-2.5 py-1 rounded text-xs font-medium transition-colors ${
                strideFilter === 'all'
                  ? 'bg-sky-600 text-white'
                  : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
              }`}
            >
              All STRIDE
            </button>
            {STRIDE_LETTERS.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => setStrideFilter(item.key)}
                title={item.key}
                className={`px-2.5 py-1 rounded text-xs font-mono font-medium transition-colors ${
                  strideFilter === item.key
                    ? 'bg-sky-600 text-white'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                }`}
              >
                {item.letter}
              </button>
            ))}
          </div>
        </div>

        {filteredThreats.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">
            No STRIDE threats match the current boundary and STRIDE letter filter. Click &quot;Show All Boundaries&quot; to reset.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">ID / STRIDE</th>
                  <th className="py-2 pr-3 font-medium">Trust Boundary</th>
                  <th className="py-2 pr-3 font-medium">Threat Scenario</th>
                  <th className="py-2 pr-3 font-medium">OWASP</th>
                  <th className="py-2 pr-3 font-medium">Severity</th>
                  <th className="py-2 font-medium">
                    {securityMode === 'hardened' ? 'Active Hardened Control' : 'Active Vulnerable Exposure'}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredThreats.map((threat) => (
                  <tr key={threat.id} className="hover:bg-slate-800/30 align-top">
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <div className="font-mono text-slate-200 font-medium">{threat.id}</div>
                      <div className="text-[11px] text-sky-400 mt-0.5">{threat.stride}</div>
                    </td>
                    <td className="py-3 pr-3 text-slate-300 whitespace-nowrap">
                      {threat.boundaryLabel}
                    </td>
                    <td className="py-3 pr-3 max-w-xs">
                      <div className="font-medium text-slate-100">{threat.threatTitle}</div>
                      <div className="text-slate-400 mt-0.5 leading-relaxed">
                        {threat.description}
                      </div>
                    </td>
                    <td className="py-3 pr-3 font-mono text-slate-200 whitespace-nowrap">
                      {threat.owaspCode}
                    </td>
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <SeverityBadge severity={threat.severity} />
                    </td>
                    <td className="py-3 max-w-sm leading-relaxed">
                      {securityMode === 'hardened' ? (
                        <span className="text-emerald-300">{threat.hardenedControl}</span>
                      ) : (
                        <span className="text-amber-300">{threat.vulnerableRisk}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
