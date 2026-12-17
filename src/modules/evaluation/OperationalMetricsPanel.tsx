import { useMemo, useState } from 'react';
import { AlertTriangle, RotateCcw, SlidersHorizontal } from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  FLASH_LITE_PRICING_SCENARIOS,
  FREE_TIER_SPEND_DISCLOSURE,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
} from '../../config/geminiModels';
import {
  buildSavedOperationalMetricsReport,
  DEFAULT_OPERATIONAL_PREVALENCES,
  formatPctWithCount,
  formatPrevalencePct,
} from './evalMetrics';

export function OperationalMetricsPanel() {
  const { pricingScenario } = useSentinel();
  const [customPctInput, setCustomPctInput] = useState<string>('2.5');
  const [customPrevalence, setCustomPrevalence] = useState<number | null>(null);
  const [prevalenceError, setPrevalenceError] = useState<string | null>(null);
  const [focusedPrevalence, setFocusedPrevalence] = useState<number | 'all'>('all');

  const activePrevalences = useMemo(() => {
    if (customPrevalence === null) {
      return [...DEFAULT_OPERATIONAL_PREVALENCES];
    }
    return [...DEFAULT_OPERATIONAL_PREVALENCES, customPrevalence];
  }, [customPrevalence]);

  const report = useMemo(
    () => buildSavedOperationalMetricsReport(activePrevalences),
    [activePrevalences],
  );

  const handleApplyCustomPrevalence = () => {
    const parsed = Number(customPctInput);
    if (!Number.isFinite(parsed) || parsed <= 0 || parsed >= 100) {
      setPrevalenceError('Enter a prevalence strictly between 0.01% and 99.99%.');
      return;
    }
    setPrevalenceError(null);
    const decimal = Number((parsed / 100).toFixed(4));
    setCustomPrevalence(decimal);
    setFocusedPrevalence(decimal);
  };

  const handleResetPrevalences = () => {
    setCustomPrevalence(null);
    setCustomPctInput('2.5');
    setPrevalenceError(null);
    setFocusedPrevalence('all');
  };

  const prevCfg = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;
  const verCfg = FLASH_LITE_PRICING_SCENARIOS.verified;

  return (
    <section
      data-testid="operational-metrics-section"
      className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Prevalence Configurator */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 pb-3 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Operational Metrics (Saved Per-Alert Outcomes · Matched Alert IDs)
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-sky-500/35 bg-sky-500/15 text-sky-300">
              {report.lowerBoundCostLabel}
            </span>
            <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
              Actual free-tier spend: $0
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Computed strictly from saved clean non-leaked outcomes on identical alert IDs for{' '}
            <span className="text-slate-200 font-medium">23 Context-Dependent</span> and{' '}
            <span className="text-slate-200 font-medium">28 Hard</span> separately.{' '}
            {report.suspiciousRuleNote}
          </p>
        </div>

        {/* Configurable Prevalence Controls */}
        <div className="flex flex-col gap-2 shrink-0 bg-[#0B1120] border border-slate-800 rounded-lg p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-300">
              <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              Assumed Prevalence:
            </span>
            <button
              type="button"
              data-testid="prevalence-filter-all"
              onClick={() => setFocusedPrevalence('all')}
              className={`px-2 py-1 text-[11px] rounded border transition-colors ${
                focusedPrevalence === 'all'
                  ? 'bg-sky-500/20 border-sky-500/40 text-sky-200 font-semibold'
                  : 'bg-[#111827] border-slate-700 text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({report.prevalences.map((p) => formatPrevalencePct(p)).join(' · ')})
            </button>
            {report.prevalences.map((p) => {
              const label = formatPrevalencePct(p);
              const isSelected = focusedPrevalence !== 'all' && Math.abs(focusedPrevalence - p) < 1e-6;
              return (
                <button
                  key={label}
                  type="button"
                  data-testid={`prevalence-filter-${label.replace('%', 'pct')}`}
                  onClick={() => setFocusedPrevalence(p)}
                  className={`px-2 py-1 text-[11px] font-mono rounded border transition-colors ${
                    isSelected
                      ? 'bg-sky-500/20 border-sky-500/40 text-sky-200 font-semibold'
                      : 'bg-[#111827] border-slate-700 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-800/80">
            <label
              htmlFor="custom-operational-prevalence"
              className="text-[11px] text-slate-400"
            >
              Custom prevalence (%):
            </label>
            <input
              id="custom-operational-prevalence"
              data-testid="custom-operational-prevalence-input"
              type="number"
              min={0.01}
              max={99.99}
              step={0.1}
              value={customPctInput}
              onChange={(e) => {
                setCustomPctInput(e.target.value);
                setPrevalenceError(null);
              }}
              className="w-20 bg-[#111827] border border-slate-700 rounded px-2 py-1 text-xs font-mono text-slate-100"
            />
            <button
              type="button"
              data-testid="apply-custom-prevalence-btn"
              onClick={handleApplyCustomPrevalence}
              className="px-2.5 py-1 text-[11px] font-medium rounded border border-sky-500/40 bg-sky-500/15 hover:bg-sky-500/25 text-sky-200 transition-colors"
            >
              Apply Custom %
            </button>
            {customPrevalence !== null && (
              <button
                type="button"
                data-testid="reset-custom-prevalence-btn"
                onClick={handleResetPrevalences}
                className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded border border-slate-700 bg-[#111827] hover:bg-slate-800 text-slate-300 transition-colors"
              >
                <RotateCcw className="w-3 h-3" aria-hidden="true" />
                <span>Reset</span>
              </button>
            )}
            {prevalenceError && (
              <span className="text-[11px] text-rose-300">{prevalenceError}</span>
            )}
          </div>
        </div>
      </div>

      {/* Mandatory Small-Sample / Wide-CI / Synthetic 50-50 Balance Warning */}
      <div
        role="note"
        data-testid="operational-metrics-warning"
        className="p-3.5 rounded-lg bg-amber-950/35 border border-amber-500/40 text-xs text-amber-200 flex items-start gap-2.5"
      >
        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-1">
          <div className="font-semibold text-amber-100">
            Methodological Warning — Small Samples, Wide Intervals &amp; Synthetic Near-50/50 Balance
          </div>
          <p className="text-amber-200/90 leading-relaxed">
            {report.warning} {report.suspiciousRuleNote} {FREE_TIER_SPEND_DISCLOSURE}
          </p>
        </div>
      </div>

      {/* Separate Cohorts: 23 Context-Dependent & 28 Hard */}
      <div className="space-y-6">
        {report.cohorts.map((cohort) => (
          <div
            key={cohort.cohortId}
            data-testid={`operational-cohort-${cohort.cohortId}`}
            className="border border-slate-800 rounded-xl bg-[#0B1120]/60 p-4 space-y-4"
          >
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
              <div>
                <h4 className="text-xs font-semibold text-slate-100">
                  {cohort.cohortLabel} — {cohort.actualPositiveCount} TP /{' '}
                  {cohort.actualNegativeCount} FP (
                  {(cohort.samplePositiveRate * 100).toFixed(1)}% synthetic positive balance)
                </h4>
                <p className="text-[11px] text-slate-400 mt-0.5">{cohort.description}</p>
              </div>
              <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-slate-700 bg-[#111827] text-slate-300 self-start lg:self-auto">
                {cohort.alertIdsMatchAcrossConfigs
                  ? `Exact ID match verified (n=${cohort.matchedAlertIdsCount})`
                  : `Matched n=${cohort.matchedAlertIdsCount}`}
              </span>
            </div>

            {(cohort.excludedNote || cohort.missingConfigNote) && (
              <div className="text-[11px] text-slate-300 bg-[#111827] border border-slate-800 rounded-lg px-3 py-2 space-y-0.5">
                {cohort.excludedNote && <div>Scope: {cohort.excludedNote}</div>}
                {cohort.missingConfigNote && (
                  <div className="text-amber-300/90">Coverage: {cohort.missingConfigNote}</div>
                )}
              </div>
            )}

            {/* Table 1: Sensitivity, Specificity, FPR, Cost/1k (both scenarios), Avg Latency */}
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-[11px] text-left">
                <thead className="bg-[#111827] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-2.5 py-2 font-medium">Configuration</th>
                    <th className="px-2.5 py-2 font-medium text-right whitespace-nowrap">TP / FP / TN / FN</th>
                    <th className="px-2.5 py-2 font-medium text-right whitespace-nowrap">Suspicious (Review)</th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Sensitivity [Wilson 95% CI]
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Specificity [Wilson 95% CI]
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right whitespace-nowrap">
                      FPR (fp/actual-)
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      <div>Cost / 1k Alerts (Dual Scenarios)</div>
                      <div className="text-[9px] font-normal text-slate-500">
                        {THINKING_TOKENS_LOWER_BOUND_LABEL}
                      </div>
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Avg Latency (Incl. / Excl.)
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                  {cohort.configs.map((cfg) => (
                    <tr key={cfg.configId} className="hover:bg-slate-900/50">
                      <td className="px-2.5 py-2 font-sans whitespace-nowrap">
                        <div className="font-medium text-slate-100">{cfg.label}</div>
                        <div className="text-[10px] font-mono text-slate-400">{cfg.model}</div>
                      </td>
                      <td className="px-2.5 py-2 text-right text-slate-200 whitespace-nowrap">
                        {cfg.tp}/{cfg.fp}/{cfg.tn}/{cfg.fn}
                      </td>
                      <td className="px-2.5 py-2 text-right text-slate-300 whitespace-nowrap">
                        <div>{cfg.suspiciousCount}</div>
                        <div className="text-[10px] text-slate-500">
                          {cfg.suspiciousTpCount} TP / {cfg.suspiciousFpCount} FP
                        </div>
                      </td>
                      <td className="px-2.5 py-2 text-right text-emerald-300 whitespace-nowrap">
                        <div>
                          {formatPctWithCount(cfg.tp, cfg.actualPositiveCount, cfg.sensitivity)}
                        </div>
                        <div className="text-[10px] text-emerald-400/80">
                          [{(cfg.sensitivityCi95.lower * 100).toFixed(1)}%,{' '}
                          {(cfg.sensitivityCi95.upper * 100).toFixed(1)}%]
                        </div>
                      </td>
                      <td className="px-2.5 py-2 text-right text-sky-300 whitespace-nowrap">
                        <div>
                          {formatPctWithCount(cfg.tn, cfg.actualNegativeCount, cfg.specificity)}
                        </div>
                        <div className="text-[10px] text-sky-400/80">
                          [{(cfg.specificityCi95.lower * 100).toFixed(1)}%,{' '}
                          {(cfg.specificityCi95.upper * 100).toFixed(1)}%]
                        </div>
                      </td>
                      <td
                        className={`px-2.5 py-2 text-right whitespace-nowrap ${
                          cfg.falsePositiveRate > 0.2
                            ? 'text-rose-300 font-semibold'
                            : cfg.falsePositiveRate === 0
                              ? 'text-emerald-300'
                              : 'text-amber-300'
                        }`}
                      >
                        {formatPctWithCount(
                          cfg.fp,
                          cfg.actualNegativeCount,
                          cfg.falsePositiveRate,
                        )}
                      </td>
                      <td className="px-2.5 py-2 text-right whitespace-nowrap">
                        <div
                          className={
                            pricingScenario === 'verified'
                              ? 'text-emerald-300 font-semibold'
                              : 'text-slate-300'
                          }
                        >
                          ${cfg.costPer1000AlertsVerifiedUsd.toFixed(2)}{' '}
                          <span className="text-[10px] font-sans text-slate-400">
                            ({verCfg.scenarioLabel})
                          </span>
                        </div>
                        <div
                          className={
                            pricingScenario === 'previous_assumption'
                              ? 'text-sky-300 font-semibold text-[10px]'
                              : 'text-slate-400 text-[10px]'
                          }
                        >
                          ${cfg.costPer1000AlertsPreviousUsd.toFixed(2)}{' '}
                          <span className="font-sans text-slate-500">({prevCfg.scenarioLabel})</span>
                        </div>
                      </td>
                      <td className="px-2.5 py-2 text-right text-slate-200 whitespace-nowrap">
                        <div>{cfg.avgLatencyMs.toLocaleString()}ms</div>
                        <div className="text-[10px] text-slate-400">
                          excl. {cfg.avgLatencyExclRetriesMs.toLocaleString()}ms
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Table 2: Prevalence Projections (1%, 5%, 10%, 50% + Custom) */}
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-[11px] text-left">
                <thead className="bg-[#111827] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-2.5 py-2 font-medium">Configuration</th>
                    <th className="px-2.5 py-2 font-medium text-right">Assumed Prevalence</th>
                    <th className="px-2.5 py-2 font-medium text-right">Expected Precision</th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Expected Missed Threats / 1,000
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Expected False Alarms / 1,000
                    </th>
                    <th className="px-2.5 py-2 font-medium text-right">
                      Expected Analyst-Review Load / 1,000 (&quot;Suspicious&quot; = review)
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                  {cohort.configs.flatMap((cfg) => {
                    const visibleProjections =
                      focusedPrevalence === 'all'
                        ? cfg.projections
                        : cfg.projections.filter(
                            (p) => Math.abs(p.prevalence - focusedPrevalence) < 1e-6,
                          );
                    return visibleProjections.map((proj) => (
                      <tr
                        key={`${cfg.configId}_prev_${proj.prevalencePctLabel}`}
                        className="hover:bg-slate-900/50"
                      >
                        <td className="px-2.5 py-1.5 font-sans text-slate-200">{cfg.label}</td>
                        <td className="px-2.5 py-1.5 text-right text-sky-300 font-semibold">
                          {proj.prevalencePctLabel}
                        </td>
                        <td className="px-2.5 py-1.5 text-right text-emerald-300 font-semibold">
                          {(proj.expectedPrecision * 100).toFixed(1)}%
                        </td>
                        <td
                          className={`px-2.5 py-1.5 text-right ${
                            proj.expectedMissedThreatsPer1000 === 0
                              ? 'text-emerald-300'
                              : 'text-amber-300'
                          }`}
                        >
                          {proj.expectedMissedThreatsPer1000.toFixed(1)}
                        </td>
                        <td
                          className={`px-2.5 py-1.5 text-right ${
                            proj.expectedFalseAlarmsPer1000 === 0
                              ? 'text-emerald-300'
                              : proj.expectedFalseAlarmsPer1000 > 200
                                ? 'text-rose-300 font-semibold'
                                : 'text-amber-300'
                          }`}
                        >
                          {proj.expectedFalseAlarmsPer1000.toFixed(1)}
                        </td>
                        <td className="px-2.5 py-1.5 text-right text-slate-100">
                          {proj.expectedReviewLoadPer1000.toFixed(1)}
                        </td>
                      </tr>
                    ));
                  })}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
