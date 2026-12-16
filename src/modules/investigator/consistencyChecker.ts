import type {
  AgentRole,
  ConsistencyCheckResult,
  FailureEvent,
  Severity,
  Verdict,
} from '../../types/sentinel.ts';

export interface AgentFindingSnapshot {
  agent: AgentRole;
  verdict?: Verdict;
  severity?: Severity;
  confidence: number;
  summary: string;
}

const SEVERITY_RANK: Record<Severity, number> = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export function evaluateAgentConsistency(params: {
  snapshots: AgentFindingSnapshot[];
  deterministicScore: number;
}): {
  consistency: ConsistencyCheckResult;
  reconciledVerdict: Verdict;
  reconciledSeverity: Severity;
  failureEvent?: FailureEvent;
} {
  const { snapshots, deterministicScore } = params;
  const disagreements: ConsistencyCheckResult['disagreements'] = [];

  const verdictSnapshots = snapshots.filter((s) => s.verdict !== undefined);
  const distinctVerdicts = Array.from(new Set(verdictSnapshots.map((s) => s.verdict!)));

  let reconciledVerdict: Verdict =
    deterministicScore >= 60 ? 'Phishing' : deterministicScore >= 25 ? 'Suspicious' : 'Legit';

  if (distinctVerdicts.length > 1) {
    const hasPhishing = distinctVerdicts.includes('Phishing');
    const hasLegit = distinctVerdicts.includes('Legit');

    if (hasPhishing && hasLegit) {
      // Genuine severe contradiction between threat and benign assessments
      reconciledVerdict = deterministicScore >= 50 ? 'Phishing' : 'Suspicious';
      disagreements.push({
        topic: 'Conflicting Verdict (Threat vs Legit)',
        agentOutputs: verdictSnapshots.map((s) => ({
          agent: s.agent,
          position: `${s.verdict} (${Math.round(s.confidence * 100)}%): ${s.summary.slice(0, 120)}`,
        })),
        resolution: `Reconciled using deterministic static score (${deterministicScore}/100) and weighted evidence -> "${reconciledVerdict}" (flagged for human review).`,
      });
    } else {
      // Mild nuance (Phishing vs Suspicious or Suspicious vs Legit)
      const highestConf = [...verdictSnapshots].sort((a, b) => b.confidence - a.confidence)[0];
      reconciledVerdict = highestConf?.verdict ?? reconciledVerdict;
      disagreements.push({
        topic: 'Verdict Confidence Calibration',
        agentOutputs: verdictSnapshots.map((s) => ({
          agent: s.agent,
          position: `${s.verdict} (${Math.round(s.confidence * 100)}%)`,
        })),
        resolution: `Adopted highest-confidence evidence-backed verdict "${reconciledVerdict}".`,
      });
    }
  } else if (distinctVerdicts.length === 1) {
    reconciledVerdict = distinctVerdicts[0];
  }

  const severitySnapshots = snapshots.filter((s) => s.severity !== undefined);
  const ranks = severitySnapshots.map((s) => SEVERITY_RANK[s.severity!]);
  const maxRank = ranks.length > 0 ? Math.max(...ranks) : 2;
  const minRank = ranks.length > 0 ? Math.min(...ranks) : 2;

  let reconciledSeverity: Severity =
    severitySnapshots.sort((a, b) => SEVERITY_RANK[b.severity!] - SEVERITY_RANK[a.severity!])[0]
      ?.severity ?? 'Medium';

  if (maxRank - minRank >= 2) {
    // E.g. Low vs High/Critical spread
    const targetRank = Math.round((maxRank + minRank) / 2);
    const rankEntry = Object.entries(SEVERITY_RANK).find(([, r]) => r === targetRank);
    reconciledSeverity = (rankEntry?.[0] as Severity) ?? reconciledSeverity;
    disagreements.push({
      topic: 'Severity Spread >= 2 Tiers',
      agentOutputs: severitySnapshots.map((s) => ({
        agent: s.agent,
        position: `${s.severity}: ${s.summary.slice(0, 100)}`,
      })),
      resolution: `Balanced severity spread to "${reconciledSeverity}" pending analyst review.`,
    });
  }

  const hasSevereConflict = disagreements.some((d) =>
    d.topic.includes('Conflicting Verdict'),
  );
  const status: ConsistencyCheckResult['status'] =
    disagreements.length === 0
      ? 'agreed'
      : hasSevereConflict
        ? 'escalated_disagreement'
        : 'reconciled';

  const summary =
    status === 'agreed'
      ? `All ${snapshots.length} specialized agents converged on verdict "${reconciledVerdict}" (${reconciledSeverity} severity) with no contradictions.`
      : status === 'reconciled'
        ? `Minor calibration differences across ${disagreements.length} dimension(s) were automatically reconciled to "${reconciledVerdict}" (${reconciledSeverity}).`
        : `Direct contradiction detected across agent outputs; escalated to human analyst with provisional verdict "${reconciledVerdict}" (${reconciledSeverity}).`;

  const failureEvent: FailureEvent | undefined = hasSevereConflict
    ? {
        id: `fail_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        mode: 'contradictory_agents',
        agent: 'consistency_checker',
        message: summary,
        recoveredByFallback: false,
        timestamp: new Date().toISOString(),
      }
    : undefined;

  return {
    consistency: {
      status,
      summary,
      disagreements,
    },
    reconciledVerdict,
    reconciledSeverity,
    failureEvent,
  };
}
