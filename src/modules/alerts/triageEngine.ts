import type { SecurityAlert, Severity, TriageDisposition } from '../../types/sentinel.ts';
import { riskScoreToSeverity, scoreRisk } from '../analyzer/deterministicAnalyzer.ts';

export interface RuleTriageDecision {
  alertId: string;
  ruleScore: number;
  severity: Severity;
  disposition: TriageDisposition;
  needsLlmCheck: boolean;
  reason: string;
}

export function evaluateAlertTriageRule(alert: SecurityAlert): RuleTriageDecision {
  const analysis = scoreRisk(alert.rawContent);
  let score = analysis.riskScore;
  const reasons: string[] = analysis.signals.slice(0, 3).map((s) => s.label);

  // Additional deterministic non-email context signals
  const lower = alert.rawContent.toLowerCase();
  if (alert.type === 'login_anomaly') {
    if (/impossible travel|mfa fatigue|legacy imap|unknown hosting vps/i.test(lower)) {
      score = Math.min(100, score + 45);
      reasons.push('Impossible travel / MFA fatigue anomaly');
    } else if (/hardware fido2|managed mdm|corporate vpn egress/i.test(lower)) {
      score = Math.max(0, score - 15);
      reasons.push('Managed device with hardware MFA on corporate VPN');
    }
  } else if (alert.type === 'data_exfiltration') {
    if (/off-hours|curl\/|external transfer outside approved/i.test(lower)) {
      score = Math.min(100, score + 45);
      reasons.push('Unapproved off-hours external archive transfer');
    } else if (/approved aws s3|change ticket|scheduled/i.test(lower)) {
      score = Math.max(0, score - 20);
      reasons.push('Scheduled transfer to approved backup bucket with change ticket');
    }
  } else if (alert.type === 'malware_detection') {
    if (/powershell.*-enc|-encodedcommand|c2 ip/i.test(lower)) {
      score = Math.min(100, score + 35);
      reasons.push('Encoded command execution / C2 indicator');
    }
  } else if (alert.type === 'url_click') {
    const hasCriticalUrlSignal = analysis.signals.some(
      (s) => s.category === 'domain_lookalike' || s.category === 'ip_url',
    );
    if (hasCriticalUrlSignal || /blocked\/flagged credential|xn--/i.test(lower)) {
      score = Math.min(100, score + 25);
      reasons.push('User clicked flagged lookalike/credential URL');
    }
  }

  // Clear deterministic auto-close vs escalate vs full investigation vs ambiguous LLM check
  let disposition: TriageDisposition;
  let needsLlmCheck = false;

  if (score >= 60) {
    disposition = 'full_investigation';
  } else if (score <= 12 && analysis.emailAuth.spf !== 'fail' && analysis.emailAuth.dmarc !== 'fail') {
    disposition = 'auto_closed';
  } else {
    // Ambiguous mid-range alerts (13..59) wait in 'escalated' for lightweight LLM or analyst review — never silently auto-closed
    needsLlmCheck = true;
    disposition = 'escalated';
  }

  const reasonText =
    reasons.length > 0
      ? `Rule score ${score}/100: ${reasons.join('; ')}`
      : `Rule score ${score}/100: No suspicious static indicators`;

  return {
    alertId: alert.id,
    ruleScore: score,
    severity: riskScoreToSeverity(score),
    disposition,
    needsLlmCheck,
    reason: reasonText,
  };
}

export function applyRuleTriageBatch(alerts: SecurityAlert[]): {
  updatedAlerts: SecurityAlert[];
  ambiguousAlertIds: string[];
} {
  const ambiguousAlertIds: string[] = [];
  const updatedAlerts = alerts.map((alert) => {
    const decision = evaluateAlertTriageRule(alert);
    if (decision.needsLlmCheck) {
      ambiguousAlertIds.push(alert.id);
    }
    return {
      ...alert,
      severity: decision.severity,
      triageRuleScore: decision.ruleScore,
      triageDisposition: decision.disposition,
      triageReason: decision.reason,
      triageSource: 'rules' as const,
    };
  });

  return { updatedAlerts, ambiguousAlertIds };
}
