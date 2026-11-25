const burstWindowMs = 30_000;
export const signalWindowMs = 60_000;

// Inputs are unsuccessful attempts from one IP, newest first.
export function loginSignals(attempts, occurredAt) {
  const signals = [];
  if (attempts.filter(attempt => attempt.occurred_at >= occurredAt - burstWindowMs).length >= 10) {
    signals.push('failure_burst');
  }
  if (new Set(attempts.map(attempt => attempt.username)).size >= 5) {
    signals.push('account_rotation');
  }

  const recent = attempts.slice(0, 6);
  if (recent.length === 6) {
    const gaps = recent.slice(1).map((attempt, i) => recent[i].occurred_at - attempt.occurred_at);
    const mean = (recent[0].occurred_at - recent.at(-1).occurred_at) / gaps.length;
    if (mean >= 200 && gaps.every(gap => Math.abs(gap - mean) <= Math.max(25, mean * 0.1))) {
      signals.push('regular_cadence');
    }
  }
  return signals;
}
