/**
 * Verdict, Severity Classification & Escalation (RevTab.pdf Section V.4 & V.5)
 *
 * - Severity tiers aligned with CVSS v3.1: Low (1), Medium (2), High (3), Critical (4)
 * - Running event severity = max(matched base severities), escalated by +1 tier (up to Critical)
 *   when signatures from >= 2 distinct categories match in the same connection.
 * - Alert deduplication: at most 1 alert per signature per connection, with repeat counter.
 * - Packet handling: in Prevention mode, if running severity >= dropThreshold -> Drop & block both directions.
 */

export const SEVERITY_RANK = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export const RANK_TO_SEVERITY = {
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Critical",
};

export const ATTACK_CATEGORIES = [
  "SQL injection",
  "Cross-site scripting (XSS)",
  "Directory traversal",
  "FTP brute-force",
  "Reconnaissance",
  "Shellcode / RCE",
  "Plaintext C2",
];

export function computeRunningSeverity(maxBaseRank, distinctCategoryCount) {
  if (maxBaseRank <= 0) return null;
  const escalatedRank =
    distinctCategoryCount >= 2 ? Math.min(4, maxBaseRank + 1) : maxBaseRank;
  return {
    rank: escalatedRank,
    severity: RANK_TO_SEVERITY[escalatedRank],
    escalated: distinctCategoryCount >= 2 && escalatedRank > maxBaseRank,
  };
}

export function meetsDropThreshold(runningSeverity, dropThreshold) {
  if (!runningSeverity) return false;
  return (SEVERITY_RANK[runningSeverity] || 0) >= (SEVERITY_RANK[dropThreshold] || 3);
}
