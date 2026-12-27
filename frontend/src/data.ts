// One analysis result from the orchestrator. Field names stay in code; the UI
// renders plain English.
export type HostContext = {
  internet_exposed?: boolean;
  root?: boolean;
  privileged?: boolean;
  in_container?: boolean;
  container?: string; // container id/name when running in a container
  pod?: string; // kubernetes pod, if any
  host?: string; // node/host name
  criticality?: "critical" | "high" | "normal" | "low";
};

// What the memory-parser recovered from a capture (the raw SBOM).
export type Recovered = {
  python_top_level?: string[]; shared_objects?: string[]; distributions?: string[]; versions?: Record<string, string>;
} | null;

export type Finding = {
  distribution: string;
  version: string;
  cve: string;
  loaded: boolean;
  functions: string[];
  reachable: boolean | null;
  evidence: string[] | null;
  risk: number;
  // Risk factors (surfaced by the orchestrator so we can explain the score).
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  epss?: number; // 0..1 probability of exploitation in the wild
  kev?: boolean; // on CISA Known Exploited Vulnerabilities list
  fixed_version?: string | null;
  context?: HostContext;
  ecosystem?: string;
  maturity?: string;
};

export function urgency(risk: number): string {
  if (risk >= 90) return "Critical";
  if (risk >= 70) return "Severe";
  if (risk >= 40) return "Elevated";
  return "Low";
}

// Depth-of-hue level (never a second colour) - pairs with the urgency word.
export function urgencyLevel(risk: number): "critical" | "severe" | "elevated" | "low" {
  if (risk >= 90) return "critical";
  if (risk >= 70) return "severe";
  if (risk >= 40) return "elevated";
  return "low";
}

export function activityLabel(f: Finding): string {
  return f.loaded ? "Active in memory" : "Installed only";
}

export function reachLabel(f: Finding): string {
  if (f.reachable === true) return "Reachable";
  if (f.reachable === false) return "Not reached";
  return "Not assessed";
}

export function reachSentence(f: Finding): string {
  if (f.reachable === true) return "The affected code runs during normal operation of this service.";
  if (f.reachable === false) return "The component is loaded, but the affected code is never run.";
  return "Whether the affected code can run has not been assessed.";
}

export function severityWord(sev?: string): string {
  switch ((sev || "").toUpperCase()) {
    case "CRITICAL": return "Critical";
    case "HIGH": return "High";
    case "MEDIUM": return "Medium";
    case "LOW": return "Low";
    default: return "Unrated";
  }
}

// Turn the vulnerable symbol into a plain "affected area" (never a dotted path).
export function affectedArea(fn: string): string {
  const parts = fn.split(".");
  return parts[parts.length - 1] || fn;
}

export function componentOf(fn: string): string {
  return fn.split(".")[0] || fn;
}

export type RiskFactor = { label: string; points: number; hint: string };

const SEVERITY_BASE: Record<string, number> = { CRITICAL: 40, HIGH: 30, MEDIUM: 15, LOW: 5 };
const CRITICALITY: Record<string, number> = { critical: 20, high: 10, normal: 0, low: -10 };

// Reproduces backend vulns.risk_score so the UI can show every contribution and
// have it sum to the engine's score. Keep in step with that function.
export function riskFactors(f: Finding): RiskFactor[] {
  const out: RiskFactor[] = [];
  const base = SEVERITY_BASE[(f.severity || "MEDIUM").toUpperCase()] ?? 10;
  out.push({ label: `${severityWord(f.severity)} severity`, points: base, hint: "Baseline from the vulnerability's published severity." });
  out.push({
    label: f.loaded ? "Loaded into memory" : "Not loaded at runtime",
    points: f.loaded ? 30 : 0,
    hint: "A dependency actually resident in the process is real attack surface; one that is only installed is not.",
  });
  const epss = f.epss ?? 0;
  out.push({
    label: `Exploitation likelihood ${Math.round(epss * 100)}%`,
    points: Math.round(epss * 20 * 10) / 10,
    hint: "EPSS - the predicted probability this flaw is exploited in the wild within 30 days.",
  });
  if (f.kev) out.push({ label: "Known exploited (CISA KEV)", points: 10, hint: "Listed on CISA's Known Exploited Vulnerabilities catalog - seen used in real attacks." });
  if (f.reachable === true) out.push({ label: "Reachable from an entry point", points: 15, hint: "A call path exists (or was observed) from the service's surface to the vulnerable code." });
  else if (f.reachable === false) out.push({ label: "Not reachable", points: -25, hint: "Analyzed, with no path to the vulnerable code - the false positive this platform exists to remove." });
  const c = f.context || {};
  if (c.internet_exposed) out.push({ label: "Internet-exposed host", points: 15, hint: "The process listens on a public network interface." });
  if (c.root) out.push({ label: "Runs as root", points: 10, hint: "A compromise here yields superuser privileges." });
  if (c.privileged) out.push({ label: "Privileged container", points: 10, hint: "The container can affect the host." });
  const crit = CRITICALITY[c.criticality || ""];
  if (crit) out.push({ label: `Business criticality: ${c.criticality}`, points: crit, hint: "Operator-set importance of the affected asset." });
  return out;
}

export function computeRisk(f: Finding): number {
  const sum = riskFactors(f).reduce((a, b) => a + b.points, 0);
  return Math.min(100, Math.max(0, Math.round(sum * 10) / 10));
}

// Bundled sample so the application opens with data; replace via Open report.
// Risks are computed from the factors so the detail breakdown adds up exactly.
const withRisk = (f: Omit<Finding, "risk">): Finding => ({ ...f, risk: computeRisk({ ...f, risk: 0 }) });

// The sample service: an internet-facing, root, containerized workload on k8s.
export const SAMPLE_CONTEXT: HostContext = {
  internet_exposed: true, root: true, privileged: false, in_container: true,
  container: "payments-api-7f9c2a", pod: "payments-api-7f9c2a-k2m8l", host: "node-3", criticality: "critical",
};

export const SAMPLE: Finding[] = [
  withRisk({
    distribution: "pyyaml", version: "5.3", cve: "CVE-2020-14343", loaded: true,
    functions: ["yaml.load"], reachable: true, evidence: ["app.main:<module>", "app.main.run", "yaml.load"],
    severity: "CRITICAL", epss: 0.78, kev: true, fixed_version: "5.4", context: SAMPLE_CONTEXT,
  }),
  withRisk({
    distribution: "urllib3", version: "1.26.4", cve: "CVE-2023-43804", loaded: true,
    functions: ["urllib3.connectionpool.HTTPConnectionPool.urlopen"], reachable: true,
    evidence: ["app.client.fetch", "urllib3.connectionpool.HTTPConnectionPool.urlopen"],
    severity: "HIGH", epss: 0.44, kev: false, fixed_version: "2.0.6", context: { ...SAMPLE_CONTEXT, criticality: "high" },
  }),
  withRisk({
    distribution: "jinja2", version: "3.0.0", cve: "CVE-2024-22195", loaded: true,
    functions: ["jinja2.Template"], reachable: false, evidence: null,
    severity: "MEDIUM", epss: 0.08, kev: false, fixed_version: "3.1.3", context: { ...SAMPLE_CONTEXT, criticality: "high" },
  }),
  withRisk({
    distribution: "requests", version: "2.25.0", cve: "CVE-2023-32681", loaded: false,
    functions: ["requests.sessions.Session.rebuild_proxies"], reachable: null, evidence: null,
    severity: "MEDIUM", epss: 0.21, kev: false, fixed_version: "2.31.0", context: { ...SAMPLE_CONTEXT, criticality: "normal" },
  }),
];
