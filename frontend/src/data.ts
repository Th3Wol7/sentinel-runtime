// One analysis result. (Field names stay in code; none are shown in the UI.)
export type Finding = {
  distribution: string;
  version: string;
  cve: string;
  loaded: boolean;
  functions: string[];
  reachable: boolean | null;
  evidence: string[] | null;
  risk: number;
};

// Everything below renders plain English — no code, identifiers, or jargon.
export function urgency(risk: number): string {
  if (risk >= 90) return "Critical";
  if (risk >= 70) return "Severe";
  if (risk >= 40) return "Elevated";
  return "Low";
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

// Turn the vulnerable symbol into a plain "affected area" (never a dotted path).
export function affectedArea(fn: string): string {
  const parts = fn.split(".");
  return parts[parts.length - 1] || fn;
}

export function componentOf(fn: string): string {
  return fn.split(".")[0] || fn;
}

// Bundled sample so the application opens with data; replace via Open report.
export const SAMPLE: Finding[] = [
  {
    distribution: "pyyaml",
    version: "5.3",
    cve: "CVE-2020-14343",
    loaded: true,
    functions: ["yaml.load"],
    reachable: true,
    evidence: ["app.main:<module>", "app.main.run", "yaml.load"],
    risk: 100,
  },
  {
    distribution: "urllib3",
    version: "1.26.4",
    cve: "CVE-2023-43804",
    loaded: true,
    functions: ["urllib3.connectionpool.HTTPConnectionPool.urlopen"],
    reachable: true,
    evidence: ["app.client.fetch", "urllib3.connectionpool.HTTPConnectionPool.urlopen"],
    risk: 79,
  },
  {
    distribution: "jinja2",
    version: "3.0.0",
    cve: "CVE-2024-22195",
    loaded: true,
    functions: ["jinja2.Template"],
    reachable: false,
    evidence: null,
    risk: 40,
  },
  {
    distribution: "requests",
    version: "2.25.0",
    cve: "CVE-2023-32681",
    loaded: false,
    functions: ["requests.sessions.Session.rebuild_proxies"],
    reachable: null,
    evidence: null,
    risk: 35,
  },
];
