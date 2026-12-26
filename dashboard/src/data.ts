// Mirrors the orchestrator's `investigate()` row shape (sentinel-orchestrate --json).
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

// Urgency as words, not colour — a Critical is Critical whether or not you can
// see the hue.
export function urgency(risk: number): string {
  if (risk >= 90) return "Critical";
  if (risk >= 70) return "Severe";
  if (risk >= 40) return "Elevated";
  return "Latent";
}

export function reachLabel(f: Finding): string {
  if (f.reachable === true) return "Reachable";
  if (f.reachable === false) return "Not reached";
  return "Unassessed";
}

// Bundled so the dashboard renders with zero backend; replace via the file input.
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
