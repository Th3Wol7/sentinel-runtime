// Matches backend/timeline Event: ts (epoch seconds), kind, host, subject, detail.
export type TimelineEvent = { ts: number; kind: string; host: string; subject: string; detail?: string };

// Plain-language label per event kind, and whether it is inherently suspicious.
export const EVENT_LABEL: Record<string, string> = {
  process_created: "Process started",
  process_terminated: "Process ended",
  library_loaded: "Library loaded",
  module_injected: "Module injected",
  file_opened: "File opened",
  network_connection: "Network connection",
  user_login: "User signed in",
  privilege_escalation: "Privilege escalation",
};

// Events worth flagging in a forensic review.
export const SUSPICIOUS = new Set(["module_injected", "privilege_escalation"]);

export function eventLabel(kind: string): string {
  return EVENT_LABEL[kind] || kind.replace(/_/g, " ");
}

export function formatTime(ts: number): string {
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

// A plausible incident, ordered. Replace via "Load events".
const base = Math.floor(Date.now() / 1000) - 3600;
export const SAMPLE_EVENTS: TimelineEvent[] = [
  { ts: base + 0, kind: "user_login", host: "web-1", subject: "deploy", detail: "role=operator" },
  { ts: base + 45, kind: "process_created", host: "web-1", subject: "20:gunicorn", detail: "ppid=1" },
  { ts: base + 60, kind: "library_loaded", host: "web-1", subject: "20:gunicorn", detail: "/usr/lib/python3.11/site-packages/yaml/__init__.py" },
  { ts: base + 410, kind: "network_connection", host: "web-1", subject: "20:gunicorn", detail: "tcp 203.0.113.9:443 (outbound)" },
  { ts: base + 505, kind: "file_opened", host: "web-1", subject: "20:gunicorn", detail: "/tmp/payload.bin" },
  { ts: base + 520, kind: "module_injected", host: "web-1", subject: "20:gunicorn", detail: "mapped at 0x7f3c00401000 from /tmp/evil.so (deleted)" },
  { ts: base + 540, kind: "process_created", host: "web-1", subject: "61:sh", detail: "ppid=20" },
  { ts: base + 555, kind: "privilege_escalation", host: "web-1", subject: "61:sh", detail: "euid 1000 -> 0" },
  { ts: base + 900, kind: "process_terminated", host: "web-1", subject: "61:sh", detail: "exit" },
];
