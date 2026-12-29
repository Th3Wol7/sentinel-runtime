// Only return a redacted projection. Never retain request or response values.
function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function category(name: string) {
  if (/token|auth|cookie|password|passwd|credential|secret|api.?key|session/i.test(name)) return "credential";
  if (/email|phone|address|birth|user.?id|account|ssn|first.?name|last.?name/i.test(name)) return "personal identifier";
  if (/latitude|longitude|location|^lat$|^lon$/i.test(name)) return "location";
  if (/card|payment|bank|iban/i.test(name)) return "payment";
  return null;
}

function requestSummary(entry: unknown) {
  if (!record(entry) || !record(entry.request)) return null;
  const req = entry.request;
  if (typeof req.url !== "string" || typeof req.method !== "string") return null;
  let url: URL;
  try { url = new URL(req.url); } catch { return null; }
  if (!["http:", "https:"].includes(url.protocol)) return null;
  const flags = new Set<string>();
  const inspect = (where: string, name: string) => {
    const hit = category(name);
    if (hit) flags.add(where + " · " + hit);
  };
  if (url.username || url.password) flags.add("URL · credential");
  url.searchParams.forEach((_, key) => inspect("Query", key));
  if (Array.isArray(req.headers)) for (const header of req.headers) {
    if (record(header) && typeof header.name === "string") inspect("Header", header.name);
  }
  if (Array.isArray(req.cookies) && req.cookies.length) flags.add("Cookie present");
  const size = typeof req.bodySize === "number" && Number.isSafeInteger(req.bodySize) && req.bodySize >= 0
    ? req.bodySize : null;
  const post = req.postData;
  let body = size === 0 ? "Empty body" : "Body unavailable";
  if (record(post)) {
    const type = typeof post.mimeType === "string" ? post.mimeType.split(";")[0].trim().toLowerCase() : "";
    const text = typeof post.text === "string" ? post.text : null;
    body = "Body unclassified";
    if (Array.isArray(post.params) && post.params.length) {
      body = "Form";
      for (const param of post.params) {
        if (!record(param)) continue;
        if (typeof param.name === "string") inspect("Form", param.name);
        if ("fileName" in param) flags.add("File upload field");
      }
    } else if (text !== null && text.length <= 262144) {
      if (type === "application/x-www-form-urlencoded") {
        body = "Form";
        new URLSearchParams(text).forEach((_, key) => inspect("Form", key));
      } else if (type === "application/json" || type.endsWith("+json")) {
        try {
          const stack: unknown[] = [JSON.parse(text)];
          body = "JSON";
          while (stack.length) {
            const value = stack.pop();
            if (record(value) || Array.isArray(value)) {
              for (const [key, item] of Object.entries(value)) {
                inspect("JSON", key);
                if (typeof item === "object" && item) stack.push(item);
              }
            }
          }
        } catch { body = "Unreadable JSON"; }
      }
    }
  }
  const method = /^(GET|PUT|PATCH|POST|DELETE|OPTIONS|HEAD|CONNECT|TRACE)$/.test(req.method) ? req.method : "Other";
  const received = record(entry.response) && typeof entry.response.status === "number"
    && entry.response.status >= 100 && entry.response.status <= 599;
  return { origin: url.origin, method, body, size, flags: [...flags], received };
}

export function summarizeHar(input: unknown) {
  if (!record(input) || !record(input.log) || !Array.isArray(input.log.entries) || input.log.entries.length > 10000)
    throw new Error("Select a HAR with up to 10,000 entries.");
  const rows = input.log.entries.map(requestSummary).filter(row => row !== null);
  return { rows, skipped: input.log.entries.length - rows.length };
}
