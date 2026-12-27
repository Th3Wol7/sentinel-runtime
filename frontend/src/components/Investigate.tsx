import { useEffect, useState } from "react";
import { addNote, assist, AssistResult, Evidence, listNotes, loadConn, Note, searchEvidence } from "../api";

const KIND_WORD: Record<string, string> = {
  cve: "Vulnerability",
  library: "Component",
  package: "Component",
  process: "Process",
  memory_address: "Memory address",
  container: "Container",
  note: "Note",
};

export function Investigate() {
  const conn = loadConn();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [results, setResults] = useState<Evidence[]>([]);
  const [caseId, setCaseId] = useState("default");
  const [notes, setNotes] = useState<Note[]>([]);
  const [noteBody, setNoteBody] = useState("");
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<AssistResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [thinking, setThinking] = useState(false);
  const [bookmarks, setBookmarks] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem("sentinel.cases") || "[]");
    } catch {
      return [];
    }
  });

  function bookmarkCase() {
    if (bookmarks.includes(caseId)) return;
    const next = [...bookmarks, caseId];
    setBookmarks(next);
    localStorage.setItem("sentinel.cases", JSON.stringify(next));
  }

  useEffect(() => {
    if (conn) listNotes(conn, caseId).then(setNotes).catch(() => {});
  }, [conn, caseId]);

  if (!conn) {
    return (
      <section className="groupbox" aria-label="Investigation">
        <div className="gb-head">Investigation</div>
        <div className="gb-body">
          <p className="gb-note small">Sign in on the Fleet tab to search evidence and open a case.</p>
        </div>
      </section>
    );
  }

  const run = <T,>(fn: Promise<T>, after: (v: T) => void) => {
    setError(null);
    fn.then(after).catch((e: Error) => setError(e.message));
  };

  function ask() {
    if (!question.trim()) return;
    setThinking(true);
    setAnswer(null);
    assist(conn!, question.trim(), caseId)
      .then(setAnswer)
      .catch((e: Error) => setError(e.message))
      .finally(() => setThinking(false));
  }

  return (
    <>
      <section className="groupbox" aria-label="Evidence and notes">
        <div className="gb-head">Evidence &amp; Notes</div>
        <div className="gb-body">
          {error && <p className="err small">{error}</p>}
          <div className="search-row">
            <input
              className="input"
              placeholder="Search processes, components, vulnerabilities…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && run(searchEvidence(conn, query, kind || undefined), setResults)}
            />
            <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">Anything</option>
              <option value="process">Processes</option>
              <option value="library">Components</option>
              <option value="cve">Vulnerabilities</option>
              <option value="memory_address">Memory addresses</option>
              <option value="container">Containers</option>
            </select>
            <button className="btn btn-sm" onClick={() => run(searchEvidence(conn, query, kind || undefined), setResults)}>
              Search
            </button>
          </div>

          <div className="ev-list">
            {results.length === 0 ? (
              <p className="gb-note small">No evidence yet — search above.</p>
            ) : (
              results.map((r) => (
                <div key={r.id} className="ev-row">
                  <span className="ev-kind small">{KIND_WORD[r.kind] || r.kind}</span>
                  <span className="ev-key">{r.key}</span>
                  <span className="ev-src small">{r.source}</span>
                </div>
              ))
            )}
          </div>

          <div className="case-row">
            <label className="small">Case</label>
            <input
              className="input case-input"
              list="sentinel-cases"
              value={caseId}
              onChange={(e) => setCaseId(e.target.value)}
            />
            <datalist id="sentinel-cases">
              {bookmarks.map((c) => (
                <option key={c} value={c} />
              ))}
            </datalist>
            <button
              className="btn btn-sm"
              disabled={bookmarks.includes(caseId)}
              onClick={bookmarkCase}
            >
              {bookmarks.includes(caseId) ? "Saved" : "Save case"}
            </button>
          </div>
          <div className="note-add">
            <input
              className="input"
              placeholder="Add an investigation note…"
              value={noteBody}
              onChange={(e) => setNoteBody(e.target.value)}
              onKeyDown={(e) =>
                e.key === "Enter" &&
                noteBody.trim() &&
                run(addNote(conn, caseId, noteBody.trim()), () => {
                  setNoteBody("");
                  listNotes(conn, caseId).then(setNotes);
                })
              }
            />
          </div>
          <ul className="notes">
            {notes.map((n) => (
              <li key={n.id}>
                <strong>{n.author}:</strong> {n.body}
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="groupbox" aria-label="Assistant">
        <div className="gb-head">Investigation Assistant</div>
        <div className="gb-body">
          <p className="gb-note small">
            Answers come only from the case evidence, with citations — not guesses.
          </p>
          <div className="note-add">
            <input
              className="input"
              placeholder="Ask about this case… e.g. Why is this critical?"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && ask()}
            />
            <button className="btn btn-sm" onClick={ask} disabled={thinking}>
              {thinking ? "Thinking…" : "Ask"}
            </button>
          </div>
          {answer && (
            <div className="assist-answer">
              <p>{answer.answer}</p>
              {answer.cited.length > 0 && (
                <p className="small assist-cites">Cited {answer.cited.length} evidence item(s).</p>
              )}
            </div>
          )}
        </div>
      </section>
    </>
  );
}
