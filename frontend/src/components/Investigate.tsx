import { useEffect, useState } from "react";
import {
  makeStyles, tokens, shorthands,
  Card, CardHeader, Input, Button, Dropdown, Option, Combobox, Badge, Spinner,
  Text, Title3, Subtitle2, Body1, Caption1, MessageBar, MessageBarBody,
} from "@fluentui/react-components";
import { Search16Regular, Bookmark16Regular, Send16Regular, ArrowDownload16Regular } from "@fluentui/react-icons";
import { addNote, assist, AssistResult, Evidence, listNotes, loadConn, Note, searchEvidence } from "../api";

// Reporting handoff: export the case's notes and collected evidence as Markdown.
function exportCase(caseId: string, notes: Note[], results: Evidence[]) {
  const md = [
    `# Case: ${caseId}`, "",
    `## Notes (${notes.length})`,
    ...notes.map((n) => `- **${n.author}:** ${n.body}`),
    "", `## Evidence (${results.length})`,
    ...results.map((r) => `- ${KIND_WORD[r.kind] || r.kind}: \`${r.key}\` — ${r.source}`),
  ].join("\n");
  const url = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
  const a = document.createElement("a");
  a.href = url; a.download = `case-${caseId}.md`; a.click();
  URL.revokeObjectURL(url);
}

const KIND_WORD: Record<string, string> = {
  cve: "Vulnerability", library: "Component", package: "Component", process: "Process",
  memory_address: "Memory address", container: "Container", note: "Note",
};
const KIND_OPTIONS: [string, string][] = [
  ["", "Anything"], ["process", "Processes"], ["library", "Components"],
  ["cve", "Vulnerabilities"], ["memory_address", "Memory addresses"], ["container", "Containers"],
];

const useStyles = makeStyles({
  cols: { display: "grid", gridTemplateColumns: "minmax(0, 1.5fr) minmax(0, 1fr)", gap: tokens.spacingHorizontalL, alignItems: "start" },
  searchRow: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "end", flexWrap: "wrap" },
  grow: { flex: "1 1 180px", minWidth: 0 },
  evList: { ...shorthands.border("1px", "solid", tokens.colorNeutralStroke2), borderRadius: tokens.borderRadiusMedium, marginTop: tokens.spacingVerticalM, maxHeight: "260px", overflowY: "auto" },
  evRow: { display: "grid", gridTemplateColumns: "120px 1fr auto", gap: tokens.spacingHorizontalM, alignItems: "center", ...shorthands.padding(tokens.spacingVerticalS, tokens.spacingHorizontalM), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  key: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, fontVariantNumeric: "slashed-zero", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" },
  caseRow: { display: "flex", gap: tokens.spacingHorizontalS, alignItems: "end", marginTop: tokens.spacingVerticalL },
  notes: { listStyle: "none", margin: 0, padding: 0, marginTop: tokens.spacingVerticalM },
  note: { ...shorthands.padding(tokens.spacingVerticalS, "0"), ...shorthands.borderBottom("1px", "solid", tokens.colorNeutralStroke2) },
  dim: { color: tokens.colorNeutralForeground3 },
  answer: { marginTop: tokens.spacingVerticalM, ...shorthands.padding(tokens.spacingVerticalM, tokens.spacingHorizontalL), backgroundColor: tokens.colorNeutralBackground3, borderRadius: tokens.borderRadiusMedium, hangingPunctuation: "first last" },
});

export function Investigate() {
  const styles = useStyles();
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
    try { return JSON.parse(localStorage.getItem("sentinel.cases") || "[]"); } catch { return []; }
  });

  useEffect(() => { if (conn) listNotes(conn, caseId).then(setNotes).catch(() => {}); }, [conn, caseId]);

  if (!conn) {
    return (
      <Card style={{ maxWidth: 520 }}>
        <CardHeader header={<Title3>Investigation</Title3>} />
        <Body1 className={styles.dim}>Sign in on the Fleet screen to search evidence, keep case notes, and ask the assistant.</Body1>
      </Card>
    );
  }

  const run = <T,>(fn: Promise<T>, after: (v: T) => void) => { setError(null); fn.then(after).catch((e: Error) => setError(e.message)); };
  const doSearch = () => run(searchEvidence(conn, query, kind || undefined), setResults);
  function bookmarkCase() {
    if (bookmarks.includes(caseId)) return;
    const next = [...bookmarks, caseId]; setBookmarks(next); localStorage.setItem("sentinel.cases", JSON.stringify(next));
  }
  function ask() {
    if (!question.trim()) return;
    setThinking(true); setAnswer(null);
    assist(conn!, question.trim(), caseId).then(setAnswer).catch((e: Error) => setError(e.message)).finally(() => setThinking(false));
  }

  return (
    <div className={styles.cols}>
      <Card>
        <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: tokens.spacingHorizontalM, flexWrap: "wrap" }}>
          <Subtitle2>Evidence &amp; notes</Subtitle2>
          <Caption1 className={styles.dim}>Case <Text weight="semibold">{caseId}</Text> · {results.length} evidence · {notes.length} notes</Caption1>
        </div>
        {error && <MessageBar intent="error" style={{ marginTop: tokens.spacingVerticalS }}><MessageBarBody>{error}</MessageBarBody></MessageBar>}

        <div className={styles.searchRow} style={{ marginTop: tokens.spacingVerticalM }}>
          <Input className={styles.grow} contentBefore={<Search16Regular />} placeholder="Search processes, components, vulnerabilities…"
            value={query} onChange={(_, d) => setQuery(d.value)} onKeyDown={(e) => e.key === "Enter" && doSearch()} />
          <Dropdown value={KIND_OPTIONS.find(([v]) => v === kind)![1]} selectedOptions={[kind]} onOptionSelect={(_, d) => setKind(d.optionValue ?? "")} style={{ minWidth: 150 }}>
            {KIND_OPTIONS.map(([v, label]) => <Option key={v || "any"} value={v}>{label}</Option>)}
          </Dropdown>
          <Button appearance="primary" onClick={doSearch}>Search</Button>
        </div>

        <div className={styles.evList}>
          {results.length === 0
            ? <div style={{ padding: tokens.spacingVerticalL }}><Caption1 className={styles.dim}>No evidence yet - search above.</Caption1></div>
            : results.map((r) => (
                <div key={r.id} className={styles.evRow}>
                  <Badge appearance="tint" color="brand">{KIND_WORD[r.kind] || r.kind}</Badge>
                  <span className={styles.key} title={r.key}>{r.key}</span>
                  <Caption1 className={styles.dim}>{r.source}</Caption1>
                </div>
              ))}
        </div>

        <div className={styles.caseRow}>
          <div style={{ flex: "0 0 200px" }}>
            <Combobox freeform aria-label="Case" placeholder="Case name" value={caseId}
              onInput={(e) => setCaseId((e.target as HTMLInputElement).value)}
              onOptionSelect={(_, d) => d.optionValue && setCaseId(d.optionValue)}>
              {bookmarks.map((c) => <Option key={c} value={c}>{c}</Option>)}
            </Combobox>
          </div>
          <Button icon={<Bookmark16Regular />} disabled={bookmarks.includes(caseId)} onClick={bookmarkCase}>
            {bookmarks.includes(caseId) ? "Saved" : "Save case"}
          </Button>
          <Button icon={<ArrowDownload16Regular />} disabled={notes.length === 0 && results.length === 0}
            onClick={() => exportCase(caseId, notes, results)}>Export case</Button>
        </div>

        <Input style={{ marginTop: tokens.spacingVerticalM, width: "100%" }} placeholder="Add an investigation note…"
          value={noteBody} onChange={(_, d) => setNoteBody(d.value)}
          onKeyDown={(e) => e.key === "Enter" && noteBody.trim() && run(addNote(conn, caseId, noteBody.trim()), () => { setNoteBody(""); listNotes(conn, caseId).then(setNotes); })} />
        <ul className={styles.notes}>
          {notes.map((n) => <li key={n.id} className={styles.note}><Text weight="semibold">{n.author}:</Text> {n.body}</li>)}
        </ul>
      </Card>

      <Card>
        <CardHeader header={<Subtitle2>Investigation assistant</Subtitle2>}
          description={<Caption1 className={styles.dim}>Answers come only from this case's evidence, with citations - never guesses.</Caption1>} />
        <div style={{ display: "flex", gap: tokens.spacingHorizontalS, marginTop: tokens.spacingVerticalM }}>
          <Input style={{ flex: 1 }} placeholder="Ask about this case… e.g. Was pyyaml loaded?"
            value={question} onChange={(_, d) => setQuestion(d.value)} onKeyDown={(e) => e.key === "Enter" && ask()} />
          <Button appearance="primary" icon={thinking ? <Spinner size="tiny" /> : <Send16Regular />} onClick={ask} disabled={thinking}>
            {thinking ? "Thinking…" : "Ask"}
          </Button>
        </div>
        {answer && (
          <div className={styles.answer}>
            <Body1 style={{ whiteSpace: "pre-wrap" }}>{answer.answer}</Body1>
            {answer.cited.length > 0 && <Caption1 className={styles.dim} style={{ display: "block", marginTop: tokens.spacingVerticalS }}>Cited {answer.cited.length} evidence item(s).</Caption1>}
          </div>
        )}
      </Card>
    </div>
  );
}
