import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { listen } from "@tauri-apps/api/event";
import { ArrowUp, Square, MessageCircle, Copy, ArrowDown } from "lucide-react";
import { Button, Input, Textarea } from "@/components/ui";
import { api, type Receipt, type ProfileListItem, type Turn } from "@/lib/api";
import { writeClipboardText } from "@/lib/platform";
import { useWork } from "./context";

type Props = { jobs: Receipt[]; profiles: ProfileListItem[] };
export function Assistant({ jobs, profiles }: Props) {
  const { t } = useTranslation();
  const work = useWork()!;
  const [remote, setRemote] = useState(false);
  const [endpoint, setEndpoint] = useState(
    "https://api.openai.com/v1/chat/completions",
  );
  const [model, setModel] = useState("");
  const [key, setKey] = useState("");
  const [question, setQuestion] = useState("");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [answer, setAnswer] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [attach, setAttach] = useState(false);
  const [atBottom, setAtBottom] = useState(true);
  const [prefix, setPrefix] = useState("");
  const [ids, setIds] = useState<string[]>([]);
  const active = useRef("");
  const pane = useRef<HTMLDivElement>(null);
  const [renameOpen, setRenameOpen] = useState(false);
  const selectedIds = new Set(ids);
  const selected = profiles.filter((p) => selectedIds.has(p.id));
  const summary = t("work.summary", {
    n: profiles.length,
    running: profiles.filter((p) => p.runtime_status === "running").length,
    failed: jobs.reduce((n, j) => n + j.failures.length, 0),
  });
  useEffect(() => {
    if (atBottom && pane.current)
      pane.current.scrollTop = pane.current.scrollHeight;
  }, [turns, answer, busy, atBottom]);
  useEffect(
    () => () => {
      if (active.current) void api.cancelWork(active.current);
      active.current = "";
    },
    [],
  );
  function reset() {
    setTurns([]);
    setAnswer("");
    setError("");
    setAttach(false);
  }
  async function send() {
    if (busy || !question.trim()) return;
    const id = crypto.randomUUID();
    const input = question.trim() + (attach ? "\n" + summary : "");
    const messages = [...turns, { role: "user", content: input }].slice(-15);
    setAtBottom(true);
    setTurns(messages);
    setQuestion("");
    setBusy(true);
    setAnswer("");
    setError("");
    active.current = id;
    let stop: (() => void) | undefined;
    let reply = "",
      frame = 0;
    try {
      stop = await listen<string>("assistant-" + id, (e) => {
        if (active.current !== id) return;
        reply += e.payload;
        if (!frame)
          frame = requestAnimationFrame(() => {
            setAnswer(reply);
            frame = 0;
          });
      });
      if (active.current !== id) return;
      const result = await api.assistantChat({
        id,
        endpoint,
        key,
        model,
        turns: messages,
      });
      if (result.status === "error") throw result.error;
    } catch (e) {
      if (active.current === id) {
        setError(t("work." + String(e), { defaultValue: t("work.network") }));
        if (!reply) setTurns(turns);
        setQuestion(question);
      }
    } finally {
      stop?.();
      cancelAnimationFrame(frame);
      if (active.current === id) {
        if (reply)
          setTurns([...messages, { role: "assistant", content: reply }]);
        setBusy(false);
        active.current = "";
        setAnswer("");
      }
    }
  }
  return (
    <div className="work-chat">
      <div className="work-row">
        <Button
          size="sm"
          disabled={busy}
          onClick={() => {
            reset();
            setKey("");
            setQuestion("");
            setRemote(!remote);
          }}
        >
          {t(remote ? "work.local" : "work.connect")}
        </Button>
        {remote && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={reset}>
            {t("work.clear")}
          </Button>
        )}
      </div>
      {!remote ? (
        <div className="work-stack overflow-y-auto">
          <div className="work-intro">
            <MessageCircle size={26} />
            <h3>{t("work.local")}</h3>
            <p>{summary}</p>
          </div>
          <p>{t("work.localHint")}</p>
          <details>
            <summary>{t("work.explain")}</summary>
            {jobs
              .find((j) => j.failures.length)
              ?.failures.slice(0, 10)
              .map(([i, c]) => (
                <p key={i}>
                  {i + 1} ·{" "}
                  {t("work." + c, {
                    defaultValue: t("errors." + c, { defaultValue: c }),
                  })}
                </p>
              )) ?? <p>{t("work.noFailures")}</p>}
          </details>
          <details onToggle={(e) => setRenameOpen(e.currentTarget.open)}>
            <summary>{t("work.rename")}</summary>
            <Input
              placeholder={t("work.prefix")}
              value={prefix}
              onChange={(e) => setPrefix(e.target.value)}
              maxLength={32}
            />
            <div className="work-list">
              {renameOpen &&
                profiles.map((p) => (
                  <label className="work-row" key={p.id}>
                    <input
                      type="checkbox"
                      checked={selectedIds.has(p.id)}
                      onChange={() =>
                        setIds((prev) =>
                          prev.includes(p.id)
                            ? prev.filter((id) => id !== p.id)
                            : [...prev, p.id],
                        )
                      }
                    />
                    <span className="grow">{p.name}</span>
                    {prefix && selectedIds.has(p.id) && (
                      <strong>
                        → {prefix}
                        {p.name}
                      </strong>
                    )}
                  </label>
                ))}
            </div>
            <Button
              variant="primary"
              disabled={!selected.length || !prefix.trim()}
              onClick={() => {
                work.submit(
                  selected.map((p) => ({
                    kind: "edit",
                    id: p.id,
                    revision: p.revision,
                    patch: { name: prefix + p.name },
                  })),
                  selected.map((p) => p.name),
                );
                setIds([]);
                setPrefix("");
              }}
            >
              {t("work.approve", { n: selected.length })}
            </Button>
          </details>
        </div>
      ) : (
        <>
          <details className="work-config" open={!turns.length || undefined}>
            <summary>{model || t("work.provider")}</summary>
            <fieldset disabled={busy} className="work-stack">
              <label>
                {t("work.endpointLabel")}
                <Input
                  value={endpoint}
                  onChange={(e) => {
                    setEndpoint(e.target.value);
                    setKey("");
                    reset();
                  }}
                />
              </label>
              <div className="work-grid">
                <label>
                  {t("work.model")}
                  <Input
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                  />
                </label>
                <label>
                  API Key
                  <Input
                    value={key}
                    type="password"
                    autoComplete="off"
                    onChange={(e) => setKey(e.target.value)}
                  />
                </label>
              </div>
              <p>{t("work.aiPrivacy")}</p>
            </fieldset>
          </details>
          <div
            className="work-messages"
            ref={pane}
            onScroll={(e) => {
              const d = e.currentTarget;
              setAtBottom(d.scrollHeight - d.scrollTop - d.clientHeight < 52);
            }}
          >
            {turns.map((turn, i) => (
              <div key={i} className={"work-message " + turn.role}>
                {turn.content}
              </div>
            ))}
            {busy && (
              <div className="work-message" aria-live="polite">
                {answer || t("work.thinking")}
                <span className="work-caret" />
              </div>
            )}
            {error && <p role="alert">{error}</p>}
          </div>
          {!atBottom && (
            <Button size="sm" onClick={() => setAtBottom(true)}>
              <ArrowDown size={13} />
              {t("work.latest")}
            </Button>
          )}
          <div className="work-row">
            <label>
              <input
                type="checkbox"
                checked={attach}
                onChange={(e) => setAttach(e.target.checked)}
              />{" "}
              {attach ? summary : t("work.attach")}
            </label>
            {turns.at(-1)?.role === "assistant" && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() =>
                  void writeClipboardText(turns.at(-1)!.content).then((ok) => {
                    if (!ok) setError(t("work.copyError"));
                  })
                }
              >
                <Copy size={13} />
                {t("work.copy")}
              </Button>
            )}
          </div>
          <div className="work-compose">
            <Textarea
              disabled={busy}
              placeholder={t("work.ask")}
              maxLength={5000}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => {
                if (
                  !e.nativeEvent.isComposing &&
                  e.key === "Enter" &&
                  !e.shiftKey
                ) {
                  e.preventDefault();
                  if (model && endpoint) void send();
                }
              }}
            />
            <Button
              variant="primary"
              size="icon"
              aria-label={t(busy ? "work.stop" : "work.send")}
              disabled={
                !busy && (!model.trim() || !endpoint || !question.trim())
              }
              onClick={() => {
                if (busy) {
                  void api.cancelWork(active.current);
                } else void send();
              }}
            >
              {busy ? <Square size={14} /> : <ArrowUp size={15} />}
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
