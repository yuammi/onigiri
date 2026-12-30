import { useMemo, useState } from "react";
import { FileUp, ArrowRight, CheckCircle2, AlertCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button, Input, Textarea } from "@/components/ui";
import { fieldStyles } from "@/components/ui/fieldStyles";
import { pickOpenFile } from "@/lib/platform";
import {
  api,
  type EngineKind,
  type ProfileListItem,
  type ProxyNode,
} from "@/lib/api";
import { fields, mapHeaders, preview } from "./mapping";
import { useWork } from "./context";

export function Migration({
  profiles,
  proxies,
  ready,
}: {
  profiles: ProfileListItem[];
  proxies: ProxyNode[];
  ready: boolean;
}) {
  const { t } = useTranslation();
  const work = useWork()!;
  const [text, setText] = useState("");
  const [data, setData] = useState<string[][]>([]);
  const [map, setMap] = useState(() => mapHeaders([]));
  const [engine, setEngine] = useState<EngineKind>("camoufox");
  const [source, setSource] = useState("CSV");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [page, setPage] = useState(0);
  const [issues, setIssues] = useState(false);
  const [excluded, setExcluded] = useState(new Set<number>());
  const rows = useMemo(
    () =>
      preview(
        data,
        map,
        source,
        engine,
        profiles.map((p) => p.name),
        proxies,
      ),
    [data, map, source, engine, profiles, proxies],
  );
  const good = rows.filter((r) => !r.reason && !excluded.has(r.line));
  const problems = rows.filter((r) => r.reason);
  const visible = issues ? problems : rows;
  const read = async (file: boolean) => {
    setBusy(true);
    setError("");
    try {
      const path = file
        ? await pickOpenFile({
            filters: [
              {
                name: "CSV · Excel · JSON",
                extensions: ["csv", "tsv", "txt", "xlsx", "json"],
              },
            ],
          })
        : null;
      if (file && !path) return;
      const res = await api.readMigrationSheet(path, file ? "" : text);
      if (res.status === "error") throw res.error;
      const grid = res.data;
      if (grid.length < 2) throw "invalid_table";
      const headers = grid[0];
      setMap(mapHeaders(headers));
      setSource(
        headers.includes("user_id")
          ? "AdsPower"
          : headers.includes("serialNumber")
            ? "BitBrowser"
            : (path?.split(/[\\/]/).pop() ?? "CSV"),
      );
      setData(grid);
      setPage(0);
      setExcluded(new Set());
      setIssues(false);
      setText("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  if (!data.length)
    return (
      <div className="work-stack">
        <div className="work-intro">
          <FileUp size={26} />
          <h3>{t("work.file")}</h3>
          <p>CSV · TSV · XLSX · JSON</p>
          <Button
            variant="primary"
            loading={busy}
            onClick={() => void read(true)}
          >
            {t("work.browse")}
          </Button>
        </div>
        <label>
          {t("work.paste")}
          <Textarea
            rows={5}
            value={text}
            placeholder={t("work.sample")}
            onChange={(e) => setText(e.target.value)}
          />
        </label>
        <p>{t("work.privacy")}</p>
        {error && (
          <p role="alert">
            {t("work." + error, { defaultValue: t("work.invalid_table") })}
          </p>
        )}
        <Button
          disabled={busy || !text.trim()}
          onClick={() => void read(false)}
        >
          {t("work.preview")} <ArrowRight size={15} />
        </Button>
      </div>
    );
  return (
    <div className="work-stack">
      <div className="work-row">
        <strong>{t("work.review")}</strong>
        <Button variant="ghost" size="sm" onClick={() => setData([])}>
          {t("work.changeFile")}
        </Button>
      </div>
      <div className="work-grid">
        <label>
          {t("work.source")}
          <Input value={source} onChange={(e) => setSource(e.target.value)} />
        </label>
        <label>
          {t("work.engine")}
          <select
            className={fieldStyles()}
            value={engine}
            onChange={(e) => setEngine(e.target.value as EngineKind)}
          >
            <option value="camoufox">Camoucat</option>
            <option value="chromium">Chromium</option>
          </select>
        </label>
      </div>
      <details open={map.name < 0 || undefined}>
        <summary>{t("work.columns")}</summary>
        <div className="work-grid">
          {fields.map((key) => (
            <label key={key}>
              {t("work." + key)}
              <select
                className={fieldStyles()}
                value={map[key]}
                onChange={(e) => {
                  setMap({ ...map, [key]: Number(e.target.value) });
                  setExcluded(new Set());
                  setPage(0);
                }}
              >
                <option value={-1}>—</option>
                {data[0].map(
                  (h, i) =>
                    h && (
                      <option key={i} value={i}>
                        {h}
                      </option>
                    ),
                )}
              </select>
            </label>
          ))}
        </div>
      </details>
      <p>{t("work.direct", { n: good.filter((x) => !x.row.proxy).length })}</p>
      <div className="work-row">
        <b>{t("work.ready", { n: good.length })}</b>
        <button
          aria-pressed={issues}
          onClick={() => {
            setIssues(!issues);
            setPage(0);
          }}
        >
          {issues ? t("work.all") : t("work.issues", { n: problems.length })}
        </button>
      </div>
      <div className="work-list">
        {visible
          .slice(page * 30, page * 30 + 30)
          .map(({ row, line, reason }) => (
            <label key={line} className="work-row">
              <small>{line}</small>
              <span className="grow">
                {row.name || "—"}
                <small className="block">
                  {reason
                    ? t("work." + reason)
                    : [row.group, ...row.tags].join(" · ")}
                </small>
              </span>
              {reason ? (
                <AlertCircle size={15} />
              ) : (
                <input
                  type="checkbox"
                  checked={!excluded.has(line)}
                  onChange={() => {
                    const next = new Set(excluded);
                    if (!next.delete(line)) next.add(line);
                    setExcluded(next);
                  }}
                />
              )}
            </label>
          ))}
      </div>
      {visible.length > 30 && (
        <div className="work-row">
          <Button disabled={!page} onClick={() => setPage(page - 1)}>
            ←
          </Button>
          {page + 1} / {Math.ceil(visible.length / 30)}
          <Button
            disabled={(page + 1) * 30 >= visible.length}
            onClick={() => setPage(page + 1)}
          >
            →
          </Button>
        </div>
      )}
      {!ready && <p role="alert">{t("work.waitData")}</p>}
      <Button
        variant="primary"
        disabled={!ready || !good.length || !source.trim()}
        onClick={() => {
          work.submit(
            good.map((r) => ({ kind: "import", row: r.row })),
            good.map((r) => r.line + " · " + r.row.name),
          );
          setData([]);
        }}
      >
        <CheckCircle2 size={15} />
        {t("work.importCount", { n: good.length })}
      </Button>
    </div>
  );
}
