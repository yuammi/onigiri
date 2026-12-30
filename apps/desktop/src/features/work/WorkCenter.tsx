import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  ListChecks,
  Archive,
  FileInput,
  MessageCircle,
  CheckCircle2,
  CircleAlert,
  Clock3,
} from "lucide-react";
import {
  Button,
  Sheet,
  SheetHeader,
  SheetContent,
  SheetTitle,
  SheetDescription,
} from "@/components/ui";
import { api, type WorkItem, type Receipt } from "@/lib/api";
import { queryKeys } from "@/lib/queryKeys";
import { WorkContext, useWork, type Section } from "./context";
import { Migration } from "./Migration";
import { Snapshot } from "./Snapshot";
import { Assistant } from "./Assistant";
import "./work.css";

const tabs = {
  jobs: ListChecks,
  migration: FileInput,
  snapshot: Archive,
  chat: MessageCircle,
};
const Progress = createContext<Receipt | undefined>(undefined);
const running = (r: Receipt) => r.phase === "running" || r.phase === "waiting";
const historyKey = ["workspaceHistory"];
type Plan = { items: WorkItem[]; labels: string[] };
export function WorkButtons() {
  const work = useWork();
  const active = useContext(Progress);
  const { t } = useTranslation();
  if (!work) return null;
  return (
    <div className="flex items-center gap-1">
      <button
        className="work-launch"
        title={t("work.jobs")}
        aria-label={t("work.jobs")}
        onClick={() => work.open("jobs")}
      >
        <ListChecks size={14} />
        <span>
          {active ? active.done + " / " + active.total : t("work.tasks")}
        </span>
      </button>
      <button
        className="work-launch"
        title={t("work.chat")}
        aria-label={t("work.chat")}
        onClick={() => work.open("chat")}
      >
        <MessageCircle size={14} />
        <span>{t("work.ai")}</span>
      </button>
    </div>
  );
}
export function WorkCenter({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const [section, open] = useState<Section>("jobs");
  const [shown, show] = useState(false);
  const [pending, setPending] = useState(0);
  const [error, setError] = useState("");
  const cache = useQueryClient();
  const plans = useRef(new Map<string, Plan>());
  const inspect = shown && (section === "chat" || section === "migration");
  const profiles = useQuery({
    queryKey: queryKeys.profilesAll,
    queryFn: () => api.listProfiles(),
    enabled: inspect,
  });
  const proxies = useQuery({
    queryKey: queryKeys.proxies,
    queryFn: () => api.listProxies(),
    enabled: shown && section === "migration",
  });
  const history = useQuery({
    queryKey: historyKey,
    queryFn: async () => {
      const result = await api.workHistory();
      if (result.status === "error") throw Error(result.error);
      return result.data;
    },
    enabled: shown || pending > 0,
    refetchInterval: (q) =>
      pending || q.state.data?.some(running) ? 500 : false,
    retry: false,
  });
  const jobs = history.data ?? [];
  const go = useCallback((s: Section) => {
    open(s);
    show(true);
  }, []);
  const submit = useCallback(
    (items: WorkItem[], labels: string[]) => {
      if (!items.length) return;
      const id = crypto.randomUUID();
      if (plans.current.size >= 25)
        plans.current.delete(plans.current.keys().next().value!);
      const safe = items[0].kind !== "backup" && items[0].kind !== "restore";
      plans.current.set(id, { items: safe ? items : [], labels });
      setError("");
      setPending((n) => n + 1);
      go("jobs");
      void api
        .runWork(id, items)
        .then((res) => {
          if (res.status === "error") setError(res.error);
          else {
            cache.setQueryData<Receipt[]>(historyKey, (old) =>
              [res.data, ...(old ?? []).filter((r) => r.id !== id)]
                .sort((a, b) => b.created - a.created)
                .slice(0, 50),
            );
            if (!res.data.failures.length && res.data.phase === "finished")
              plans.current.set(id, { labels, items: [] });
          }
        })
        .catch(() => setError("worker"))
        .finally(() => {
          setPending((n) => n - 1);
          for (const queryKey of [
            historyKey,
            queryKeys.profilesAll,
            queryKeys.bootstrap,
            queryKeys.groups,
            queryKeys.tags,
            queryKeys.proxies,
            queryKeys.proxyUsageAll,
            queryKeys.runningProfileIds,
            ["profileDetail"],
          ])
            void cache.invalidateQueries({ queryKey });
        });
    },
    [cache, go],
  );
  const controller = useMemo(() => ({ open: go, submit }), [go, submit]);
  const active = jobs.find((r) => r.phase === "running") ?? jobs.find(running);
  return (
    <WorkContext.Provider value={controller}>
      <Progress.Provider value={active}>{children}</Progress.Provider>
      <Sheet open={shown} onOpenChange={show}>
        <SheetContent className="work-panel" closeLabel={t("common.close")}>
          <SheetHeader>
            <SheetTitle>{t("work." + section)}</SheetTitle>
            <SheetDescription className="sr-only">
              {t("work.title")}
            </SheetDescription>
          </SheetHeader>
          <nav className="work-tabs" aria-label={t("work.title")}>
            {(Object.keys(tabs) as Section[]).map((s) => {
              const Icon = tabs[s];
              return (
                <button
                  aria-current={section === s ? "page" : undefined}
                  key={s}
                  onClick={() => open(s)}
                >
                  <Icon size={15} />
                  {t("work." + s + "Tab")}
                </button>
              );
            })}
          </nav>
          <div className="work-content" hidden={section !== "jobs"}>
            {error && (
              <p role="alert">
                {t("work." + error, { defaultValue: t("work.worker") })}
              </p>
            )}
            {history.isError && (
              <Button onClick={() => void history.refetch()}>
                {t("work.retry")}
              </Button>
            )}
            {!jobs.length &&
              !pending &&
              !history.isLoading &&
              !history.isError && (
                <div className="work-intro">
                  <ListChecks size={26} />
                  <h3>{t("work.empty")}</h3>
                  <p>{t("work.emptyHint")}</p>
                  <Button onClick={() => go("migration")}>
                    {t("work.migration")}
                  </Button>
                </div>
              )}
            {jobs.map((j) => {
              const plan = plans.current.get(j.id);
              const active = running(j);
              const failed = new Set(j.failures.map(([idx]) => idx));
              const retry = active
                ? []
                : (plan?.items
                    .map((_, i) => i)
                    .filter((i) => i >= j.done || failed.has(i)) ?? []);
              const Icon = active
                ? Clock3
                : j.phase === "finished"
                  ? CheckCircle2
                  : CircleAlert;
              return (
                <article key={j.id} className="work-receipt">
                  <div className="work-row">
                    <Icon size={17} />
                    <strong className="grow">{t("work." + j.kind)}</strong>
                    <small>{t("work." + j.phase)}</small>
                    <span>
                      {j.done} / {j.total}
                    </span>
                  </div>
                  {active && (
                    <progress
                      value={j.total > 1 ? j.done : undefined}
                      max={j.total}
                    />
                  )}
                  <div className="work-row">
                    <small>{new Date(j.created).toLocaleString()}</small>
                    {active &&
                      (j.total > 1 ||
                        j.phase === "waiting" ||
                        j.kind === "backup" ||
                        j.kind === "restore") && (
                        <Button
                          size="xs"
                          onClick={() => void api.cancelWork(j.id)}
                        >
                          {t(j.total > 1 ? "work.cancelRest" : "common.cancel")}
                        </Button>
                      )}
                    {!active && plan && retry.length > 0 && (
                      <Button
                        size="xs"
                        onClick={() => {
                          submit(
                            retry.map((i) => plan.items[i]),
                            retry.map((i) => plan.labels[i]),
                          );
                          plans.current.delete(j.id);
                        }}
                      >
                        {t("work.retryCount", { n: retry.length })}
                      </Button>
                    )}
                  </div>
                  {j.phase === "interrupted" && (
                    <p>{t("work.interruptedHint")}</p>
                  )}
                  {j.kind === "restore" && j.phase === "finished" && (
                    <p>
                      {plan?.labels[0] && plan.labels[0] + " / "}Onigiri-{j.id}
                      <br />
                      {t("work.restoreHint")}
                    </p>
                  )}
                  {j.kind === "backup" && j.phase === "finished" && (
                    <p>{plan?.labels[0]}</p>
                  )}
                  {!!j.failures.length && (
                    <details open>
                      <summary>
                        {t("work.issues", { n: j.failures.length })}
                      </summary>
                      <div className="work-errors">
                        {j.failures.map(([i, c]) => (
                          <p key={i}>
                            {plan?.labels[i] ?? "#" + (i + 1)} ·{" "}
                            {t("work." + c, {
                              defaultValue: t("errors." + c, {
                                defaultValue: c,
                              }),
                            })}
                          </p>
                        ))}
                      </div>
                    </details>
                  )}
                </article>
              );
            })}
          </div>
          <div className="work-content" hidden={section !== "migration"}>
            <Migration
              profiles={profiles.data ?? []}
              proxies={proxies.data ?? []}
              ready={profiles.isSuccess && proxies.isSuccess}
            />
          </div>
          <div className="work-content" hidden={section !== "snapshot"}>
            <Snapshot />
          </div>
          <div className="work-content" hidden={section !== "chat"}>
            <Assistant profiles={profiles.data ?? []} jobs={jobs} />
          </div>
        </SheetContent>
      </Sheet>
    </WorkContext.Provider>
  );
}
