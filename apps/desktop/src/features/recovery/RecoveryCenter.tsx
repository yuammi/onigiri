import { LoadingStatus } from "@/components/ui/LoadingStatus";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, DatabaseBackup, History, RefreshCw, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { changeAppLanguage } from "@/i18n";
import { api, type RecoveryPreview } from "@/lib/api";
import { DEFAULT_BRAND } from "@/lib/brand";
import { cn } from "@/lib/cn";
import { normalizeToCfmAppError } from "@/lib/errors";
import { formatBytes, formatDateTime } from "@/lib/format";

function RecoveryError({ error, retry }: { error: unknown; retry: () => void }) {
  const { t, i18n } = useTranslation();
  const reason = normalizeToCfmAppError(error).params.reason;
  const key = "recovery.errors." + reason;
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-md)] bg-status-danger-bg px-3 py-2 text-status-danger">
      <span className="min-w-[12rem] flex-1">{i18n.exists(key) ? t(key) : t("recovery.errors.generic")}</span>
      <Button size="sm" onClick={retry}>{t("common.retry")}</Button>
    </div>
  );
}

function Comparison({ view }: { view: RecoveryPreview }) {
  const { t } = useTranslation();
  return (
    <>
      <div className="flex items-center gap-1.5 font-medium text-status-ok">
        <ShieldCheck className="h-4 w-4" />
        {t("recovery.verified", { version: view.backup.version })}
      </div>
      <table className="w-full text-right tabular-nums">
        <thead className="text-text-secondary">
          <tr>
            <th scope="col" className="py-1.5 text-left font-normal">{t("recovery.item")}</th>
            <th scope="col" className="font-normal">{t("recovery.current")}</th>
            <th scope="col" className="font-normal">{t("recovery.snapshot")}</th>
          </tr>
        </thead>
        <tbody>
          {(["profiles", "groups", "proxies"] as const).map((key) => (
            <tr key={key}>
              <th scope="row" className="py-1.5 text-left font-normal">{t("recovery." + key)}</th>
              <td className="text-text-secondary">{view.current?.[key] ?? "—"}</td>
              <td className="font-semibold">{view.backup[key]}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {!view.current && <p className="text-status-warn">{t("recovery.unreadable")}</p>}
    </>
  );
}

export function RecoveryCenter({ startupFailed = false }: { startupFailed?: boolean }) {
  const { t, i18n } = useTranslation();
  const [selected, select] = useState("");
  const [accepted, accept] = useState(false);
  const [category, setCategory] = useState("rolling");
  const catalog = useQuery({
    queryKey: ["recovery", "catalog"],
    queryFn: () => api.recoveryCatalog(),
    retry: false,
    refetchOnReconnect: false,
  });
  const data = catalog.data;
  const rolling = data?.rolling ?? [];
  const safety = data?.safety ?? [];
  const active = !safety.length ? "rolling" : !rolling.length ? "safety" : category;
  const files = active === "safety" ? safety : rolling;
  const item = files.find((entry) => entry.file_name === selected) ?? files[0];
  const name = item?.file_name;
  const preview = useQuery({
    queryKey: ["recovery", "preview", name, catalog.dataUpdatedAt],
    queryFn: () => api.recoveryPreview(name),
    enabled: Boolean(name) && !catalog.isFetching && !catalog.isError,
    gcTime: 0,
    retry: false,
    refetchOnReconnect: false,
  });
  const restore = useMutation({
    mutationFn: ({ file, token }: { file: string; token: string }) => api.recoveryRestore(file, token),
    onSettled: () => accept(false),
  });
  const reopen = useMutation({ mutationFn: () => api.recoveryReopen() });
  const busy = restore.isPending || reopen.isPending || catalog.isFetching || preview.isFetching;
  const reload = () => {
    accept(false);
    restore.reset();
    void catalog.refetch();
  };
  const view = preview.data;
  const time = (value: number) => formatDateTime(value, i18n.language);
  const app = DEFAULT_BRAND.app_name;
  const card = "rounded-[var(--radius-lg)] bg-bg-surface p-3 md:p-4";
  return (
    <main className="h-full overflow-y-auto bg-bg-canvas text-[12.5px] leading-[1.6] text-text-primary">
      <PageBody narrow className="gap-4 [&>header]:pb-0">
        <PageHeader
          title={t("recovery.title")}
          icon={
            <span className="rounded-[var(--radius-md)] bg-accent-subtle p-2 text-accent-text">
              <DatabaseBackup className="h-5 w-5" />
            </span>
          }
        >
          <div className="flex flex-wrap items-center gap-2">
            <Button size="toolbar" variant="ghost" onClick={() => void changeAppLanguage(i18n.language === "zh-CN" ? "en-US" : "zh-CN")}>
              {i18n.language === "zh-CN" ? "English" : "中文"}
            </Button>
            {!restore.isSuccess && (
              <Button size="toolbar" disabled={busy} onClick={() => reopen.mutate()}>
                {t("recovery.reopen", { app })}
              </Button>
            )}
          </div>
        </PageHeader>
        {reopen.isError && <p role="alert" className="text-status-danger">{t("recovery.errors.launch")}</p>}
        {restore.isSuccess ? (
          <section role="status" className={cn(card, "mx-auto max-w-xl space-y-3 text-center")}>
            <CheckCircle2 className="mx-auto h-8 w-8 text-status-ok" />
            <h2 className="text-base font-semibold">{t("recovery.done")}</h2>
            <p>{t("recovery.saved")}</p>
            <code className="block select-all break-all rounded-[var(--radius-md)] bg-bg-surface-subtle p-3 text-xs">{restore.data}</code>
            <Button variant="primary" loading={reopen.isPending} onClick={() => reopen.mutate()}>
              {t("recovery.reopen", { app })}
            </Button>
          </section>
        ) : (
          <>
            <div className="space-y-1 text-text-secondary">
              {startupFailed && <p className="font-medium text-status-warn">{t("recovery.startup")}</p>}
              <p>{t("recovery.scope")}</p>
            </div>
            {catalog.isFetching ? <LoadingStatus /> :
              catalog.isError ? <RecoveryError error={catalog.error} retry={reload} /> : (
                <div className="grid items-start gap-4 sm:grid-cols-[minmax(230px,0.82fr)_minmax(0,1.4fr)]">
                  <section className={cn(card, "min-w-0 space-y-2 md:space-y-3")}>
                    <div className="flex items-center justify-between">
                      <h2 className="text-[14px] font-semibold">{t("recovery.choose")}</h2>
                      <Button size="icon" variant="ghost" aria-label={t("common.refresh")} disabled={busy} onClick={reload}>
                        <RefreshCw className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                    {item && (
                      <Tabs value={active} onValueChange={(value) => {
                        setCategory(value);
                        select("");
                        accept(false);
                        restore.reset();
                      }}>
                        <TabsList className="grid w-full grid-cols-2" aria-label={t("recovery.choose")}>
                          {(["rolling", "safety"] as const).map((type) => (
                            <TabsTrigger key={type} value={type} disabled={busy || !data?.[type].length}
                              className="px-1 text-[11.5px]">
                              {t("recovery." + type)} · {data?.[type].length}
                            </TabsTrigger>
                          ))}
                        </TabsList>
                        <TabsContent key={active} value={active} className="mt-2 h-[min(41vh,380px)] space-y-1 overflow-y-auto [scrollbar-width:thin]">
                          {files.map((file) => (
                            <button
                              key={file.file_name}
                              type="button"
                              aria-pressed={name === file.file_name}
                              disabled={busy}
                              onClick={() => { accept(false); restore.reset(); select(file.file_name); }}
                              className={cn("block w-full rounded-[var(--radius-md)] border px-2.5 py-2 text-left",
                                name === file.file_name ? "border-accent bg-accent-subtle" : "border-transparent hover:bg-bg-surface-hover")}
                            >
                              <span className="flex flex-wrap items-center justify-between gap-x-2 font-medium">
                                {time(file.created_at)}
                                <span className="text-[11px] font-normal text-text-secondary">{formatBytes(file.size_bytes)}</span>
                              </span>
                              <span className="mt-0.5 block break-all font-mono text-[11px] text-text-secondary">{file.file_name}</span>
                            </button>
                          ))}
                        </TabsContent>
                      </Tabs>
                    )}
                    {!item && <p>{t("recovery.empty")}</p>}
                    <details className="text-[11.5px] text-text-secondary">
                      <summary className="cursor-pointer">{t("recovery.location")}</summary>
                      <p className="mt-1">{t("recovery.retention")}</p>
                      <code className="mt-1 block select-all break-all">{data?.safety_dir}</code>
                    </details>
                  </section>
                  <section className={cn(card, "min-w-0 space-y-2 md:space-y-3")}>
                    <h2 className="text-[14px] font-semibold">{t("recovery.preview")}</h2>
                    {!item ? <p>{t("recovery.emptyHint")}</p> :
                      preview.isFetching ? <LoadingStatus label={t("recovery.checking")} /> :
                      preview.isError || restore.isError ? (
                        <RecoveryError error={preview.error ?? restore.error} retry={reload} />
                      ) : view && (
                        <>
                          <Comparison view={view} />
                          <p className="rounded-[var(--radius-md)] bg-bg-surface-subtle px-3 py-2.5 text-text-secondary">
                            {t("recovery.safeguards")}
                          </p>
                          <label className="flex cursor-pointer items-start gap-2">
                            <input type="checkbox" checked={accepted} disabled={busy}
                              className="mt-0.5 h-4 w-4 shrink-0 accent-accent"
                              onChange={(event) => accept(event.target.checked)} />
                            <span>{t("recovery.ack", { date: time(item.created_at) })}</span>
                          </label>
                          <div className="flex justify-end">
                            <Button variant="primary" disabled={busy || !accepted} loading={restore.isPending}
                              onClick={() => restore.mutate({ file: name, token: view.token })}>
                              {!restore.isPending && <History className="h-4 w-4" />}
                              {t(restore.isPending ? "recovery.restoring" : "recovery.apply")}
                            </Button>
                          </div>
                        </>
                      )}
                  </section>
                </div>
              )}
          </>
        )}
      </PageBody>
    </main>
  );
}
