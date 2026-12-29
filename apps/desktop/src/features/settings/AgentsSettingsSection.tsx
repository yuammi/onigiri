import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bot,
  Check,
  Copy,
  KeyRound,
  OctagonX,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Switch,
  Textarea,
} from "@/components/ui";
import {
  api,
  type AgentKeyRecord,
  type AuditDecision,
  type CreatedAgentKeyResponse,
  type GeneralSettings,
} from "@/lib/api";
import {
  buildLocalApiSnippet,
  maskApiToken,
  ONIGIRI_API_EXAMPLES,
  type ApiSnippetLang,
} from "@/lib/apiSnippets";
import { cn } from "@/lib/cn";
import { writeClipboardText } from "@/lib/platform";
import { formatAppError } from "@/lib/errors";
import { formatCompactDateTime, formatDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

const ALL_AGENT_SCOPES = [
  "profiles:read",
  "profiles:launch",
  "profiles:manage",
  "cdp:connect",
  "cookies:read",
  "cookies:write",
  "autofill:blind",
  "proxies:read",
  "proxies:check",
  "audit:read",
] as const;

const DEFAULT_AGENT_SCOPES: ReadonlyArray<string> = [
  "profiles:read",
  "profiles:launch",
  "autofill:blind",
  "audit:read",
];

const SNIPPET_LANGS: ReadonlyArray<{ id: ApiSnippetLang; label: string }> = [
  { id: "curl", label: "cURL" },
  { id: "javascript", label: "JavaScript" },
  { id: "python", label: "Python" },
];

export interface AgentsSettingsSectionProps {
  settings: GeneralSettings;
}

function buildMcpJsonSnippet(
  apiUrl: string,
  token: string,
  mcpCommand?: string | null
): string {
  const command =
    typeof mcpCommand === "string" && mcpCommand.trim().length > 0
      ? mcpCommand.trim()
      : "onigiri-mcp";
  return JSON.stringify(
    {
      mcpServers: {
        onigiri: {
          command,
          env: {
            ONIGIRI_API_URL: apiUrl,
            ONIGIRI_API_KEY: token,
          },
        },
      },
    },
    null,
    2
  );
}

function decisionBadgeVariant(
  decision: AuditDecision
): "ok" | "danger" | "warn" {
  if (decision === "allow") return "ok";
  if (decision === "deny") return "danger";
  return "warn";
}

export function AgentsSettingsSection({
  settings,
}: AgentsSettingsSectionProps) {
  const { t, i18n } = useTranslation();
  const selectionPill = useSelectionPill();
  const auditPill = useSelectionPill();
  const endpointPill = useSelectionPill();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const [portInput, setPortInput] = React.useState(
    String(settings.local_api_port || 47321)
  );
  const [createDialogOpen, setCreateDialogOpen] = React.useState(false);
  const [keyName, setKeyName] = React.useState("");
  const [selectedScopes, setSelectedScopes] = React.useState<string[]>([
    ...DEFAULT_AGENT_SCOPES,
  ]);
  const [domainsInput, setDomainsInput] = React.useState("");
  const [pinnedProfileIds, setPinnedProfileIds] = React.useState<string[]>([]);
  const [rpmInput, setRpmInput] = React.useState("120");
  const [createError, setCreateError] = React.useState<string | null>(null);
  const [createdKey, setCreatedKey] =
    React.useState<CreatedAgentKeyResponse | null>(null);
  const [revokeTarget, setRevokeTarget] = React.useState<AgentKeyRecord | null>(
    null
  );
  const [killAllDialogOpen, setKillAllDialogOpen] = React.useState(false);
  const [killAllRevokeKeys, setKillAllRevokeKeys] = React.useState(false);
  const [auditFilter, setAuditFilter] = React.useState<
    "all" | AuditDecision
  >("all");
  const [snippetLang, setSnippetLang] = React.useState<ApiSnippetLang>("curl");
  const [snippetSpecId, setSnippetSpecId] = React.useState<
    (typeof ONIGIRI_API_EXAMPLES)[number]["id"]
  >("listProfiles");

  const statusQuery = useQuery({
    queryKey: queryKeys.localApiStatus,
    queryFn: () => api.getLocalApiStatus(),
    enabled: typeof api.getLocalApiStatus === "function",
    refetchInterval: (query) =>
      (query.state.data?.enabled ?? settings.local_api_enabled) ? 5_000 : false,
  });

  const keysQuery = useQuery({
    queryKey: queryKeys.agentKeys,
    queryFn: () => api.listAgentKeys(),
    enabled: typeof api.listAgentKeys === "function",
  });

  const takeoversQuery = useQuery({
    queryKey: queryKeys.humanTakeovers(true),
    queryFn: () => api.listHumanTakeovers(true),
    enabled: typeof api.listHumanTakeovers === "function",
    refetchInterval: settings.local_api_enabled || statusQuery.data?.running ? 5_000 : false,
  });

  const auditLogsQuery = useQuery({
    queryKey: queryKeys.securityAuditLogs({
      decision: auditFilter === "all" ? null : auditFilter,
      limit: 50,
    }),
    queryFn: () =>
      api.listSecurityAuditLogs({
        decision: auditFilter === "all" ? null : auditFilter,
        limit: 50,
      }),
    enabled: typeof api.listSecurityAuditLogs === "function",
  });

  const profilesQuery = useQuery({
    queryKey: queryKeys.profiles(),
    queryFn: () => api.listProfiles(null),
    enabled: createDialogOpen,
  });

  const apiStatus = statusQuery.data;
  const effectiveEnabled =
    apiStatus?.enabled ?? settings.local_api_enabled ?? false;
  const effectivePort =
    apiStatus?.configured_port ?? settings.local_api_port ?? 47321;
  const effectiveBaseUrl =
    apiStatus?.base_url ?? `http://127.0.0.1:${effectivePort}`;

  React.useEffect(() => {
    setPortInput(String(effectivePort || 47321));
  }, [effectivePort]);

  const invalidateAgentQueries = () => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.localApiStatus });
    void queryClient.invalidateQueries({ queryKey: queryKeys.agentKeys });
    void queryClient.invalidateQueries({
      queryKey: queryKeys.humanTakeoversAll,
    });
    void queryClient.invalidateQueries({
      queryKey: queryKeys.securityAuditLogsAll,
    });
    void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
    void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
  };

  const configMutation = useMutation({
    mutationFn: ({ enabled, port }: { enabled: boolean; port: number }) =>
      api.setLocalApiConfig(enabled, port),
    onSuccess: (updated) => {
      invalidateAgentQueries();
      pushToast({
        message: updated.running
          ? t("settings.agents.apiStartedToast", {
              url: updated.base_url ?? `http://127.0.0.1:${updated.configured_port}`,
            })
          : t("settings.agents.apiStoppedToast"),
        tone: "success",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const createKeyMutation = useMutation({
    mutationFn: () => {
      const domains = domainsInput
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      const parsedRpm = Number.parseInt(rpmInput.trim(), 10);
      return api.createAgentKey({
        name: keyName.trim(),
        scopes: selectedScopes,
        allowed_profile_ids: pinnedProfileIds,
        allowed_domains: domains,
        rate_limit_rpm: Number.isFinite(parsedRpm) ? parsedRpm : 120,
        expires_at: null,
      });
    },
    onSuccess: (created) => {
      setCreatedKey(created);
      setCreateDialogOpen(false);
      setKeyName("");
      setDomainsInput("");
      setPinnedProfileIds([]);
      setSelectedScopes([...DEFAULT_AGENT_SCOPES]);
      setRpmInput("120");
      setCreateError(null);
      invalidateAgentQueries();
      pushToast({
        message: t("settings.agents.keyCreatedToast", {
          name: created.key.name,
        }),
        tone: "success",
      });
    },
    onError: (err) => {
      setCreateError(formatAppError(t, err));
    },
  });

  const revokeKeyMutation = useMutation({
    mutationFn: (id: string) => api.revokeAgentKey(id),
    onSuccess: () => {
      setRevokeTarget(null);
      invalidateAgentQueries();
      pushToast({
        message: t("settings.agents.keyRevokedToast"),
        tone: "warning",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const resolveTakeoverMutation = useMutation({
    mutationFn: ({
      id,
      approve,
    }: {
      id: string;
      approve: boolean;
    }) => api.resolveHumanTakeover(id, approve, !approve),
    onSuccess: (res) => {
      invalidateAgentQueries();
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      pushToast({
        message:
          res.status === "resumed"
            ? t("settings.agents.takeoverResumedToast", {
                profile: res.profile_name,
              })
            : t("settings.agents.takeoverRejectedToast", {
                profile: res.profile_name,
              }),
        tone: res.status === "resumed" ? "success" : "warning",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const killAllMutation = useMutation({
    mutationFn: () => api.killAllAgents(killAllRevokeKeys),
    onSuccess: (res) => {
      setKillAllDialogOpen(false);
      setKillAllRevokeKeys(false);
      invalidateAgentQueries();
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      pushToast({
        message: t("settings.agents.killAllToast", {
          stopped: res.stopped_profiles,
          rejected: res.rejected_takeovers,
          revoked: res.revoked_keys,
        }),
        tone: "warning",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const handleToggleApi = (nextEnabled: boolean) => {
    const parsedPort = Number.parseInt(portInput.trim(), 10);
    const port =
      Number.isFinite(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535
        ? parsedPort
        : effectivePort;
    configMutation.mutate({ enabled: nextEnabled, port });
  };

  const handleApplyPort = (e: React.FormEvent) => {
    e.preventDefault();
    const parsedPort = Number.parseInt(portInput.trim(), 10);
    if (!Number.isFinite(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      pushToast({
        message: t("settings.agents.invalidPort"),
        tone: "danger",
      });
      return;
    }
    configMutation.mutate({ enabled: effectiveEnabled, port: parsedPort });
  };

  const handleCopyText = (text: string, message: string) => {
    void writeClipboardText(text).then((ok) => {
      if (ok) {
        pushToast({ message, tone: "success", durationMs: 2000 });
      } else {
        pushToast({
          message: t("common.clipboardFailed"),
          tone: "danger",
        });
      }
    });
  };

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const togglePinnedProfile = (profileId: string) => {
    setPinnedProfileIds((prev) =>
      prev.includes(profileId)
        ? prev.filter((id) => id !== profileId)
        : [...prev, profileId]
    );
  };

  const keys = keysQuery.data ?? [];
  const pendingTakeovers = takeoversQuery.data ?? [];
  const auditLogs = auditLogsQuery.data ?? [];
  const profiles = profilesQuery.data ?? [];

  const activeSpec =
    ONIGIRI_API_EXAMPLES.find((spec) => spec.id === snippetSpecId) ??
    ONIGIRI_API_EXAMPLES[0];
  const previewToken = maskApiToken(createdKey?.plaintext_token);
  const copyToken = createdKey?.plaintext_token ?? "YOUR_AGENT_KEY";
  const previewSnippet = React.useMemo(
    () =>
      buildLocalApiSnippet(
        snippetLang,
        activeSpec,
        effectiveBaseUrl,
        previewToken
      ),
    [snippetLang, activeSpec, effectiveBaseUrl, previewToken]
  );
  const copySnippet = React.useMemo(
    () =>
      buildLocalApiSnippet(
        snippetLang,
        activeSpec,
        effectiveBaseUrl,
        copyToken
      ),
    [snippetLang, activeSpec, effectiveBaseUrl, copyToken]
  );

  return (
    <div
      data-testid="settings-agents-section"
      className="min-w-0"
    >
      {/* 1. Loopback Local API & Emergency Kill Switch */}
      <div className="min-w-0 space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-[13px] font-medium text-text-primary">
              <Bot className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
              <span>{t("settings.agents.apiTitle")}</span>
              {apiStatus?.running ? (
                <Badge variant="ok" data-testid="local-api-status-badge">
                  {t("settings.agents.statusRunning")}
                </Badge>
              ) : (
                <Badge variant="neutral" data-testid="local-api-status-badge">
                  {t("settings.agents.statusStopped")}
                </Badge>
              )}
            </div>
            <p className="mt-1 max-w-[72ch] text-[12px] leading-[1.6] text-pretty text-text-secondary">
              {t("settings.agents.apiSubtitle")}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <Switch
              data-testid="local-api-enable-switch"
              checked={effectiveEnabled}
              disabled={configMutation.isPending}
              onCheckedChange={handleToggleApi}
              aria-label={t("settings.agents.apiTitle")}
            />
          </div>
        </div>

        <form
          onSubmit={handleApplyPort}
          className="flex flex-wrap items-center justify-between gap-2.5 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/50 p-3"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11.5px] font-medium text-text-secondary">
              {t("settings.agents.bindAddress")}
            </span>
            <code className="rounded-[var(--radius-sm)] border border-border-hairline bg-bg-surface px-2 py-0.5 font-mono text-[11.5px] text-text-primary">
              127.0.0.1:
            </code>
            <Input
              data-testid="local-api-port-input"
              mono
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              aria-label={t("settings.agents.portLabel")}
              className="h-7 w-24 text-[12px]"
            />
            <Button
              type="submit"
              variant="secondary"
              size="xs"
              className="h-7"
              data-testid="local-api-port-save-btn"
              loading={configMutation.isPending}
              disabled={portInput.trim() === String(effectivePort)}
            >
              {t("common.save")}
            </Button>
            {apiStatus?.base_url && (
              <Button
                type="button"
                variant="ghost"
                size="xs"
                className="h-7"
                onClick={() =>
                  handleCopyText(
                    apiStatus.base_url ?? effectiveBaseUrl,
                    t("common.copied")
                  )
                }
              >
                <Copy className="h-3 w-3" />
                {apiStatus.base_url}
              </Button>
            )}
          </div>

          <Button
            type="button"
            variant="danger"
            size="xs"
            data-testid="kill-all-agents-btn"
            onClick={() => setKillAllDialogOpen(true)}
          >
            <OctagonX className="h-3.5 w-3.5" />
            {t("settings.agents.killAllButton")}
          </Button>
        </form>

        <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-text-muted">
          <span>
            {t("settings.agents.activeKeysCount", {
              count: apiStatus?.active_key_count ?? 0,
            })}
          </span>
          <span>·</span>
          <span>
            {t("settings.agents.activeSessionsCount", {
              count: apiStatus?.active_agent_profile_count ?? 0,
            })}
          </span>
          <span>·</span>
          <span>
            {t("settings.agents.securityGuarantee")}
          </span>
        </div>

        <div
          data-testid="settings-api-snippets-block"
          className={cn(
            "space-y-2.5 rounded-[var(--radius-md)] border border-border-hairline",
            "bg-bg-surface-subtle/50 p-3"
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[12px] font-medium text-text-primary">
              <Terminal className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
              <span>{t("settings.agents.snippetsTitle")}</span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <div
                role="tablist"
                aria-label={t("settings.agents.snippetsTitle")}
                className="inline-flex items-center cfm-segments"
              >
                {SNIPPET_LANGS.map((lang) => {
                  const selected = snippetLang === lang.id;
                  return (
                    <button
                      key={lang.id}
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      data-testid={`api-snippet-lang-${lang.id}`}
                      onClick={() => setSnippetLang(lang.id)}
                      className={cn(
                        "relative isolate",
                        "h-6 rounded-full px-2.5 text-[11px] font-medium transition-colors",
                        selected
                          ? "text-text-primary"
                          : "text-text-secondary hover:text-text-primary"
                      )}
                    >
                      {selected && selectionPill}
                      {lang.label}
                    </button>
                  );
                })}
              </div>

              <Button
                type="button"
                variant="secondary"
                size="xs"
                data-testid="api-snippet-copy-btn"
                onClick={() => handleCopyText(copySnippet, t("common.copied"))}
              >
                <Copy className="h-3 w-3" />
                {t("common.copy")}
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {ONIGIRI_API_EXAMPLES.map((spec) => {
              const active = activeSpec.id === spec.id;
              return (
                <button
                  key={spec.id}
                  type="button"
                  aria-pressed={active}
                  data-testid={`api-snippet-spec-${spec.id}`}
                  onClick={() => setSnippetSpecId(spec.id)}
                  className={cn(
                    "relative isolate inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1",
                    "text-[11px] font-medium transition-colors",
                    active
                      ? "border-transparent text-text-primary"
                      : cn(
                          "border-border-hairline bg-transparent text-text-secondary",
                          "hover:bg-[var(--tint-hover)] hover:text-text-primary"
                        )
                  )}
                >
                  {active && endpointPill}
                  <span className="font-mono text-[10px] font-semibold text-text-muted">
                    {spec.method}
                  </span>
                  <span>{t(`settings.agents.snippets.${spec.id}`)}</span>
                </button>
              );
            })}
          </div>

          {activeSpec.id === "getCdpEndpoint" && (
            <p
              data-testid="api-snippet-cdp-note"
              className="text-[11px] leading-[1.6] text-text-muted"
            >
              {t("settings.agents.snippetsCdpNote")}
            </p>
          )}

          <pre
            data-testid="api-snippet-code"
            className={cn(
              "h-56 overflow-auto rounded-[var(--radius-sm)] border border-border-hairline",
              "bg-bg-surface-subtle/60 p-2.5 font-mono text-[11px] leading-relaxed",
              "text-text-primary select-all"
            )}
          >
            {previewSnippet}
          </pre>
        </div>
      </div>

      {/* 2. Pending Human-in-the-Loop (HITL) Takeovers */}
      {pendingTakeovers.length > 0 && (
        <div
          data-testid="human-takeover-queue"
          className="min-w-0 space-y-2.5 bg-status-warn-bg/30 px-4 py-3.5"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-text-primary">
              <UserCheck className="h-3.5 w-3.5 text-status-warn" />
              <span>
                {t("settings.agents.takeoversTitle", {
                  count: pendingTakeovers.length,
                })}
              </span>
            </div>
            <Button
              variant="ghost"
              size="xs"
              onClick={() => void takeoversQuery.refetch()}
            >
              <RefreshCw className="h-3 w-3" />
              {t("common.refresh")}
            </Button>
          </div>

          <div className="space-y-2">
            {pendingTakeovers.map((item) => (
              <div
                key={item.id}
                data-testid={`takeover-card-${item.id}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface p-2.5"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px] font-medium text-text-primary">
                    <span>{item.profile_name}</span>
                    {item.agent_name && (
                      <Badge variant="accent">{item.agent_name}</Badge>
                    )}
                    <Badge variant="warn">{item.reason}</Badge>
                  </div>
                  {item.note && (
                    <p className="text-[11.5px] text-text-secondary">
                      {item.note}
                    </p>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Button
                    variant="primary"
                    size="xs"
                    data-testid={`takeover-approve-${item.id}`}
                    loading={resolveTakeoverMutation.isPending}
                    onClick={() =>
                      resolveTakeoverMutation.mutate({
                        id: item.id,
                        approve: true,
                      })
                    }
                  >
                    <Check className="h-3 w-3" />
                    {t("settings.agents.approveResume")}
                  </Button>
                  <Button
                    variant="danger"
                    size="xs"
                    data-testid={`takeover-reject-${item.id}`}
                    loading={resolveTakeoverMutation.isPending}
                    onClick={() =>
                      resolveTakeoverMutation.mutate({
                        id: item.id,
                        approve: false,
                      })
                    }
                  >
                    <X className="h-3 w-3" />
                    {t("settings.agents.rejectStop")}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 3. Scoped Agent Keys & 1-Click MCP Config */}
      <div className="min-w-0 space-y-3 px-4 py-3.5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 text-[13px] font-medium text-text-primary">
              <KeyRound className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
              <span>{t("settings.agents.keysTitle")}</span>
            </div>
            <p className="mt-1 max-w-[72ch] text-[12px] leading-[1.6] text-pretty text-text-secondary">
              {t("settings.agents.keysSubtitle")}
            </p>
          </div>
          <Button
            variant="primary"
            size="sm"
            data-testid="create-agent-key-btn"
            onClick={() => {
              setCreateError(null);
              setCreateDialogOpen(true);
            }}
          >
            <Plus className="h-3.5 w-3.5" />
            {t("settings.agents.createKeyButton")}
          </Button>
        </div>

        {/* Once-only plaintext token & 1-click mcp.json reveal */}
        {createdKey && (
          <div
            data-testid="created-agent-key-banner"
            className="space-y-2.5 rounded-[var(--radius-md)] border border-border-strong bg-bg-surface-subtle/70 p-3"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-0.5">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold text-text-primary">
                  <ShieldCheck className="h-3.5 w-3.5 text-status-ok" />
                  <span>
                    {t("settings.agents.keyOnceTitle", {
                      name: createdKey.key.name,
                    })}
                  </span>
                </div>
                <p className="text-[11.5px] text-text-secondary">
                  {t("settings.agents.keyOnceWarning")}
                </p>
              </div>
              <Button
                variant="ghost"
                size="icon"
                aria-label={t("common.close")}
                onClick={() => setCreatedKey(null)}
                className="h-6 w-6 shrink-0"
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-border-hairline bg-bg-surface px-2.5 py-1.5">
              <code
                data-testid="created-agent-key-token"
                className="min-w-0 flex-1 break-all font-mono text-[11.5px] text-text-primary"
              >
                {createdKey.plaintext_token}
              </code>
              <Button
                variant="secondary"
                size="xs"
                data-testid="copy-agent-token-btn"
                onClick={() =>
                  handleCopyText(
                    createdKey.plaintext_token,
                    t("settings.agents.tokenCopiedToast")
                  )
                }
              >
                <Copy className="h-3 w-3" />
                {t("settings.agents.copyToken")}
              </Button>
              <Button
                variant="primary"
                size="xs"
                data-testid="copy-mcp-json-btn"
                onClick={() =>
                  handleCopyText(
                    buildMcpJsonSnippet(
                      effectiveBaseUrl,
                      createdKey.plaintext_token,
                      apiStatus?.mcp_binary_path
                    ),
                    t("settings.agents.mcpCopiedToast")
                  )
                }
              >
                <Terminal className="h-3 w-3" />
                {t("settings.agents.copyMcpJson")}
              </Button>
            </div>
          </div>
        )}

        {keys.length === 0 ? (
          <p className="rounded-[var(--radius-md)] border border-dashed border-border-hairline px-3.5 py-4 text-center text-[12px] text-text-muted">
            {t("settings.agents.keysEmpty")}
          </p>
        ) : (
          <div className="space-y-2">
            {keys.map((item) => {
              const isRevoked = item.revoked_at !== null;
              return (
                <div
                  key={item.id}
                  data-testid={`agent-key-row-${item.id}`}
                  className="flex flex-wrap items-start justify-between gap-2.5 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-3"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[12.5px] font-medium text-text-primary">
                        {item.name}
                      </span>
                      <code className="font-mono text-[11px] text-text-muted">
                        {item.key_prefix}…
                      </code>
                      <Badge variant={isRevoked ? "danger" : "ok"}>
                        {isRevoked
                          ? t("settings.agents.keyStatusRevoked")
                          : t("settings.agents.keyStatusActive")}
                      </Badge>
                      <Badge variant="neutral" className="tabular-nums">
                        {item.rate_limit_rpm} RPM
                      </Badge>
                      {item.allowed_profile_ids.length > 0 && (
                        <Badge variant="accent" className="tabular-nums">
                          {t("settings.agents.pinnedProfilesBadge", {
                            count: item.allowed_profile_ids.length,
                          })}
                        </Badge>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {item.scopes.map((scope) => (
                        <span
                          key={scope}
                          className="rounded-[var(--radius-sm)] border border-border-hairline bg-bg-surface px-2 py-0.5 font-mono text-[10.5px] text-text-secondary"
                        >
                          {scope}
                        </span>
                      ))}
                    </div>

                    <div className="text-[11px] leading-[1.55] text-text-muted">
                      {item.allowed_domains.length > 0
                        ? t("settings.agents.firewallAllowlist", {
                            domains: item.allowed_domains.join(", "),
                          })
                        : t("settings.agents.firewallDefaultAntiSsrf")}
                    </div>
                  </div>

                  {!isRevoked && (
                    <Button
                      variant="ghost"
                      size="xs"
                      data-testid={`revoke-agent-key-${item.id}`}
                      onClick={() => setRevokeTarget(item)}
                      className="text-status-danger hover:bg-status-danger-bg hover:text-status-danger"
                    >
                      <Trash2 className="h-3 w-3" />
                      {t("settings.agents.revokeButton")}
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 4. Local Security Audit Log */}
      <div className="min-w-0 space-y-3.5 px-4 py-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 text-[13px] font-medium text-text-primary">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
              <span>{t("settings.agents.auditTitle")}</span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <div className="inline-flex items-center cfm-segments">
                {(["all", "deny", "allow", "warn"] as const).map((choice) => (
                  <Button
                    key={choice}
                    variant="ghost"
                    aria-pressed={auditFilter === choice}
                    size="xs"
                    data-testid={`audit-filter-${choice}`}
                    onClick={() => setAuditFilter(choice)}
                    className="relative isolate rounded-full"
                  >
                    {auditFilter === choice && auditPill}
                    {t(`settings.agents.auditFilter.${choice}`)}
                  </Button>
                ))}
              </div>
              <Button
                variant="ghost"
                size="xs"
                aria-label={t("common.refresh")}
                onClick={() => void auditLogsQuery.refetch()}
                className="h-7 w-7 rounded-full p-0"
              >
                <RefreshCw className="h-3 w-3" />
              </Button>
            </div>
          </div>

          <p className="max-w-[76ch] text-[12px] leading-[1.6] text-pretty text-text-secondary">
            {t("settings.agents.auditSubtitle")}
          </p>
        </div>

        {auditLogs.length === 0 ? (
          <p className="rounded-[var(--radius-md)] border border-dashed border-border-hairline px-3.5 py-4 text-center text-[12px] leading-[1.6] text-text-muted">
            {t("settings.agents.auditEmpty")}
          </p>
        ) : (
          <div className="max-h-64 overflow-auto rounded-[var(--radius-md)] bg-bg-surface">
            <table className="w-full table-fixed border-collapse text-left text-[11.5px]">
              <thead className="sticky top-0 bg-bg-surface-subtle text-[10.5px] font-medium text-text-muted">
                <tr>
                  <th className="w-[136px] px-3 py-2">
                    {t("settings.agents.auditColTime")}
                  </th>
                  <th className="w-[76px] px-2.5 py-2">
                    {t("settings.agents.auditColDecision")}
                  </th>
                  <th className="w-[168px] px-2.5 py-2">
                    {t("settings.agents.auditColAction")}
                  </th>
                  <th className="px-3 py-2">
                    {t("settings.agents.auditColDetail")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => {
                  const fullTime = formatDateTime(log.created_at, i18n.language);
                  return (
                    <tr
                      key={log.id}
                      data-testid={`audit-row-${log.id}`}
                      className="align-top"
                    >
                      <td
                        title={fullTime}
                        className="whitespace-nowrap px-3 py-2 font-mono text-[10.5px] tabular-nums text-text-muted"
                      >
                        {formatCompactDateTime(log.created_at)}
                      </td>
                      <td className="px-2.5 py-2">
                        <Badge variant={decisionBadgeVariant(log.decision)}>
                          {log.decision}
                        </Badge>
                      </td>
                      <td
                        title={log.action}
                        className="truncate px-2.5 py-2 font-mono text-[11px] text-text-primary"
                      >
                        {log.action}
                      </td>
                      <td className="px-3 py-2 text-[11.5px] leading-[1.55] text-text-secondary [overflow-wrap:anywhere]">
                        {log.agent_name && (
                          <span className="mr-1.5 font-medium text-text-primary">
                            [{log.agent_name}]
                          </span>
                        )}
                        {log.target && (
                          <span className="mr-1.5 font-mono">{log.target}</span>
                        )}
                        {log.reason && (
                          <span className="text-text-muted">({log.reason})</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Create Scoped Agent Key Dialog (strict L-027 flex-col form layout) */}
      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent className="max-w-[520px]">
          <form
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onSubmit={(e) => {
              e.preventDefault();
              if (!keyName.trim()) {
                setCreateError(t("settings.agents.nameRequired"));
                return;
              }
              if (selectedScopes.length === 0) {
                setCreateError(t("settings.agents.scopeRequired"));
                return;
              }
              createKeyMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>{t("settings.agents.createDialogTitle")}</DialogTitle>
              <DialogDescription>
                {t("settings.agents.createDialogDesc")}
              </DialogDescription>
            </DialogHeader>

            <DialogBody className="space-y-3.5">
              {createError && (
                <div className="rounded-[var(--radius-sm)] border border-status-danger/40 bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger">
                  {createError}
                </div>
              )}

              <div className="grid grid-cols-3 gap-2.5">
                <div className="col-span-2 space-y-1">
                  <label
                    htmlFor="agent-key-name"
                    className="block text-[11.5px] font-medium text-text-secondary"
                  >
                    {t("settings.agents.nameLabel")} *
                  </label>
                  <Input
                    id="agent-key-name"
                    data-testid="agent-key-name-input"
                    value={keyName}
                    onChange={(e) => setKeyName(e.target.value)}
                    placeholder={t("settings.agents.namePlaceholder")}
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="agent-key-rpm"
                    className="block text-[11.5px] font-medium text-text-secondary"
                  >
                    {t("settings.agents.rpmLabel")}
                  </label>
                  <Input
                    id="agent-key-rpm"
                    mono
                    value={rpmInput}
                    onChange={(e) => setRpmInput(e.target.value)}
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <span className="block text-[11.5px] font-medium text-text-secondary">
                  {t("settings.agents.scopesLabel")} *
                </span>
                <div className="grid grid-cols-2 gap-1.5 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-2.5">
                  {ALL_AGENT_SCOPES.map((scope) => (
                    <label
                      key={scope}
                      className="flex cursor-pointer items-center gap-2 text-[11.5px] text-text-primary"
                    >
                      <input
                        type="checkbox"
                        checked={selectedScopes.includes(scope)}
                        onChange={() => toggleScope(scope)}
                        className="accent-accent"
                      />
                      <span className="font-mono text-[11px]">{scope}</span>
                    </label>
                  ))}
                </div>
                <p className="text-[11px] text-text-muted">
                  {t("settings.agents.scopesNoSecretsNote")}
                </p>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="agent-key-domains"
                  className="block text-[11.5px] font-medium text-text-secondary"
                >
                  {t("settings.agents.domainsLabel")}
                </label>
                <Textarea
                  id="agent-key-domains"
                  data-testid="agent-key-domains-input"
                  mono
                  rows={2}
                  value={domainsInput}
                  onChange={(e) => setDomainsInput(e.target.value)}
                  placeholder={t("settings.agents.domainsPlaceholder")}
                />
                <p className="text-[11px] text-text-muted">
                  {t("settings.agents.domainsHint")}
                </p>
              </div>

              {profiles.length > 0 && (
                <div className="space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-text-secondary">
                    {t("settings.agents.pinnedProfilesLabel")}
                  </span>
                  <div className="max-h-28 space-y-1 overflow-auto rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-2">
                    {profiles.map((item) => (
                      <label
                        key={item.id}
                        className="flex cursor-pointer items-center gap-2 text-[11.5px] text-text-primary"
                      >
                        <input
                          type="checkbox"
                          checked={pinnedProfileIds.includes(item.id)}
                          onChange={() => togglePinnedProfile(item.id)}
                          className="accent-accent"
                        />
                        <span className="truncate">{item.name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              )}
            </DialogBody>

            <DialogFooter>
              <Button
                type="button"
                variant="secondary"
                onClick={() => setCreateDialogOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                data-testid="agent-key-submit-btn"
                loading={createKeyMutation.isPending}
              >
                {t("settings.agents.createKeyConfirm")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Revoke Agent Key Confirmation */}
      <ConfirmDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null);
        }}
        title={t("settings.agents.revokeDialogTitle")}
        description={t("settings.agents.revokeDialogDesc", {
          name: revokeTarget?.name ?? "",
        })}
        confirmLabel={t("settings.agents.revokeButton")}
        variant="danger"
        loading={revokeKeyMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) {
            revokeKeyMutation.mutate(revokeTarget.id);
          }
        }}
      />

      {/* Emergency Kill-All Agents Dialog */}
      <Dialog open={killAllDialogOpen} onOpenChange={setKillAllDialogOpen}>
        <DialogContent className="max-w-[440px]">
          <form
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
            onSubmit={(e) => {
              e.preventDefault();
              killAllMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>{t("settings.agents.killAllDialogTitle")}</DialogTitle>
              <DialogDescription>
                {t("settings.agents.killAllDialogDesc")}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <label className="flex cursor-pointer items-center gap-2 text-[12px] text-text-primary">
                <input
                  type="checkbox"
                  data-testid="kill-all-revoke-checkbox"
                  checked={killAllRevokeKeys}
                  onChange={(e) => setKillAllRevokeKeys(e.target.checked)}
                  className="accent-accent"
                />
                <span>{t("settings.agents.killAllAlsoRevoke")}</span>
              </label>
            </DialogBody>
            <DialogFooter>
              <Button
                type="button"
                variant="secondary"
                onClick={() => setKillAllDialogOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="danger"
                data-testid="kill-all-confirm-btn"
                loading={killAllMutation.isPending}
              >
                {t("settings.agents.killAllConfirm")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
