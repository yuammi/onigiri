import type {
  AuditLogFilter,
  EngineKind,
  ListProfilesFilter,
  TargetOs,
} from "./bindings";

export const queryKeys = {
  bootstrap: ["bootstrap"] as const,
  vaultStatus: ["vaultStatus"] as const,
  runningProfileIds: ["runningProfileIds"] as const,

  profiles: (filter?: ListProfilesFilter | null) =>
    filter ? (["profiles", filter] as const) : (["profiles"] as const),
  profilesAll: ["profiles"] as const,
  profileDetail: (id: string) => ["profileDetail", id] as const,
  profileAccounts: (profileId: string) =>
    ["profileAccounts", profileId] as const,
  profileTotp: (profileIds: readonly string[]) =>
    ["profileTotp", [...profileIds].sort().join(",")] as const,
  profileTotpAll: ["profileTotp"] as const,
  preflightPreview: (profileId: string) =>
    ["preflightPreview", profileId] as const,
  profileDiskUsage: (profileId: string) =>
    ["profileDiskUsage", profileId] as const,
  profileDiskUsageAll: ["profileDiskUsage"] as const,
  storageUsage: ["storageUsage"] as const,

  groups: ["groups"] as const,
  tags: ["tags"] as const,

  proxies: ["proxies"] as const,
  proxyUsage: (id: string) => ["proxyUsage", id] as const,
  proxyUsageAll: ["proxyUsage"] as const,

  kernels: ["kernels"] as const,
  kernelsForEngine: (engineKind?: EngineKind | null) =>
    engineKind ? (["kernels", engineKind] as const) : (["kernels"] as const),
  remoteKernels: (
    mirrorUrl?: string | null,
    proxyId?: string | null,
    engineKind?: EngineKind | null,
    sourceRepo?: string | null
  ) =>
    [
      "remoteKernels",
      mirrorUrl ?? "",
      proxyId ?? "",
      engineKind ?? "camoufox",
      sourceRepo ?? "",
    ] as const,
  remoteKernelsAll: ["remoteKernels"] as const,

  extensions: ["extensions"] as const,
  extensionIntegrity: (id: string) => ["extensionIntegrity", id] as const,
  extensionIntegrityAll: ["extensionIntegrity"] as const,
  trash: ["trash"] as const,

  settings: ["settings"] as const,
  generalSettingsWrite: ["settings", "general", "write"] as const,
  geoipStatus: ["geoipStatus"] as const,
  backups: ["backups"] as const,

  localApiStatus: ["localApiStatus"] as const,
  agentKeys: ["agentKeys"] as const,
  humanTakeovers: (onlyPending = false) =>
    ["humanTakeovers", onlyPending ? "pending" : "all"] as const,
  humanTakeoversAll: ["humanTakeovers"] as const,
  securityAuditLogs: (filter?: AuditLogFilter | null) =>
    filter
      ? (["securityAuditLogs", filter] as const)
      : (["securityAuditLogs"] as const),
  securityAuditLogsAll: ["securityAuditLogs"] as const,

  devicePresets: (targetOs?: TargetOs | null) =>
    ["devicePresets", targetOs ?? "all"] as const,
};
