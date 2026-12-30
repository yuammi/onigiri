import {
  commands,
  type WorkItem, type ChatRequest,
  type AccountTotpEntry,
  type AgentKeyRecord,
  type AppBootstrap,
  type AppError,
  type AssignProxyResult,
  type AuditLogFilter,
  type BackupInfo,
  type BatchImportProxyResult,
  type BlindFillAccountRequest,
  type BlindFillAccountResponse,
  type CfmpExportSummary,
  type ChromiumDialect,
  type CleanCacheResult,
  type CleanupTrashResult,
  type CloneProfileOptions,
  type CookieFormat,
  type CookieImportMode,
  type CookieImportStats,
  type CreateAgentKeyRequest,
  type CreatedAgentKeyResponse,
  type CreateProfileRequest,
  type DevicePresetSummary,
  type EngineKind,
  type ExportProfileArchiveOptions,
  type ExtensionIntegrityStatus,
  type ExtensionRecord,
  type FingerprintPreflightPreview,
  type GeneralSettings,
  type GeoIpStatus,
  type Group,
  type GroupWithCount,
  type HumanTakeoverRequest,
  type ImportProfileArchiveResponse,
  type KernelRecord,
  type KernelUaSynced,
  type KillAllAgentsResult,
  type LaunchOptions,
  type LaunchProfileResponse,
  type ListProfilesFilter,
  type LocalApiStatusResponse,
  type ParsedOtpAuth,
  type Profile,
  type ProfileAccount,
  type ProfileDetailResponse,
  type ProfileDiskUsage,
  type ProfileExtensionState,
  type ProfileListItem,
  type ProxyHealthReport,
  type ProxyNode,
  type ProxyUsage,
  type RemoteKernelRelease,
  type SecurityAuditLogEntry,
  type StorageUsageReport,
  type Tag,
  type TagWithCount,
  type TargetOs,
  type TrashProfileEntry,
  type UpdateProfileRequest,
  type UpdateSettingsPatch,
  type UpsertGroupRequest,
  type UpsertProfileAccountRequest,
  type UpsertProxyRequest,
  type UpsertTagRequest,
  type VaultStatus,
} from "./bindings";
import {
  normalizeToCfmAppError,
  type IpcResult,
} from "./errors";

export type * from "./bindings";
/** Backward-compatible alias for archive export options. */
export type CfmpExportOptions = ExportProfileArchiveOptions;
export { CfmAppError } from "./errors";
export type { IpcResult } from "./errors";

export async function unwrapIpc<T>(
  call: Promise<IpcResult<T, AppError>>
): Promise<T> {
  try {
    const res = await call;
    if (res.status === "ok") {
      return res.data;
    }
    throw normalizeToCfmAppError(res.error);
  } catch (err) {
    throw normalizeToCfmAppError(err);
  }
}

export async function unwrapVoidIpc(
  call: Promise<IpcResult<null, AppError>>
): Promise<void> {
  await unwrapIpc(call);
}

/**
 * Unified typed IPC client wrapping all 76 Tauri commands from `bindings.ts`.
 * Every method unwraps `{ status: "ok", data } | { status: "error", error }`
 * and throws a normalized `CfmAppError` on failure.
 */
export const api = {
  runWork: (id: string, items: WorkItem[]) => commands.runWork(id, items),
  workHistory: () => commands.workHistory(),
  cancelWork: (id: string) => commands.cancelWork(id),
  readMigrationSheet: (path: string | null, text: string) => commands.readMigrationSheet(path, text),
  assistantChat: (input: ChatRequest) => commands.assistantChat(input),
  // Bootstrap & Process Lifecycle (1–4)
  getAppBootstrap(): Promise<AppBootstrap> {
    return unwrapIpc(commands.getAppBootstrap());
  },
  getRunningProfileIds(): Promise<string[]> {
    return unwrapIpc(commands.getRunningProfileIds());
  },
  shutdownAllRunningProfiles(): Promise<number> {
    return unwrapIpc(commands.shutdownAllRunningProfiles());
  },
  hideAppToTray(restoreLabel: string, quitLabel: string): Promise<void> {
    return unwrapVoidIpc(commands.hideAppToTray(restoreLabel, quitLabel));
  },
  async confirmAppExit(stopRunning: boolean): Promise<void> {
    try {
      await unwrapVoidIpc(commands.confirmAppExit(stopRunning));
    } catch (err) {
      const appErr = normalizeToCfmAppError(err);
      if (
        appErr.code === "VALIDATION_FAILED" &&
        appErr.params.field === "cmd" &&
        appErr.params.reason === "unknown_command"
      ) {
        if (stopRunning) {
          await unwrapIpc(commands.shutdownAllRunningProfiles());
        }
        return;
      }
      throw appErr;
    }
  },

  // Vault & Master Password (5–11)
  getVaultStatus(): Promise<VaultStatus> {
    return unwrapIpc(commands.getVaultStatus());
  },
  unlockVault(password: string): Promise<VaultStatus> {
    return unwrapIpc(commands.unlockVault(password));
  },
  lockVault(): Promise<VaultStatus> {
    return unwrapIpc(commands.lockVault());
  },
  enableMasterPassword(password: string): Promise<VaultStatus> {
    return unwrapIpc(commands.enableMasterPassword(password));
  },
  changeMasterPassword(current: string, next: string): Promise<VaultStatus> {
    return unwrapIpc(commands.changeMasterPassword(current, next));
  },
  disableMasterPassword(current: string): Promise<VaultStatus> {
    return unwrapIpc(commands.disableMasterPassword(current));
  },
  setIdleLockMinutes(minutes: number | null): Promise<VaultStatus> {
    return unwrapIpc(commands.setIdleLockMinutes(minutes));
  },

  // Profiles (12–20)
  listProfiles(
    filter: ListProfilesFilter | null = null
  ): Promise<ProfileListItem[]> {
    return unwrapIpc(commands.listProfiles(filter));
  },
  getProfileDetail(id: string): Promise<ProfileDetailResponse> {
    return unwrapIpc(commands.getProfileDetail(id));
  },
  createProfile(req: CreateProfileRequest): Promise<ProfileDetailResponse> {
    return unwrapIpc(commands.createProfile(req));
  },
  updateProfile(
    id: string,
    req: UpdateProfileRequest
  ): Promise<ProfileDetailResponse> {
    return unwrapIpc(commands.updateProfile(id, req));
  },
  cloneProfile(
    id: string,
    opts: CloneProfileOptions | null = null
  ): Promise<ProfileDetailResponse> {
    return unwrapIpc(commands.cloneProfile(id, opts));
  },
  moveProfileToTrash(id: string): Promise<void> {
    return unwrapVoidIpc(commands.moveProfileToTrash(id));
  },
  launchProfile(
    id: string,
    opts: LaunchOptions | null = null
  ): Promise<LaunchProfileResponse> {
    return unwrapIpc(commands.launchProfile(id, opts));
  },
  stopProfile(id: string): Promise<void> {
    return unwrapVoidIpc(commands.stopProfile(id));
  },
  assignProfileProxy(
    profileId: string,
    proxyId: string | null
  ): Promise<AssignProxyResult> {
    return unwrapIpc(commands.assignProfileProxy(profileId, proxyId));
  },

  // Profile Accounts & 2FA TOTP (21–26)
  listProfileAccounts(profileId: string): Promise<ProfileAccount[]> {
    return unwrapIpc(commands.listProfileAccounts(profileId));
  },
  upsertProfileAccount(
    req: UpsertProfileAccountRequest
  ): Promise<ProfileAccount> {
    return unwrapIpc(commands.upsertProfileAccount(req));
  },
  deleteProfileAccount(accountId: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteProfileAccount(accountId));
  },
  revealAccountSecretNotes(accountId: string): Promise<string | null> {
    return unwrapIpc(commands.revealAccountSecretNotes(accountId));
  },
  getProfileTotpCodes(profileIds: string[]): Promise<AccountTotpEntry[]> {
    return unwrapIpc(commands.getProfileTotpCodes(profileIds));
  },
  parseOtpauthUri(uri: string): Promise<ParsedOtpAuth> {
    return unwrapIpc(commands.parseOtpauthUri(uri));
  },

  // Fingerprint & Preflight (27–28)
  listDevicePresets(
    targetOs: TargetOs | null = null
  ): Promise<DevicePresetSummary[]> {
    return unwrapIpc(commands.listDevicePresets(targetOs));
  },
  previewFingerprintPreflight(
    profileId: string
  ): Promise<FingerprintPreflightPreview> {
    return unwrapIpc(commands.previewFingerprintPreflight(profileId));
  },

  // Native Cookies (29–30)
  importProfileCookies(
    profileId: string,
    format: CookieFormat,
    mode: CookieImportMode,
    content: string
  ): Promise<CookieImportStats> {
    return unwrapIpc(
      commands.importProfileCookies(profileId, format, mode, content)
    );
  },
  exportProfileCookies(
    profileId: string,
    format: CookieFormat
  ): Promise<string> {
    return unwrapIpc(commands.exportProfileCookies(profileId, format));
  },

  // .onp Profile Archives (31–32)
  exportProfileArchive(
    profileId: string,
    destPath: string,
    password: string | null = null,
    opts: ExportProfileArchiveOptions | null = null
  ): Promise<CfmpExportSummary> {
    return unwrapIpc(
      commands.exportProfileArchive(profileId, destPath, password, opts)
    );
  },
  importProfileArchive(
    srcPath: string,
    password: string | null = null
  ): Promise<ImportProfileArchiveResponse> {
    return unwrapIpc(commands.importProfileArchive(srcPath, password));
  },

  // Storage Usage & Safe Cache Cleanup (33–35)
  inspectStorageUsage(): Promise<StorageUsageReport> {
    return unwrapIpc(commands.inspectStorageUsage());
  },
  inspectProfileDiskUsage(profileId: string): Promise<ProfileDiskUsage> {
    return unwrapIpc(commands.inspectProfileDiskUsage(profileId));
  },
  cleanProfileCache(profileId: string): Promise<CleanCacheResult> {
    return unwrapIpc(commands.cleanProfileCache(profileId));
  },

  // Groups (33–35)
  listGroups(): Promise<GroupWithCount[]> {
    return unwrapIpc(commands.listGroups());
  },
  upsertGroup(req: UpsertGroupRequest): Promise<Group> {
    return unwrapIpc(commands.upsertGroup(req));
  },
  deleteGroup(id: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteGroup(id));
  },

  // Tags (36–38)
  listTags(): Promise<TagWithCount[]> {
    return unwrapIpc(commands.listTags());
  },
  upsertTag(req: UpsertTagRequest): Promise<Tag> {
    return unwrapIpc(commands.upsertTag(req));
  },
  deleteTag(id: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteTag(id));
  },

  // Proxies (39–45)
  listProxies(): Promise<ProxyNode[]> {
    return unwrapIpc(commands.listProxies());
  },
  upsertProxy(req: UpsertProxyRequest): Promise<ProxyNode> {
    return unwrapIpc(commands.upsertProxy(req));
  },
  deleteProxy(id: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteProxy(id));
  },
  batchImportProxies(rawText: string): Promise<BatchImportProxyResult> {
    return unwrapIpc(commands.batchImportProxies(rawText));
  },
  checkProxy(id: string): Promise<ProxyHealthReport> {
    return unwrapIpc(commands.checkProxy(id));
  },
  checkAllProxies(): Promise<ProxyHealthReport[]> {
    return unwrapIpc(commands.checkAllProxies());
  },
  getProxyUsage(id: string): Promise<ProxyUsage> {
    return unwrapIpc(commands.getProxyUsage(id));
  },

  // Kernels — Camoufox & Chromium (49–56)
  listInstalledKernels(
    engineKind: EngineKind | null = null
  ): Promise<KernelRecord[]> {
    return unwrapIpc(commands.listInstalledKernels(engineKind));
  },
  fetchRemoteKernels(
    mirrorUrl: string | null = null,
    proxyId: string | null = null,
    engineKind: EngineKind | null = null,
    sourceRepo: string | null = null
  ): Promise<RemoteKernelRelease[]> {
    return unwrapIpc(
      commands.fetchRemoteKernels(mirrorUrl, proxyId, engineKind, sourceRepo)
    );
  },
  downloadKernel(
    version: string,
    mirrorUrl: string | null = null,
    proxyId: string | null = null,
    engineKind: EngineKind | null = null,
    sourceRepo: string | null = null
  ): Promise<KernelRecord> {
    return unwrapIpc(
      commands.downloadKernel(
        version,
        mirrorUrl,
        proxyId,
        engineKind,
        sourceRepo
      )
    );
  },
  cancelKernelDownload(version: string): Promise<boolean> {
    return unwrapIpc(commands.cancelKernelDownload(version));
  },
  importOfflineKernel(
    zipPath: string,
    versionOverride: string | null = null,
    engineKind: EngineKind | null = null,
    dialect: ChromiumDialect | null = null
  ): Promise<KernelRecord> {
    return unwrapIpc(
      commands.importOfflineKernel(zipPath, versionOverride, engineKind, dialect)
    );
  },
  registerCustomKernel(
    binaryPath: string,
    dialect: ChromiumDialect,
    label: string | null = null
  ): Promise<KernelRecord> {
    return unwrapIpc(commands.registerCustomKernel(binaryPath, dialect, label));
  },
  setActiveKernel(
    version: string,
    engineKind: EngineKind | null = null
  ): Promise<KernelUaSynced> {
    return unwrapIpc(commands.setActiveKernel(version, engineKind));
  },
  deleteKernel(version: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteKernel(version));
  },

  // Extensions & Integrity (57–65)
  listExtensions(): Promise<ExtensionRecord[]> {
    return unwrapIpc(commands.listExtensions());
  },
  importExtensionXpi(xpiPath: string): Promise<ExtensionRecord> {
    return unwrapIpc(commands.importExtensionXpi(xpiPath));
  },
  importChromiumExtension(path: string): Promise<ExtensionRecord> {
    return unwrapIpc(commands.importChromiumExtension(path));
  },
  setExtensionDefault(id: string, enabled: boolean): Promise<ExtensionRecord> {
    return unwrapIpc(commands.setExtensionDefault(id, enabled));
  },
  setExtensionStrictIntegrity(
    id: string,
    strictIntegrity: boolean
  ): Promise<ExtensionRecord> {
    return unwrapIpc(
      commands.setExtensionStrictIntegrity(id, strictIntegrity)
    );
  },
  trustExtensionHash(id: string): Promise<ExtensionRecord> {
    return unwrapIpc(commands.trustExtensionHash(id));
  },
  verifyExtensionIntegrity(id: string): Promise<ExtensionIntegrityStatus> {
    return unwrapIpc(commands.verifyExtensionIntegrity(id));
  },
  deleteExtension(id: string): Promise<void> {
    return unwrapVoidIpc(commands.deleteExtension(id));
  },
  setProfileExtensions(
    profileId: string,
    extensionIds: string[],
    uboEnabled: boolean | null = null
  ): Promise<ProfileExtensionState> {
    return unwrapIpc(
      commands.setProfileExtensions(profileId, extensionIds, uboEnabled)
    );
  },

  // Trash (58–62)
  listTrashProfiles(): Promise<TrashProfileEntry[]> {
    return unwrapIpc(commands.listTrashProfiles());
  },
  restoreTrashProfile(id: string): Promise<Profile> {
    return unwrapIpc(commands.restoreTrashProfile(id));
  },
  purgeTrashProfile(id: string): Promise<void> {
    return unwrapVoidIpc(commands.purgeTrashProfile(id));
  },
  emptyTrash(): Promise<number> {
    return unwrapIpc(commands.emptyTrash());
  },
  cleanupExpiredTrash(): Promise<CleanupTrashResult> {
    return unwrapIpc(commands.cleanupExpiredTrash());
  },

  // Settings, GeoIP & Backups (71–76)
  getSettings(): Promise<GeneralSettings> {
    return unwrapIpc(commands.getSettings());
  },
  updateSettings(patch: UpdateSettingsPatch): Promise<GeneralSettings> {
    return unwrapIpc(commands.updateSettings(patch));
  },
  getGeoipStatus(): Promise<GeoIpStatus> {
    return unwrapIpc(commands.getGeoipStatus());
  },
  importGeoipMmdb(srcPath: string): Promise<GeoIpStatus> {
    return unwrapIpc(commands.importGeoipMmdb(srcPath));
  },
  async openRecoveryCenter(): Promise<void> {
    await unwrapIpc(commands.openRecoveryCenter());
  },
  recoveryCatalog() {
    return unwrapIpc(commands.recoveryCatalog());
  },
  recoveryPreview(name: string) {
    return unwrapIpc(commands.recoveryPreview(name));
  },
  recoveryRestore(name: string, token: string) {
    return unwrapIpc(commands.recoveryRestore(name, token));
  },
  async recoveryReopen(): Promise<void> {
    await unwrapIpc(commands.recoveryReopen());
  },
  listDbBackups(): Promise<BackupInfo[]> {
    return unwrapIpc(commands.listDbBackups());
  },
  createDbBackupNow(): Promise<BackupInfo> {
    return unwrapIpc(commands.createDbBackupNow());
  },

  // Zero-Trust Agents, Loopback Local API & Blind Vault (77–86)
  getLocalApiStatus(): Promise<LocalApiStatusResponse> {
    return unwrapIpc(commands.getLocalApiStatus());
  },
  setLocalApiConfig(
    enabled: boolean,
    port: number
  ): Promise<LocalApiStatusResponse> {
    return unwrapIpc(commands.setLocalApiConfig(enabled, port));
  },
  listAgentKeys(): Promise<AgentKeyRecord[]> {
    return unwrapIpc(commands.listAgentKeys());
  },
  createAgentKey(req: CreateAgentKeyRequest): Promise<CreatedAgentKeyResponse> {
    return unwrapIpc(commands.createAgentKey(req));
  },
  revokeAgentKey(id: string): Promise<void> {
    return unwrapVoidIpc(commands.revokeAgentKey(id));
  },
  listSecurityAuditLogs(
    filter: AuditLogFilter | null = null
  ): Promise<SecurityAuditLogEntry[]> {
    return unwrapIpc(commands.listSecurityAuditLogs(filter));
  },
  listHumanTakeovers(
    onlyPending: boolean | null = null
  ): Promise<HumanTakeoverRequest[]> {
    return unwrapIpc(commands.listHumanTakeovers(onlyPending));
  },
  resolveHumanTakeover(
    id: string,
    approve: boolean,
    stopProfileOnReject: boolean | null = null
  ): Promise<HumanTakeoverRequest> {
    return unwrapIpc(
      commands.resolveHumanTakeover(id, approve, stopProfileOnReject)
    );
  },
  killAllAgents(
    revokeKeys: boolean | null = null
  ): Promise<KillAllAgentsResult> {
    return unwrapIpc(commands.killAllAgents(revokeKeys));
  },
  blindFillProfileAccount(
    profileId: string,
    req: BlindFillAccountRequest
  ): Promise<BlindFillAccountResponse> {
    return unwrapIpc(commands.blindFillProfileAccount(profileId, req));
  },
};
