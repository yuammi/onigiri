import { useWork } from "@/features/work/context";
import { ProfileGrid } from "./ProfileGrid";
import { LoadingStatus } from "@/components/ui/LoadingStatus";
import { LaunchIssue } from "./LaunchIssue";
import { DistinctName } from "@/components/ui/DistinctName";
import { TotpClock } from "./TotpClock";
import { ViewModeSwitch } from "@/components/ui/ViewModeSwitch";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { ProfileWorkspace } from "./ProfileWorkspace";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Archive,
  Bookmark,
  ListFilter,
  ClipboardCopy,
  Cookie,
  Copy,
  Download,
  FolderInput,
  HelpCircle,
  MoreHorizontal,
  Pencil,
  Pin,
  PinOff,
  Play,
  Plus,
  RotateCw,
  Search,
  SlidersHorizontal,
  Tags,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { siFirefoxbrowser, siGooglechrome } from "simple-icons";
import { profileColor } from "@/components/ui/ProfileAvatar";
import { useTranslation } from "react-i18next";
import { KernelOnboardingBanner } from "@/components/layout";
import {
  Badge,
  Button,
  ConfirmDialog,
  ContextMenu,
  ContextMenuCheckboxItem,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuShortcut,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
  ContextMenuTrigger,
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  Input,
  LaunchControl,
  Popover,
  SegmentedChoice,
  SearchField,
  PopoverContent,
  PopoverTrigger,
  ProfileAvatar,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import {
  api,
  type AccountTotpEntry,
  type AppBootstrap,
  type EngineKind,
  type ListProfilesFilter,
  type ProfileListItem,
  type ProfileRuntimeStatus,
  type ProxyNode,
  type Tag,
} from "@/lib/api";
import type { ClampingWarning } from "@/lib/bindings";
import { cn } from "@/lib/cn";
import {
  canForceIgnoreError,
  formatAppError,
  isNotInTrashError,
  isPreflightError,
  isProfileNotFoundError,
  isVaultLockedError,
  normalizeToCfmAppError,
  type CfmAppError,
} from "@/lib/errors";
import { formatOsLabel } from "@/lib/format";
import { resolveMissingKernelContext } from "@/lib/kernelReleases";
import { writeClipboardText } from "@/lib/platform";
import {
  matchesProfileQuery,
  parseProfileQuery,
  PROFILE_SEARCH_EXAMPLES,
  PROFILE_SEARCH_FIELDS,
  type ProfileQueryContext,
  type ProfileQueryProxyInfo,
} from "@/lib/profileSearch";
import { queryKeys } from "@/lib/queryKeys";
import { formatShortcutLabel } from "@/lib/shortcuts";
import {
  GRID_HIDEABLE_COLUMNS,
  invertIdSelection,
  LIST_HIDEABLE_COLUMNS,
  pinnedFirst,
  selectIdRange,
  TABLE_VIEW_LIMIT,
  type ProfileColumnId,
} from "@/lib/tablePrefs";
import {
  useUiStore,
  type MissingKernelPromptState,
} from "@/stores/uiStore";
import { BulkEditDialog } from "./BulkEditDialog";
import { CloneProfileDialog } from "./CloneProfileDialog";
import { CookieModal } from "./CookieModal";
import { ExportImportModal } from "./ExportImportModal";
import { LaunchPreflightDialog } from "./LaunchPreflightDialog";
import { ProfileDrawer } from "./ProfileDrawer";
import { ProfileFloatingDock } from "./ProfileFloatingDock";
import { ProfileWelcome } from "./ProfileWelcome";
import {
  ProxyCapsulePopover,
  type ProxyBindingSummary,
} from "./ProxyCapsulePopover";
import { ProxyDistributionDialog } from "./ProxyDistributionDialog";
import { QuickCreateProfileModal } from "./QuickCreateProfileModal";
import { TotpCell } from "./TotpCell";

export interface ProfilesViewProps {
  bootstrap: AppBootstrap;
}

const SENTINEL_ALL = "__all__";

function EngineLabel({ profile, issue }: { profile: ProfileListItem; issue?: CfmAppError }) {
  const { t } = useTranslation();
  const chromium = profile.engine_kind === "chromium";
  return (
    <span
      data-testid={`profile-engine-badge-${profile.id}`}
      className="relative inline-flex shrink-0 items-center gap-1.5 text-[12.5px] font-medium text-text-secondary"
    >
      {issue && <LaunchIssue id={profile.id} error={issue} />}
      <span className={issue ? "invisible contents" : "contents"}>
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          className="size-[15px]"
          fill={chromium ? "#5284ce" : "#dd7043"}
        >
          <path d={chromium ? siGooglechrome.path : siFirefoxbrowser.path} />
        </svg>
        {t(chromium ? "engines.chromium" : "engines.camoufox")}
      </span>
    </span>
  );
}

const BULK_CONFIRM_THRESHOLD = 10;
const GROUP_COLORS = [
  "#2563EB",
  "#16A34A",
  "#D97706",
  "#DC2626",
  "#7C3AED",
  "#0891B2",
];

function isInteractiveCardTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return (
    target.closest(
      'button, a, input, textarea, select, [role="checkbox"], [role="combobox"], [role="menuitem"], [data-no-dblclick="true"]'
    ) !== null
  );
}

export function ProfilesView({ bootstrap }: ProfilesViewProps) {
  const work = useWork();
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const selectedGroupId = useUiStore((s) => s.selectedGroupId);
  const selectedTagId = useUiStore((s) => s.selectedTagId);
  const selectedEngineKind = useUiStore((s) => s.selectedEngineKind);
  const searchQuery = useUiStore((s) => s.searchQuery);
  const profilesViewMode = useUiStore((s) => s.profilesViewMode);
  const setProfilesViewMode = useUiStore((s) => s.setProfilesViewMode);
  const tablePrefs = useUiStore((s) => s.profileTablePrefs);
  const setProfileDensity = useUiStore((s) => s.setProfileDensity);
  const toggleProfileColumn = useUiStore((s) => s.toggleProfileColumn);
  const resetProfileColumns = useUiStore((s) => s.resetProfileColumns);
  const toggleProfilePins = useUiStore((s) => s.toggleProfilePins);
  const saveProfileView = useUiStore((s) => s.saveProfileView);
  const applyProfileView = useUiStore((s) => s.applyProfileView);
  const deleteProfileView = useUiStore((s) => s.deleteProfileView);
  const setSelectedGroupId = useUiStore((s) => s.setSelectedGroupId);
  const setSelectedTagId = useUiStore((s) => s.setSelectedTagId);
  const setSelectedEngineKind = useUiStore((s) => s.setSelectedEngineKind);
  const setSearchQuery = useUiStore((s) => s.setSearchQuery);
  const clearProfileFilters = useUiStore((s) => s.clearProfileFilters);

  const openQuickCreateModal = useUiStore((s) => s.openQuickCreateModal);
  const openEditProfileDrawer = useUiStore((s) => s.openEditProfileDrawer);
  const openCookieModal = useUiStore((s) => s.openCookieModal);
  const openCloneModal = useUiStore((s) => s.openCloneModal);
  const openExportModal = useUiStore((s) => s.openExportModal);
  const openImportModal = useUiStore((s) => s.openImportModal);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const openLaunchPreflight = useUiStore((s) => s.openLaunchPreflight);
  const openMissingKernelPrompt = useUiStore((s) => s.openMissingKernelPrompt);
  const launchPreflightProfileId = useUiStore(
    (s) => s.launchPreflight?.profileId ?? null
  );

  const cookieModalProfileId = useUiStore((s) => s.cookieModalProfileId);
  const cloneModalProfileId = useUiStore((s) => s.cloneModalProfileId);
  const exportImportModal = useUiStore((s) => s.exportImportModal);

  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const setProfileLiveStatus = useUiStore((s) => s.setProfileLiveStatus);
  const flashingProfileIds = useUiStore((s) => s.flashingProfileIds);
  const crashedProfile = useUiStore((s) => s.crashedProfile);
  const setCrashedProfile = useUiStore((s) => s.setCrashedProfile);
  const kernelDownload = useUiStore((s) => s.kernelDownload);
  const pushToast = useUiStore((s) => s.pushToast);

  // Create / Rename / Delete Group state
  const [groupDialogOpen, setGroupDialogOpen] = React.useState(false);
  const [editingGroupId, setEditingGroupId] = React.useState<string | null>(null);
  const [groupName, setGroupName] = React.useState("");
  const [groupColor, setGroupColor] = React.useState<string | null>(GROUP_COLORS[0]);
  const [groupError, setGroupError] = React.useState<string | null>(null);
  const [groupToDelete, setGroupToDelete] = React.useState<{
    id: string;
    name: string;
  } | null>(null);

  // Inline F2 rename state
  const [renamingId, setRenamingId] = React.useState<string | null>(null);
  const [renameDraft, setRenameDraft] = React.useState("");
  const renameSavingRef = React.useRef(false);

  // Batch multi-select state (supports Shift+click range + Escape clear)
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  const lastClickedIdRef = React.useRef<string | null>(null);
  const launchIssues = useUiStore((s) => s.launchIssues);
  const setLaunchIssue = useUiStore((s) => s.setLaunchIssue);
  const [batchProgress, setBatchProgress] = React.useState<string>();
  const [batchBusy, setBatchBusy] = React.useState(false);
  const [bulkConfirm, setBulkConfirm] = React.useState<{
    kind: "launch" | "stop";
    targets: ProfileListItem[];
  } | null>(null);
  const searchInputRef = React.useRef<HTMLInputElement>(null);
  const applyingExample = React.useRef(false);
  const [searchHelpOpen, setSearchHelpOpen] = React.useState(false);
  const [viewsPopoverOpen, setViewsPopoverOpen] = React.useState(false);
  const [newViewName, setNewViewName] = React.useState("");
  const [bulkEditOpen, setBulkEditOpen] = React.useState(false);
  const [proxyDistOpen, setProxyDistOpen] = React.useState(false);

  const upsertGroupMutation = useMutation({
    mutationFn: () =>
      api.upsertGroup({
        id: editingGroupId ?? undefined,
        name: groupName.trim(),
        color: groupColor,
      }),
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      if (!editingGroupId) {
        setSelectedGroupId(saved.id);
      }
      setGroupDialogOpen(false);
      setEditingGroupId(null);
      setGroupName("");
      setGroupError(null);
    },
    onError: (err) => {
      setGroupError(formatAppError(t, err));
    },
  });

  const deleteGroupMutation = useMutation({
    mutationFn: (id: string) => api.deleteGroup(id),
    onSuccess: (_data, deletedId) => {
      if (selectedGroupId === deletedId) {
        setSelectedGroupId(null);
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      setGroupToDelete(null);
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
      setGroupToDelete(null);
    },
  });

  // Debounced search query for backend listProfiles filtering
  const [debouncedSearch, setDebouncedSearch] = React.useState(searchQuery);
  React.useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchQuery.trim());
    }, 50);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const parsedQuery = React.useMemo(
    () => parseProfileQuery(debouncedSearch),
    [debouncedSearch]
  );

  const hasActiveFilters = Boolean(
    debouncedSearch || selectedGroupId || selectedTagId || selectedEngineKind
  );

  const filter = React.useMemo<ListProfilesFilter | null>(() => {
    if (!hasActiveFilters) return null;
    return {
      search: parsedQuery.hasStructuredTerms ? null : debouncedSearch || null,
      group_id: selectedGroupId,
      tag_id: selectedTagId,
      engine_kind: selectedEngineKind,
    };
  }, [
    hasActiveFilters,
    parsedQuery.hasStructuredTerms,
    debouncedSearch,
    selectedGroupId,
    selectedTagId,
    selectedEngineKind,
  ]);

  const profilesQuery = useQuery({
    queryKey: queryKeys.profiles(filter),
    queryFn: () => api.listProfiles(filter),
  });

  const unfilteredProfilesQuery = useQuery({
    queryKey: queryKeys.profiles(null),
    queryFn: () => api.listProfiles(null),
    enabled: hasActiveFilters,
  });

  const proxiesQuery = useQuery({
    queryKey: queryKeys.proxies,
    queryFn: () => api.listProxies(),
  });

  const groupsQuery = useQuery({
    queryKey: queryKeys.groups,
    queryFn: () => api.listGroups(),
  });

  const tagsQuery = useQuery({
    queryKey: queryKeys.tags,
    queryFn: () => api.listTags(),
  });

  const rawProfiles = profilesQuery.data ?? [];
  const kernelsQuery = useQuery({
    queryKey: queryKeys.kernels,
    queryFn: () => api.listInstalledKernels(),
    enabled: bulkEditOpen || rawProfiles.some((p) => Boolean(p.kernel_version)),
  });

  const installedKernels = React.useMemo(
    () => kernelsQuery.data ?? [],
    [kernelsQuery.data]
  );

  // A pinned kernel may be installed without being active. An unavailable
  // inventory is inconclusive, so let launch perform its usual backend checks.
  const missingKernels = React.useMemo(() => {
    const missing = new Map<string, MissingKernelPromptState>();
    for (const profile of profilesQuery.data ?? []) {
      const engine = profile.engine_kind ?? "camoufox";
      const active = engine === "chromium" ? bootstrap.active_chromium_kernel : bootstrap.active_kernel;
      const version = profile.kernel_version;
      if (version) {
        if (active?.version === version || !kernelsQuery.isSuccess || kernelsQuery.isFetching) continue;
        if (installedKernels.some((k) => (k.engine_kind ?? "camoufox") === engine && k.version === version)) continue;
      } else if (active) {
        continue;
      }
      missing.set(profile.id, {
        engine,
        profileId: profile.id,
        profileName: profile.name,
        errorCode: version ? "KERNEL_NOT_FOUND" : "KERNEL_NOT_INSTALLED",
        missingVersion: version ?? null,
      });
    }
    return missing;
  }, [profilesQuery.data, bootstrap.active_kernel, bootstrap.active_chromium_kernel,
    kernelsQuery.isSuccess, kernelsQuery.isFetching, installedKernels]);

  const installHint = (profileId: string) => {
    const missing = missingKernels.get(profileId);
    if (!missing) return undefined;
    const engine = t(`engines.${missing.engine}`);
    return missing.missingVersion
      ? t("profiles.installPinnedHint", { engine, version: missing.missingVersion })
      : t("profiles.installKernelHint", { engine });
  };

  const allProfiles = hasActiveFilters
    ? (unfilteredProfilesQuery.data ?? rawProfiles)
    : rawProfiles;
  const proxies = proxiesQuery.data ?? [];
  const groups = groupsQuery.data ?? [];
  const tags = tagsQuery.data ?? [];

  const flatTags = React.useMemo(
    () => tags.map((item) => item.tag),
    [tags]
  );

  const groupById = React.useMemo(() => {
    const map = new Map<string, { name: string; color: string | null }>();
    for (const item of groups) {
      map.set(item.group.id, {
        name: item.group.name,
        color: item.group.color ?? null,
      });
    }
    return map;
  }, [groups]);

  const groupNames = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const item of groups) map.set(item.group.id, item.group.name);
    return map;
  }, [groups]);

  const tagNames = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const item of tags) map.set(item.tag.id, item.tag.name);
    return map;
  }, [tags]);

  const queryProxies = React.useMemo(() => {
    const map = new Map<string, ProfileQueryProxyInfo>();
    for (const p of proxies) {
      map.set(p.id, {
        name: p.name,
        host: p.host,
        country: p.last_country,
      });
    }
    return map;
  }, [proxies]);

  const pinnedSet = React.useMemo(
    () => new Set(tablePrefs.pinnedIds),
    [tablePrefs.pinnedIds]
  );

  const hiddenCols = React.useMemo(
    () => new Set<ProfileColumnId>(tablePrefs.hiddenColumns),
    [tablePrefs.hiddenColumns]
  );

  const isCompact = tablePrefs.density === "compact";

  const activeHideableColumns =
    profilesViewMode === "grid"
      ? GRID_HIDEABLE_COLUMNS
      : LIST_HIDEABLE_COLUMNS;
  const hiddenFields = activeHideableColumns.filter((col) => hiddenCols.has(col));
  const fieldsLabel = profilesViewMode === "grid"
    ? t("profiles.display.cardFields")
    : t("profiles.display.columns");
  const displaySummary = [
    t(`profiles.display.${tablePrefs.density}`),
    hiddenFields.length > 0 && t("profiles.display.hidden", {
      fields: hiddenFields.map((col) => t(`profiles.columns.${col}`)).join(", "),
    }),
  ].filter(Boolean).join(" · ");

  const profiles = React.useMemo(() => {
    let matched = rawProfiles;
    if (parsedQuery.hasStructuredTerms) {
      const ctx: ProfileQueryContext = {
        liveStatuses,
        groupNames,
        tagNames,
        proxies: queryProxies,
      };
      matched = rawProfiles.filter((item) =>
        matchesProfileQuery(item, parsedQuery, ctx)
      );
    }
    return pinnedFirst(matched, (p) => p.id, pinnedSet);
  }, [
    rawProfiles,
    parsedQuery,
    liveStatuses,
    groupNames,
    tagNames,
    queryProxies,
    pinnedSet,
  ]);

  // Prune stale selected IDs when profiles are trashed/removed
  React.useEffect(() => {
    if (selectedIds.size === 0) return;
    const valid = new Set(allProfiles.map((p) => p.id));
    let changed = false;
    const next = new Set<string>();
    for (const id of selectedIds) {
      if (valid.has(id)) next.add(id);
      else changed = true;
    }
    if (changed) setSelectedIds(next);
  }, [allProfiles, selectedIds]);

  // Escape clears multi-selection cleanly when no modal/rename is active
  React.useEffect(() => {
    if (selectedIds.size === 0) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented || renamingId) return;
      if (document.querySelector('[role="dialog"]')) return;
      setSelectedIds(new Set());
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [renamingId, selectedIds.size]);

  const proxyById = React.useMemo(() => {
    const map = new Map<string, ProxyNode>();
    for (const p of proxies) map.set(p.id, p);
    return map;
  }, [proxies]);

  const tagById = React.useMemo(() => {
    const map = new Map<string, Tag>();
    for (const item of tags) map.set(item.tag.id, item.tag);
    return map;
  }, [tags]);

  const proxyBindings = React.useMemo(() => {
    const map = new Map<string, ProxyBindingSummary>();
    for (const profile of allProfiles) {
      if (!profile.proxy_id) continue;
      const existing = map.get(profile.proxy_id);
      if (existing) {
        existing.profileIds.push(profile.id);
        existing.profileNames.push(profile.name);
      } else {
        map.set(profile.proxy_id, {
          profileIds: [profile.id],
          profileNames: [profile.name],
        });
      }
    }
    return map;
  }, [allProfiles]);

  // TOTP refresh at expiry (strictly guarded on vault unlocked, L-020)
  const vaultUnlocked = bootstrap.vault_status.unlocked;
  const totpProfileIds = React.useMemo(
    () => profiles.filter((p) => p.has_totp).map((p) => p.id),
    [profiles]
  );

  const totpQuery = useQuery({
    queryKey: queryKeys.profileTotp(totpProfileIds),
    queryFn: () => api.getProfileTotpCodes(totpProfileIds),
    enabled: vaultUnlocked && totpProfileIds.length > 0,
  });

  const firstExpiry = totpQuery.data?.length
    ? totpQuery.data.reduce((min, entry) => Math.min(min, entry.remaining_seconds), Infinity)
    : null;

  const totpByProfile = React.useMemo(() => {
    const map = new Map<string, AccountTotpEntry>();
    for (const entry of totpQuery.data ?? []) {
      if (!map.has(entry.profile_id)) map.set(entry.profile_id, entry);
    }
    return map;
  }, [totpQuery.data]);

  const getEffectiveStatus = React.useCallback(
    (profile: ProfileListItem): ProfileRuntimeStatus =>
      profile.runtime_status === "external_running"
        ? "external_running"
        : liveStatuses[profile.id] ?? profile.runtime_status,
    [liveStatuses]
  );

  const findProfileStatus = React.useCallback(
    (id: string | null): ProfileRuntimeStatus => {
      if (!id) return "idle";
      const profile = allProfiles.find((p) => p.id === id);
      return profile ? getEffectiveStatus(profile) : liveStatuses[id] ?? "idle";
    },
    [allProfiles, getEffectiveStatus, liveStatuses]
  );

  const findProfileItem = React.useCallback(
    (id: string | null): ProfileListItem | null => {
      if (!id) return null;
      return allProfiles.find((p) => p.id === id) ?? null;
    },
    [allProfiles]
  );

  const [pendingActionIds, setPendingActionIds] = React.useState<
    Record<string, "launch" | "stop" | "trash">
  >({});

  const invalidateAfterProfileMutation = React.useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
    void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
    void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
    void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
    void queryClient.invalidateQueries({ queryKey: queryKeys.trash });
    void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
  }, [queryClient]);

  const handleLaunchProfile = async (
    profileId: string,
    profileName: string,
    previousStatus: ProfileRuntimeStatus = "idle",
    silentToast = false,
    onMissingKernel?: (prompt: MissingKernelPromptState) => void
  ): Promise<boolean> => {
    if (pendingActionIds[profileId] || findProfileStatus(profileId) === "external_running") return false;
    const missing = missingKernels.get(profileId);
    if (missing) {
      (onMissingKernel ?? openMissingKernelPrompt)(missing);
      return false;
    }
    setLaunchIssue(profileId, null);
    setPendingActionIds((prev) => ({ ...prev, [profileId]: "launch" }));
    setProfileLiveStatus(profileId, "starting");
    try {
      const launchRes = await api.launchProfile(profileId, {
        force_ignore_warnings: false,
      });
      setProfileLiveStatus(profileId, "running");
      if (crashedProfile?.profileId === profileId) {
        setCrashedProfile(null);
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runningProfileIds });
      const clampingWarnings: ClampingWarning[] = launchRes?.clamping_warnings ?? [];
      const clampingCount = clampingWarnings.length;
      const extWarnCount = launchRes?.extension_warnings?.length ?? 0;
      if (clampingCount > 0 || extWarnCount > 0) {
        const formatClampingDetail = (warning: ClampingWarning): string => {
          switch (warning.field) {
            case "hardware_concurrency":
            case "cpu_cores":
              return t("profiles.clampingFields.cpuCores", {
                requested: warning.requested,
                clamped: warning.clamped_to,
              });
            case "device_memory":
              return t("profiles.clampingFields.deviceMemory", {
                requested: warning.requested,
                clamped: warning.clamped_to,
              });
            case "screen_width":
            case "screen_height":
              return t("profiles.clampingFields.screenSize", {
                requested: warning.requested,
                clamped: warning.clamped_to,
              });
            case "gpu":
              return t("profiles.clampingFields.gpu");
            default:
              return t("profiles.clampingFields.generic", {
                field: warning.field,
                clamped: warning.clamped_to,
              });
          }
        };
        const clampingDetails = Array.from(
          new Set(clampingWarnings.map(formatClampingDetail))
        ).join(t("profiles.clampingListSeparator"));
        const message =
          clampingCount > 0 && extWarnCount > 0
            ? t("profiles.launchCombinedWarnToast", {
                name: profileName,
                details: clampingDetails,
                extensions: extWarnCount,
              })
            : clampingCount > 0
              ? t("profiles.launchClampingToast", {
                  name: profileName,
                  details: clampingDetails,
                })
              : t("profiles.launchExtensionWarnToast", {
                  name: profileName,
                  count: extWarnCount,
                });
        pushToast({
          title: t("profiles.launchWarningsTitle"),
          message,
          tone: "warning",
          durationMs: 6500,
        });
      } else if (!silentToast && document.hidden) {
        pushToast({ message: t("profiles.launchedToast", { name: profileName }), tone: "success" });
      }
      return true;
    } catch (err) {
      setProfileLiveStatus(profileId, previousStatus);
      const profile = findProfileItem(profileId);
      const appErr = normalizeToCfmAppError(err);
      const missing = resolveMissingKernelContext(
        appErr,
        profile?.engine_kind ?? "camoufox"
      );
      if (missing) {
        const prompt: MissingKernelPromptState = {
          ...missing,
          profileId,
          profileName: profile?.name ?? (profileName || null),
        };
        if (onMissingKernel) {
          onMissingKernel(prompt);
        } else {
          openMissingKernelPrompt(prompt);
        }
      } else if (isPreflightError(appErr)) {
        openLaunchPreflight({
          profileId,
          profileName,
          error: appErr,
          canForceIgnore: canForceIgnoreError(appErr),
        });
      } else if (isVaultLockedError(appErr)) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.vaultStatus });
        pushToast({ message: formatAppError(t, appErr), tone: "warning" });
      } else {
        setLaunchIssue(profileId, appErr);
      }
      return false;
    } finally {
      setPendingActionIds((prev) => {
        const next = { ...prev };
        delete next[profileId];
        return next;
      });
    }
  };

  const handleStopProfile = async (
    profile: ProfileListItem,
    silentToast = false
  ): Promise<boolean> => {
    if (pendingActionIds[profile.id] || getEffectiveStatus(profile) === "external_running") return false;
    setPendingActionIds((prev) => ({ ...prev, [profile.id]: "stop" }));
    setProfileLiveStatus(profile.id, "stopping");
    try {
      await api.stopProfile(profile.id);
      setProfileLiveStatus(profile.id, "idle");
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runningProfileIds });
      if (!silentToast && document.hidden) {
        pushToast({
          message: t("profiles.stoppedToast", { name: profile.name }),
          tone: "default",
        });
      }
      return true;
    } catch (err) {
      setProfileLiveStatus(profile.id, "running");
      pushToast({ message: formatAppError(t, err), tone: "danger" });
      return false;
    } finally {
      setPendingActionIds((prev) => {
        const next = { ...prev };
        delete next[profile.id];
        return next;
      });
    }
  };

  const handleMoveToTrash = async (profile: ProfileListItem) => {
    if (pendingActionIds[profile.id]) return;
    setPendingActionIds((prev) => ({ ...prev, [profile.id]: "trash" }));
    try {
      await api.moveProfileToTrash(profile.id);
      setLaunchIssue(profile.id, null);
      invalidateAfterProfileMutation();
      pushToast({
        message: t("profiles.movedToTrashToast", { name: profile.name }),
        tone: "default",
        durationMs: 6000,
        actionLabel: t("common.undo"),
        tags: ["trash-undo", `trash-undo:${profile.id}`],
        onAction: () => {
          void api
            .restoreTrashProfile(profile.id)
            .then(() => {
              invalidateAfterProfileMutation();
              pushToast({
                message: t("trash.restoredToast", { name: profile.name }),
                tone: "success",
              });
            })
            .catch((err) => {
              invalidateAfterProfileMutation();
              if (isNotInTrashError(err)) {
                pushToast({
                  message: t("trash.alreadyRestoredToast", {
                    name: profile.name,
                  }),
                  tone: "default",
                });
              } else if (isProfileNotFoundError(err)) {
                pushToast({
                  message: t("trash.alreadyPurgedToast", {
                    name: profile.name,
                  }),
                  tone: "warning",
                });
              } else {
                pushToast({ message: formatAppError(t, err), tone: "danger" });
              }
            });
        },
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setPendingActionIds((prev) => {
        const next = { ...prev };
        delete next[profile.id];
        return next;
      });
    }
  };

  const startInlineRename = (profile: ProfileListItem) => {
    setRenamingId(profile.id);
    setRenameDraft(profile.name);
    renameSavingRef.current = false;
  };

  const commitInlineRename = async (profile: ProfileListItem) => {
    if (renameSavingRef.current) return;
    const trimmed = renameDraft.trim();
    setRenamingId(null);
    if (!trimmed || trimmed === profile.name) return;
    renameSavingRef.current = true;
    try {
      await api.updateProfile(profile.id, { name: trimmed });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profile.id),
      });
      pushToast({
        message: t("profiles.renamedToast", { name: trimmed }),
        tone: "success",
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      renameSavingRef.current = false;
    }
  };

  const handleMoveProfileGroup = async (
    profile: ProfileListItem,
    groupId: string | null
  ) => {
    try {
      await api.updateProfile(profile.id, { group_id: groupId });
      invalidateAfterProfileMutation();
      pushToast({
        message: t("profiles.groupUpdatedToast", { name: profile.name }),
        tone: "success",
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    }
  };

  const handleCopyProfileId = (profile: ProfileListItem) => {
    void writeClipboardText(profile.id).then((ok) => {
      pushToast({
        message: ok ? t("common.copied") : t("common.clipboardFailed"),
        tone: ok ? "success" : "danger",
      });
    });
  };

  const visibleIds = React.useMemo(
    () => profiles.map((p) => p.id),
    [profiles]
  );

  const handleToggleSelect = (
    profileId: string,
    checked: boolean,
    shiftKey: boolean
  ) => {
    const anchor = lastClickedIdRef.current;
    lastClickedIdRef.current = profileId;
    setSelectedIds((prev) =>
      selectIdRange(
        visibleIds,
        prev,
        anchor,
        profileId,
        checked,
        shiftKey
      )
    );
  };

  const handleInvertSelection = () => {
    setSelectedIds((prev) => invertIdSelection(visibleIds, prev));
  };

  const handleSaveView = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = newViewName.trim();
    if (!trimmed) return;
    const result = saveProfileView(trimmed);
    if (result.ok) {
      setNewViewName("");
      pushToast({
        message: t("profiles.views.savedToast", { name: trimmed }),
        tone: "success",
      });
    } else if (result.reason === "limit") {
      pushToast({
        message: t("profiles.views.limitToast", { max: TABLE_VIEW_LIMIT }),
        tone: "warning",
      });
    }
  };

  const allVisibleSelected =
    profiles.length > 0 && profiles.every((p) => selectedIds.has(p.id));

  const selectedProfiles = React.useMemo(
    () => allProfiles.filter((p) => selectedIds.has(p.id)),
    [allProfiles, selectedIds]
  );

  const visibleIdSet = React.useMemo(
    () => new Set(profiles.map((p) => p.id)),
    [profiles]
  );

  const hiddenSelectedCount = React.useMemo(() => {
    let count = 0;
    for (const id of selectedIds) {
      if (!visibleIdSet.has(id)) count += 1;
    }
    return count;
  }, [selectedIds, visibleIdSet]);

  const selectedIdleProfiles = React.useMemo(
    () =>
      selectedProfiles.filter((p) => {
        const s = getEffectiveStatus(p);
        return s === "idle" || s === "crashed";
      }),
    [getEffectiveStatus, selectedProfiles]
  );

  const selectedRunningProfiles = React.useMemo(
    () => selectedProfiles.filter((p) => getEffectiveStatus(p) === "running"),
    [getEffectiveStatus, selectedProfiles]
  );

  const { totalRunningCount, managedRunningCount } = React.useMemo(() => {
    let managed = 0;
    let external = 0;
    for (const profile of allProfiles) {
      const status = getEffectiveStatus(profile);
      if (status === "running") managed++;
      if (status === "external_running") external++;
    }
    return { totalRunningCount: managed + external, managedRunningCount: managed };
  }, [allProfiles, getEffectiveStatus]);

  const healthyProxyCount = React.useMemo(
    () => proxies.filter((p) => p.health_status === "ok").length,
    [proxies]
  );

  const executeBatchLaunch = async (targets: ProfileListItem[]) => {
    if (work) {
      work.submit(targets.map(({ id }) => ({ kind: "launch", id })), targets.map(p => p.name));
      setSelectedIds(new Set());
      return;
    }
    setBatchBusy(true);
    const succeededIds: string[] = [];
    const missingSummary: {
      first: MissingKernelPromptState | null;
      count: number;
    } = { first: null, count: 0 };
    try {
      for (const [index, p] of targets.entries()) {
        setBatchProgress(t("profiles.dock.batchProgress", { current: index + 1, total: targets.length }));
        const ok = await handleLaunchProfile(
          p.id,
          p.name,
          getEffectiveStatus(p),
          true,
          (prompt) => {
            if (!missingSummary.first) {
              missingSummary.first = prompt;
            }
            missingSummary.count += 1;
          }
        );
        if (ok) {
          succeededIds.push(p.id);
        }
      }
      if (succeededIds.length > 0) {
        if (succeededIds.length === targets.length) pushToast({
          message: t("profiles.dock.launchedManyToast", {
            count: succeededIds.length,
          }),
          tone: "success",
        });
        if (succeededIds.length === targets.length) {
          setSelectedIds(new Set());
        } else {
          setSelectedIds((prev) => {
            const next = new Set(prev);
            for (const id of succeededIds) next.delete(id);
            return next;
          });
        }
      }
      if (succeededIds.length < targets.length && !missingSummary.first) {
        pushToast({
          message: t("profiles.dock.launchIncomplete", { count: targets.length - succeededIds.length }),
          tone: succeededIds.length ? "warning" : "danger",
        });
      }
      if (missingSummary.first) {
        openMissingKernelPrompt({
          ...missingSummary.first,
          failedCount: missingSummary.count,
        });
      }
    } finally {
      setBatchProgress(undefined);
      setBatchBusy(false);
    }
  };

  const executeBatchStop = async (targets: ProfileListItem[]) => {
    if (work) {
      work.submit(targets.map(({ id }) => ({ kind: "stop", id })), targets.map(p => p.name));
      setSelectedIds(new Set());
      return;
    }
    setBatchBusy(true);
    const succeededIds: string[] = [];
    try {
      for (const [index, p] of targets.entries()) {
        setBatchProgress(t("profiles.dock.batchProgress", { current: index + 1, total: targets.length }));
        const ok = await handleStopProfile(p, true);
        if (ok) {
          succeededIds.push(p.id);
        }
      }
      if (succeededIds.length > 0) {
        pushToast({
          message: t("profiles.dock.stoppedManyToast", {
            count: succeededIds.length,
          }),
          tone: "default",
        });
        if (succeededIds.length === targets.length) {
          setSelectedIds(new Set());
        } else {
          setSelectedIds((prev) => {
            const next = new Set(prev);
            for (const id of succeededIds) next.delete(id);
            return next;
          });
        }
      }
    } finally {
      setBatchProgress(undefined);
      setBatchBusy(false);
    }
  };

  const handleBatchLaunch = () => {
    if (selectedIdleProfiles.length === 0) return;
    if (selectedIdleProfiles.length >= BULK_CONFIRM_THRESHOLD) {
      setBulkConfirm({ kind: "launch", targets: selectedIdleProfiles });
      return;
    }
    void executeBatchLaunch(selectedIdleProfiles);
  };

  const handleBatchStop = () => {
    if (selectedRunningProfiles.length === 0) return;
    if (selectedRunningProfiles.length >= BULK_CONFIRM_THRESHOLD) {
      setBulkConfirm({ kind: "stop", targets: selectedRunningProfiles });
      return;
    }
    void executeBatchStop(selectedRunningProfiles);
  };

  const handleBatchMoveGroup = async (groupId: string | null) => {
    if (selectedProfiles.length === 0) return;
    if (work) {
      work.submit(selectedProfiles.map(({id, revision}) => ({
        kind: "edit", id, revision, patch: { group_id: groupId }
      })), selectedProfiles.map(p => p.name));
      setSelectedIds(new Set());
      return;
    }
    setBatchBusy(true);
    const succeededIds: string[] = [];
    try {
      const results = await Promise.allSettled(
        selectedProfiles.map((p) =>
          api.updateProfile(p.id, { group_id: groupId })
        )
      );
      let firstError: unknown = null;
      results.forEach((res, idx) => {
        if (res.status === "fulfilled") {
          const item = selectedProfiles[idx];
          if (item) succeededIds.push(item.id);
        } else if (firstError === null) {
          firstError = res.reason;
        }
      });
      if (succeededIds.length > 0) {
        pushToast({
          message: t("profiles.dock.movedGroupToast", {
            count: succeededIds.length,
          }),
          tone: "success",
        });
        if (succeededIds.length === selectedProfiles.length) {
          setSelectedIds(new Set());
        } else {
          setSelectedIds((prev) => {
            const next = new Set(prev);
            for (const id of succeededIds) next.delete(id);
            return next;
          });
        }
      }
      if (firstError !== null) {
        pushToast({ message: formatAppError(t, firstError), tone: "danger" });
      }
    } finally {
      if (succeededIds.length > 0) {
        invalidateAfterProfileMutation();
      }
      setBatchBusy(false);
    }
  };

  const handleBatchAssignProxy = async (proxyId: string | null) => {
    if (selectedProfiles.length === 0) return;
    if (work) {
      work.submit(selectedProfiles.map(({id, revision}) => ({
        kind: "edit", id, revision, patch: { proxy_id: proxyId }
      })), selectedProfiles.map(p => p.name));
      setSelectedIds(new Set());
      return;
    }
    setBatchBusy(true);
    const succeededIds: string[] = [];
    try {
      const results = await Promise.allSettled(
        selectedProfiles.map((p) => api.assignProfileProxy(p.id, proxyId))
      );
      let firstError: unknown = null;
      results.forEach((res, idx) => {
        if (res.status === "fulfilled") {
          const item = selectedProfiles[idx];
          if (item) succeededIds.push(item.id);
        } else if (firstError === null) {
          firstError = res.reason;
        }
      });
      if (succeededIds.length > 0) {
        pushToast({
          message: t("profiles.dock.assignedProxyToast", {
            count: succeededIds.length,
          }),
          tone: "success",
        });
        if (succeededIds.length === selectedProfiles.length) {
          setSelectedIds(new Set());
        } else {
          setSelectedIds((prev) => {
            const next = new Set(prev);
            for (const id of succeededIds) next.delete(id);
            return next;
          });
        }
      }
      if (firstError !== null) {
        pushToast({ message: formatAppError(t, firstError), tone: "danger" });
      }
    } finally {
      if (succeededIds.length > 0) {
        invalidateAfterProfileMutation();
      }
      setBatchBusy(false);
    }
  };

  const handleBatchTrash = async () => {
    const targets = selectedIdleProfiles;
    if (targets.length === 0) return;
    setBatchBusy(true);
    const trashedIds: string[] = [];
    try {
      for (const p of targets) {
        await api.moveProfileToTrash(p.id);
        trashedIds.push(p.id);
      }
      setSelectedIds(new Set());
      pushToast({
        message: t("profiles.dock.trashedManyToast", { count: trashedIds.length }),
        tone: "default",
        durationMs: 6500,
        actionLabel: t("common.undo"),
        tags: ["trash-undo", ...trashedIds.map((id) => `trash-undo:${id}`)],
        onAction: () => {
          void Promise.allSettled(
            trashedIds.map((id) => api.restoreTrashProfile(id))
          ).then((results) => {
            const restoredCount = results.filter(
              (r) => r.status === "fulfilled"
            ).length;
            const rejected = results.filter(
              (r): r is PromiseRejectedResult => r.status === "rejected"
            );
            const hardRejected = rejected.filter(
              (r) => !isNotInTrashError(r.reason)
            );
            invalidateAfterProfileMutation();
            if (restoredCount > 0) {
              pushToast({
                message: t("profiles.dock.restoredManyToast", {
                  count: restoredCount,
                }),
                tone: "success",
              });
            } else if (rejected.length > 0 && hardRejected.length === 0) {
              pushToast({
                message: t("trash.notInTrashError"),
                tone: "default",
              });
            }
            if (hardRejected.length > 0) {
              pushToast({
                message: formatAppError(t, hardRejected[0].reason),
                tone: "danger",
              });
            }
          });
        },
      });
    } catch (err) {
      if (trashedIds.length > 0) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const id of trashedIds) next.delete(id);
          return next;
        });
      }
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      if (trashedIds.length > 0) {
        invalidateAfterProfileMutation();
      }
      setBatchBusy(false);
    }
  };

  const handleStopAllRunning = async () => {
    setBatchBusy(true);
    try {
      const stopped = await api.shutdownAllRunningProfiles();
      for (const p of allProfiles) {
        if (getEffectiveStatus(p) === "running") {
          setProfileLiveStatus(p.id, "idle");
        }
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runningProfileIds });
      pushToast({
        message: t("profiles.dock.stoppedManyToast", { count: stopped }),
        tone: "default",
      });
    } catch (err) {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    } finally {
      setBatchBusy(false);
    }
  };

  const handleCardDoubleClick = (
    event: React.MouseEvent,
    profile: ProfileListItem
  ) => {
    if (renamingId === profile.id || isInteractiveCardTarget(event.target)) return;
    window.getSelection()?.removeAllRanges();
    const status = getEffectiveStatus(profile);
    if (status === "running") {
      void handleStopProfile(profile);
    } else if (status === "idle" || status === "crashed") {
      void handleLaunchProfile(profile.id, profile.name, status);
    }
  };

  const handleItemKeyDown = (
    event: React.KeyboardEvent,
    profile: ProfileListItem
  ) => {
    if (renamingId === profile.id) return;
    if (isInteractiveCardTarget(event.target) && event.target !== event.currentTarget) {
      return;
    }
    const status = getEffectiveStatus(profile);
    const isBusy =
      status === "external_running" ||
      status === "checking_proxy" ||
      status === "starting" ||
      status === "stopping" ||
      Boolean(pendingActionIds[profile.id]);

    if (event.key === "F2") {
      event.preventDefault();
      startInlineRename(profile);
    } else if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && !isBusy) {
      event.preventDefault();
      if (status === "running") {
        void handleStopProfile(profile);
      } else {
        void handleLaunchProfile(profile.id, profile.name, status);
      }
    } else if (
      (event.key === "Backspace" || event.key === "Delete") &&
      !isBusy &&
      status !== "running"
    ) {
      event.preventDefault();
      void handleMoveToTrash(profile);
    }
  };

  const handleGroupDialogSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!groupName.trim()) return;
    setGroupError(null);
    upsertGroupMutation.mutate();
  };

  const openCreateGroupDialog = () => {
    setEditingGroupId(null);
    setGroupError(null);
    setGroupName("");
    setGroupColor(GROUP_COLORS[0]);
    setGroupDialogOpen(true);
  };

  const openRenameGroupDialog = (id: string, name: string, color: string | null) => {
    setEditingGroupId(id);
    setGroupError(null);
    setGroupName(name);
    setGroupColor(color ?? GROUP_COLORS[0]);
    setGroupDialogOpen(true);
  };

  const renderProfileContextMenu = (profile: ProfileListItem) => {
    const status = getEffectiveStatus(profile);
    const isRunning = status === "running";
    const needsKernel = missingKernels.has(profile.id);
    const isPinned = pinnedSet.has(profile.id);
    const isRunningOrTransition = status !== "idle" && status !== "crashed";

    return (
      <ContextMenuContent data-testid={`profile-context-menu-${profile.id}`}>
        <ContextMenuLabel>{profile.name}</ContextMenuLabel>
        {status === "external_running" ? (
          <ContextMenuItem disabled>{t("profiles.status.external_running")}</ContextMenuItem>
        ) : (
          <ContextMenuItem
            disabled={
              status === "checking_proxy" ||
              status === "starting" ||
              status === "stopping"
            }
            onSelect={() => {
              if (isRunning) void handleStopProfile(profile);
              else void handleLaunchProfile(profile.id, profile.name, status);
            }}
          >
            {isRunning ? (
              <Square className="fill-current" />
            ) : needsKernel ? (
              <Download />
            ) : (
              <Play className="fill-current" />
            )}
            <span>
              {isRunning ? t("profiles.actions.stop") : needsKernel ? t("profiles.installKernel") : t("profiles.actions.open")}
            </span>
            <ContextMenuShortcut>{formatShortcutLabel("rowToggleRun")}</ContextMenuShortcut>
          </ContextMenuItem>
        )}
        <ContextMenuItem
          onSelect={() => openEditProfileDrawer(profile.id, "basic")}
        >
          <Pencil />
          <span>{t("profiles.actions.edit")}</span>
        </ContextMenuItem>
        <ContextMenuItem onSelect={() => startInlineRename(profile)}>
          <Pencil />
          <span>{t("profiles.actions.rename")}</span>
          <ContextMenuShortcut>F2</ContextMenuShortcut>
        </ContextMenuItem>
        <ContextMenuItem
          data-testid={`profile-ctx-pin-${profile.id}`}
          onSelect={() => toggleProfilePins([profile.id])}
        >
          {isPinned ? <PinOff /> : <Pin />}
          <span>{isPinned ? t("profiles.unpin") : t("profiles.pin")}</span>
        </ContextMenuItem>
        <ContextMenuSeparator />
        <ContextMenuItem onSelect={() => openCookieModal(profile.id, profile.name)}>
          <Cookie />
          <span>{t("profiles.actions.cookies")}</span>
        </ContextMenuItem>
        <ContextMenuItem onSelect={() => openCloneModal(profile.id, profile.name)}>
          <Copy />
          <span>{t("profiles.actions.clone")}</span>
        </ContextMenuItem>
        <ContextMenuItem onSelect={() => openExportModal(profile.id, profile.name)}>
          <Archive />
          <span>{t("profiles.actions.exportArchive")}</span>
        </ContextMenuItem>
        <ContextMenuSub>
          <ContextMenuSubTrigger>
            <FolderInput />
            <span>{t("profiles.actions.moveToGroup")}</span>
          </ContextMenuSubTrigger>
          <ContextMenuSubContent>
            <ContextMenuCheckboxItem
              checked={profile.group_id === null}
              onSelect={() => void handleMoveProfileGroup(profile, null)}
            >
              {t("profileDrawer.fields.noGroup")}
            </ContextMenuCheckboxItem>
            {groups.length > 0 && <ContextMenuSeparator />}
            {groups.map(({ group }) => (
              <ContextMenuCheckboxItem
                key={group.id}
                checked={profile.group_id === group.id}
                onSelect={() => void handleMoveProfileGroup(profile, group.id)}
              >
                <span className="truncate">{group.name}</span>
              </ContextMenuCheckboxItem>
            ))}
          </ContextMenuSubContent>
        </ContextMenuSub>
        <ContextMenuItem onSelect={() => handleCopyProfileId(profile)}>
          <ClipboardCopy />
          <span>{t("profiles.actions.copyId")}</span>
        </ContextMenuItem>
        <ContextMenuSeparator />
        <ContextMenuItem
          danger
          disabled={isRunningOrTransition}
          onSelect={() => {
            if (!isRunningOrTransition) void handleMoveToTrash(profile);
          }}
        >
          <Trash2 />
          <span>{t("profiles.actions.moveToTrash")}</span>
          <ContextMenuShortcut>{formatShortcutLabel("rowTrash")}</ContextMenuShortcut>
        </ContextMenuItem>
      </ContextMenuContent>
    );
  };

  const renderMoreDropdown = (profile: ProfileListItem) => {
    const status = getEffectiveStatus(profile);
    const isPinned = pinnedSet.has(profile.id);
    const isRunningOrTransition = status !== "idle" && status !== "crashed";

    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            data-testid={`profile-menu-btn-${profile.id}`}
            aria-label={t("common.actions")}
            className="cfm-press inline-flex size-(--control-sm) shrink-0 items-center justify-center rounded-full text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary"
          >
            <MoreHorizontal className="size-[16px]" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem
            onSelect={() => openEditProfileDrawer(profile.id, "basic")}
          >
            <Pencil className="h-3.5 w-3.5" />
            {t("profiles.actions.edit")}
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => startInlineRename(profile)}>
            <Pencil className="h-3.5 w-3.5" />
            {t("profiles.actions.rename")}
          </DropdownMenuItem>
          <DropdownMenuItem
            data-testid={`profile-menu-pin-${profile.id}`}
            onSelect={() => toggleProfilePins([profile.id])}
          >
            {isPinned ? (
              <PinOff className="h-3.5 w-3.5" />
            ) : (
              <Pin className="h-3.5 w-3.5" />
            )}
            {isPinned ? t("profiles.unpin") : t("profiles.pin")}
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => openCookieModal(profile.id, profile.name)}
          >
            <Cookie className="h-3.5 w-3.5" />
            {t("profiles.actions.cookies")}
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => openCloneModal(profile.id, profile.name)}
          >
            <Copy className="h-3.5 w-3.5" />
            {t("profiles.actions.clone")}
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() => openExportModal(profile.id, profile.name)}
          >
            <Archive className="h-3.5 w-3.5" />
            {t("profiles.actions.exportArchive")}
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            danger
            disabled={isRunningOrTransition}
            title={
              isRunningOrTransition ? t("profiles.runningCannotTrash") : undefined
            }
            onSelect={() => {
              if (!isRunningOrTransition) void handleMoveToTrash(profile);
            }}
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t("profiles.actions.moveToTrash")}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    );
  };

  const emptyLibrary = profilesQuery.isSuccess && !hasActiveFilters && profiles.length === 0;
  const showWelcome = emptyLibrary && !groups.length && !tags.length && !tablePrefs.views.length;
  const noKernel = !bootstrap.active_kernel && !bootstrap.active_chromium_kernel;
  const showKernelBanner = kernelDownload !== null || (noKernel && rawProfiles.length > 0);

  const crashedProfileName = React.useMemo(() => {
    if (!crashedProfile) return "";
    if (crashedProfile.profileName) return crashedProfile.profileName;
    return (
      allProfiles.find((p) => p.id === crashedProfile.profileId)?.name ??
      crashedProfile.profileId
    );
  }, [allProfiles, crashedProfile]);

  const totalProfileCount = hasActiveFilters
    ? Math.max(allProfiles.length, rawProfiles.length)
    : rawProfiles.length;

  const existingProfileNames = React.useMemo(
    () => allProfiles.map((p) => p.name),
    [allProfiles]
  );

  const isCustomKernel = (profile: ProfileListItem) => {
    if (!profile.kernel_version) return false;
    const activeVersion =
      profile.engine_kind === "chromium"
        ? bootstrap.active_chromium_kernel?.version
        : bootstrap.active_kernel?.version;
    return profile.kernel_version !== activeVersion;
  };

  const creationActions = (
    <div className="flex max-w-full shrink-0 flex-wrap items-center justify-center gap-2">
      <Button
        variant="primary"
        size="toolbar"
        data-testid="profiles-new-btn"
        className="min-w-[90px]"
        onClick={openQuickCreateModal}
      >
        <Plus className="h-3.5 w-3.5" />
        {t("profiles.newProfile")}
      </Button>
      <Button
        variant="secondary"
        size="toolbar"
        className="min-w-[84px]"
        onClick={() => openImportModal()}
        aria-label={t("profiles.importArchive")}
        title={t("profiles.importArchive")}
      >
        <FolderInput className="h-3.5 w-3.5" />
        {t(emptyLibrary ? "profiles.importArchive" : "profiles.importShort")}
      </Button>
    </div>
  );

  const cookieProfile = findProfileItem(cookieModalProfileId);
  const exportProfile = findProfileItem(exportImportModal.profileId);

  return (
    <section
      aria-label={t("profiles.title")}
      data-testid="profiles-view"
      className="flex min-h-0 flex-1 flex-col overflow-hidden bg-bg-canvas"
    >
      {/* Non-blocking Kernel Onboarding Banner (only when no kernel installed or downloading) */}
      {showKernelBanner && (
        <KernelOnboardingBanner
          initialEngine={rawProfiles[0]?.engine_kind ?? "camoufox"}
          activeKernel={bootstrap.active_kernel}
          activeChromiumKernel={bootstrap.active_chromium_kernel ?? null}
          settings={bootstrap.settings}
        />
      )}

      {/* Non-intrusive Crash Recovery Banner */}
      {crashedProfile && (
        <div
          role="status"
          data-testid="profile-crash-banner"
          className="flex shrink-0 flex-wrap items-center justify-between gap-3 bg-status-danger-bg px-4 py-2 text-[12px] sm:px-6"
        >
          <div className="flex min-w-0 items-center gap-2 text-status-danger">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="truncate font-medium">
              {crashedProfile.error
                ? formatAppError(t, crashedProfile.error)
                : t("profiles.crashBanner", {
                    name: crashedProfileName,
                    exitCode: String(crashedProfile.exitCode ?? "?"),
                  })}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="secondary"
              size="xs"
              onClick={() =>
                void handleLaunchProfile(
                  crashedProfile.profileId,
                  crashedProfileName,
                  "crashed"
                )
              }
            >
              <RotateCw className="h-3 w-3" />
              {t("profiles.relaunch")}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              aria-label={t("common.close")}
              onClick={() => setCrashedProfile(null)}
              className="h-6 w-6"
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}

      <TotpClock
        updatedAt={vaultUnlocked ? totpQuery.dataUpdatedAt : 0}
        expiresIn={firstExpiry}
        refresh={totpQuery.refetch}
      >
      <ProfileWorkspace
        showGroups={!showWelcome}
        view={JSON.stringify([filter, debouncedSearch, profilesViewMode, tablePrefs.density])}
        ready={profilesQuery.isSuccess}
        groups={groups}
        total={totalProfileCount}
        onCreate={openCreateGroupDialog}
        onRename={openRenameGroupDialog}
        onDelete={setGroupToDelete}
      >
        <PageBody className="glaze-page">
          <PageHeader
            hidden={showWelcome}
            title={t("profiles.studioTitle")}
            summary={(proxies.length > 0 || hasActiveFilters) && (
              <>
                {proxies.length > 0 && (
                  <span className="inline-flex items-center gap-1 tabular-nums">
                    <span>{t("profiles.metrics.proxiesReady")}</span>
                    <strong className="font-semibold text-text-primary">
                      {healthyProxyCount}/{proxies.length}
                    </strong>
                  </span>
                )}
                {hasActiveFilters && totalProfileCount > 0 && (
                  <span
                    data-testid="profiles-row-count"
                    className="whitespace-nowrap tabular-nums text-text-secondary"
                  >
                    {t("common.rowCount", {
                      shown: profiles.length,
                      total: totalProfileCount,
                    })}
                  </span>
                )}
              </>
            )}
          >
            <SearchField
              className="min-w-[136px] flex-1"
              inputRef={searchInputRef}
              data-global-search={showWelcome ? undefined : "profiles"}
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder={t("profiles.searchPlaceholder")}
              aria-label={t("common.search")}
            >
              <Popover
                open={searchHelpOpen}
                onOpenChange={setSearchHelpOpen}
              >
                <PopoverTrigger asChild>
                  <button
                    type="button"
                    data-testid="profiles-search-help-btn"
                    aria-label={t("profiles.searchHelpTitle")}
                    title={t("profiles.searchHelpTitle")}
                    className={cn(
                      "absolute right-1.5 top-1/2 inline-flex size-[24px] -translate-y-1/2",
                      "items-center justify-center rounded-full text-text-muted",
                      "transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary"
                    )}
                  >
                    <HelpCircle className="h-3.5 w-3.5" />
                  </button>
                </PopoverTrigger>
                <PopoverContent
                  align="end"
                  data-testid="profiles-search-help-popover"
                  className="cfm-profile-popover w-80 space-y-2.5 overflow-y-auto overscroll-contain p-3"
                  onCloseAutoFocus={(event) => {
                    if (!applyingExample.current) return;
                    applyingExample.current = false;
                    event.preventDefault();
                    const input = searchInputRef.current;
                    input?.focus();
                    input?.setSelectionRange(input.value.length, input.value.length);
                  }}
                >
                  <div className="text-[12px] font-semibold text-text-primary">
                    {t("profiles.searchHelpTitle")}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {PROFILE_SEARCH_FIELDS.map((field) => (
                      <span
                        key={field.key}
                        className={cn(
                          "rounded-[var(--radius-sm)] border border-border-hairline",
                          "bg-bg-surface-subtle/60 px-1.5 py-0.5 font-mono",
                          "text-[10.5px] text-text-secondary"
                        )}
                      >
                        {field.key}:
                      </span>
                    ))}
                  </div>
                  <div className="space-y-1">
                    <span className="block text-[11px] font-medium text-text-muted">
                      {t("profiles.searchExamples")}
                    </span>
                    <div className="flex flex-col gap-1">
                      {PROFILE_SEARCH_EXAMPLES.map((example) => (
                        <button
                          key={example}
                          type="button"
                          onClick={() => {
                            applyingExample.current = true;
                            setSearchQuery(example);
                            setSearchHelpOpen(false);
                          }}
                          className={cn(
                            "rounded-[var(--radius-sm)] border border-border-hairline",
                            "bg-bg-surface px-2 py-1 text-left font-mono text-[11px]",
                            "text-text-primary transition-colors hover:bg-[var(--tint-hover)]"
                          )}
                        >
                          {example}
                        </button>
                      ))}
                    </div>
                  </div>
                </PopoverContent>
              </Popover>
            </SearchField>
            <div data-testid="profiles-toolbar" className="glaze-tools flex max-w-full flex-wrap items-center gap-1">
              <div className={selectedEngineKind ? "w-[110px]" : "glaze-filter"}>
                <Select
                  value={selectedEngineKind ?? SENTINEL_ALL}
                  onValueChange={(val) =>
                    setSelectedEngineKind(
                      val === SENTINEL_ALL ? null : (val as EngineKind)
                    )
                  }
                >
                  <SelectTrigger
                    data-testid="profiles-engine-filter"
                    aria-label={t("profiles.filterEngine")}
                    title={t("profiles.filterEngine")}
                    className={cn(
                      "h-(--control-toolbar) rounded-full border-transparent text-[12px] text-text-secondary",
                      selectedEngineKind ? "bg-accent-subtle font-semibold text-accent-text" : "bg-transparent"
                    )}
                  >
                    {!selectedEngineKind && <ListFilter aria-hidden="true" size={16} />}
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={SENTINEL_ALL}>
                      {t("engines.all")}
                    </SelectItem>
                    <SelectItem value="camoufox">
                      {t("engines.camoufox")}
                    </SelectItem>
                    <SelectItem value="chromium">
                      {t("engines.chromium")}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {tags.length > 0 && (
                <div className={selectedTagId ? "w-[104px] shrink-0" : "glaze-filter"}>
                  <Select
                    value={selectedTagId ?? SENTINEL_ALL}
                    onValueChange={(val) =>
                      setSelectedTagId(val === SENTINEL_ALL ? null : val)
                    }
                  >
                    <SelectTrigger
                      aria-label={t("profiles.filterTag")}
                      title={t("profiles.filterTag")}
                      className={cn(
                        "h-(--control-toolbar) rounded-full border-transparent text-[12px] text-text-secondary",
                        selectedTagId ? "bg-accent-subtle font-semibold text-accent-text" : "bg-transparent"
                      )}
                    >
                      {!selectedTagId && <Tags aria-hidden="true" size={16} />}
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={SENTINEL_ALL}>
                        {t("profiles.allTags")}
                      </SelectItem>
                      {tags.map((item) => (
                        <SelectItem key={item.tag.id} value={item.tag.id}>
                          {item.tag.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}

              {(searchQuery.trim().length > 0 ||
                selectedTagId !== null ||
                selectedEngineKind !== null) &&
                profiles.length > 0 && (
                  <Button
                    variant="ghost"
                    size="xs"
                    data-testid="profiles-clear-filters-inline"
                    aria-label={t("profiles.clearFilters")}
                    title={t("profiles.clearFilters")}
                    className="size-(--control-sm) rounded-full bg-[var(--tint-subtle)] p-0"
                    onClick={clearProfileFilters}
                  >
                    <X className="size-4" />
                  </Button>
                )}

              <ViewModeSwitch
                label={t("profiles.viewMode.label")}
                gridLabel={t("profiles.viewMode.grid")}
                listLabel={t("profiles.viewMode.list")}
                listValue="list"
                value={profilesViewMode}
                onChange={setProfilesViewMode}
                testIdPrefix="profiles-layout"
              />

              {/* Saved Views Popover */}
              <Popover
                open={viewsPopoverOpen}
                onOpenChange={setViewsPopoverOpen}
              >
                <PopoverTrigger asChild>
                  <button
                    type="button"
                    data-testid="profiles-views-btn"
                    aria-label={t("profiles.views.title")}
                    title={t("profiles.views.title")}
                    className={cn(
                      "cfm-press inline-flex h-(--control-toolbar) items-center gap-1 rounded-full",
                      "justify-center px-2.5 text-[11.5px]",
                      "font-medium text-text-secondary transition-colors",
                      "hover:bg-[var(--tint-hover)] hover:text-text-primary",
                      "data-[state=open]:bg-[var(--tint-active)] data-[state=open]:text-text-primary"
                    )}
                  >
                    <Bookmark className="size-[15px]" />
                    {tablePrefs.views.length > 0 && (
                      <span className="text-[10.5px] tabular-nums text-text-muted">
                        {tablePrefs.views.length}
                      </span>
                    )}
                  </button>
                </PopoverTrigger>
                <PopoverContent
                  align="end"
                  aria-label={t("profiles.views.title")}
                  className="cfm-profile-popover w-72 space-y-2.5 overflow-y-auto overscroll-contain p-3"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-semibold text-text-primary">
                      {t("profiles.views.title")}
                    </span>
                    {tablePrefs.views.length > 0 && (
                      <span className="text-[10.5px] tabular-nums text-text-muted">
                        {tablePrefs.views.length}/{TABLE_VIEW_LIMIT}
                      </span>
                    )}
                  </div>
                  <form
                    onSubmit={handleSaveView}
                    className="flex items-center gap-1.5"
                  >
                    <Input
                      data-testid="save-view-name-input"
                      value={newViewName}
                      onChange={(e) => setNewViewName(e.target.value)}
                      placeholder={t("profiles.views.placeholder")}
                      className="h-7 flex-1 text-[12px]"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="xs"
                      data-testid="save-view-submit-btn"
                      disabled={!newViewName.trim()}
                      className="h-7 px-2.5"
                    >
                      {t("profiles.views.saveCurrent")}
                    </Button>
                  </form>
                  {tablePrefs.views.length === 0 ? (
                    <p className="py-1.5 text-[11.5px] leading-[1.6] text-text-muted">
                      {t("profiles.views.empty")}
                    </p>
                  ) : (
                    <div className="max-h-48 space-y-1 overflow-y-auto">
                      {tablePrefs.views.map((view) => (
                        <div
                          key={view.id}
                          className={cn(
                            "flex items-center justify-between gap-1.5 rounded-[var(--radius-sm)]",
                            "px-1.5 py-1 hover:bg-[var(--tint-subtle)]"
                          )}
                        >
                          <button
                            type="button"
                            data-testid={`saved-view-apply-${view.id}`}
                            onClick={() => {
                              applyProfileView(view);
                              setViewsPopoverOpen(false);
                            }}
                            className="min-w-0 flex-1 truncate text-left text-[12px] text-text-primary"
                            title={view.query || view.name}
                          >
                            {view.name}
                          </button>
                          <button
                            type="button"
                            data-testid={`saved-view-delete-${view.id}`}
                            aria-label={t("common.delete")}
                            onClick={() => deleteProfileView(view.id)}
                            className={cn(
                              "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded",
                              "text-text-muted transition-colors",
                              "hover:bg-status-danger-bg hover:text-status-danger"
                            )}
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </PopoverContent>
              </Popover>

              {/* Display Options Popover (Density + View-Aware Columns) */}
              <Popover>
                <PopoverTrigger asChild>
                  <button
                    type="button"
                    data-testid="profiles-display-btn"
                    aria-label={t("profiles.display.title")}
                    aria-description={displaySummary}
                    title={`${t("profiles.display.title")} · ${displaySummary}`}
                    className={cn(
                      "cfm-press inline-flex size-(--control-toolbar) items-center justify-center rounded-full",
                      "text-text-secondary transition-colors",
                      "hover:bg-[var(--tint-hover)] hover:text-text-primary",
                      "data-[state=open]:bg-[var(--tint-active)] data-[state=open]:text-text-primary"
                    )}
                  >
                    <SlidersHorizontal className="size-[15px]" />
                  </button>
                </PopoverTrigger>
                <PopoverContent
                  align="end"
                  aria-label={t("profiles.display.title")}
                  className="cfm-profile-popover w-[232px] space-y-2.5 overflow-y-auto overscroll-contain p-3"
                >
                  <div className="space-y-1.5">
                    <span className="block text-[11px] font-medium text-text-secondary">
                      {t("profiles.display.density")}
                    </span>
                    <SegmentedChoice
                      label={t("profiles.display.density")}
                      options={[
                        { id: "comfortable", label: t("profiles.display.comfortable") },
                        { id: "compact", label: t("profiles.display.compact") },
                      ]}
                      value={tablePrefs.density}
                      onChange={setProfileDensity}
                      testIdPrefix="profiles-density"
                    />
                  </div>

                  <div role="group" aria-label={fieldsLabel} className="space-y-1">
                    <div className="flex min-h-[24px] items-center justify-between">
                      <span className="text-[11px] font-medium text-text-secondary">
                        {fieldsLabel}
                      </span>
                      {hiddenFields.length > 0 && (
                        <button
                          type="button"
                          data-testid="profiles-cols-reset-btn"
                          onClick={(event) => {
                            // Move focus before the reset button disappears.
                            event.currentTarget
                              .closest('[role="group"]')
                              ?.querySelector<HTMLInputElement>('input[type="checkbox"]:not(:checked)')
                              ?.focus({ preventScroll: true });
                            resetProfileColumns(activeHideableColumns);
                          }}
                          className="min-h-[24px] rounded-[var(--radius-sm)] px-2 text-[11px] font-medium text-accent hover:bg-[var(--tint-hover)]"
                        >
                          {t("profiles.display.resetColumns")}
                        </button>
                      )}
                    </div>
                    <div className="grid grid-cols-2">
                      {activeHideableColumns.map((col) => (
                        <label
                          key={col}
                          className={cn(
                            "flex cursor-pointer items-center gap-2 rounded-[var(--radius-sm)]",
                            "min-h-(--control-sm) px-1 text-[12px] text-text-primary",
                            "hover:bg-[var(--tint-subtle)]"
                          )}
                        >
                          <input
                            type="checkbox"
                            data-testid={`profiles-col-toggle-${col}`}
                            checked={!hiddenCols.has(col)}
                            onChange={() => toggleProfileColumn(col)}
                            className="size-[13px] cursor-pointer accent-accent"
                          />
                          <span>{t(`profiles.columns.${col}`)}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                </PopoverContent>
              </Popover>
            </div>
            {!emptyLibrary && creationActions}
          </PageHeader>

          {/* Content: Empty / Filtered Empty / Card Grid (default) / Airy List */}
          {profilesQuery.isLoading ? (
            <LoadingStatus />
          ) : profilesQuery.isError ? (
            <div
              role="alert"
              data-testid="profiles-load-error"
              className="flex flex-1 flex-col items-center justify-center gap-3 px-6 py-16 text-center"
            >
              <div className="flex items-center gap-2 text-[13px] text-status-danger">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{formatAppError(t, profilesQuery.error)}</span>
              </div>
              <Button
                variant="secondary"
                size="sm"
                className="rounded-full"
                onClick={() => void profilesQuery.refetch()}
              >
                {t("common.retry")}
              </Button>
            </div>
          ) : emptyLibrary ? (
            <ProfileWelcome
              fullPage={showWelcome}
              actions={creationActions}
              onSetupKernel={noKernel && !kernelDownload ? () => openSettingsSection("kernels") : undefined}
              onAddGroup={showWelcome ? openCreateGroupDialog : undefined}
            />
          ) : profiles.length === 0 && hasActiveFilters ? (
            <EmptyState
              icon={<Search className="h-5 w-5" />}
              className="flex-1 pb-10"
              title={t("profiles.emptyFiltered")}
              action={
                <Button
                  variant="secondary"
                  size="sm"
                  className="rounded-full"
                  onClick={clearProfileFilters}
                >
                  {t("profiles.clearFilters")}
                </Button>
              }
            />
          ) : profilesViewMode === "grid" ? (
            /* ======================== Profile cards ======================== */
            <ProfileGrid
              pins={pinnedSet}
              order={profiles.map(p => p.id).join(",")}
              density={tablePrefs.density}
              className={cn(
                "glaze-grid grid pb-2",
                isCompact ? "gap-2" : "gap-3"
              )}
            >
              {profiles.map((profile) => {
                const status = getEffectiveStatus(profile);
                const isPinned = pinnedSet.has(profile.id);
                const proxy = profile.proxy_id
                  ? (proxyById.get(profile.proxy_id) ?? null)
                  : null;
                const totp = totpByProfile.get(profile.id);
                const isSelected = selectedIds.has(profile.id);
                const isRenaming = renamingId === profile.id;
                const flashStamp = flashingProfileIds[profile.id];
                const isRunning = status === "running";
                const isRunningOrTransition = status !== "idle" && status !== "crashed";
                const issue = isRunningOrTransition ? undefined : launchIssues[profile.id];
                const osLabel = formatOsLabel(profile.target_os);
                const deviceSummary = profile.device_label
                  ? profile.device_label
                  : `${osLabel}${profile.gpu_summary ? ` · ${profile.gpu_summary}` : ""}`;
                const busyLabel =
                  status === "checking_proxy"
                    ? t("profiles.actions.checking")
                    : status === "stopping"
                      ? t("profiles.actions.stopping")
                      : t("profiles.actions.starting");
                const visibleTags = profile.tag_ids
                  .map((id) => tagById.get(id))
                  .filter((tag): tag is Tag => Boolean(tag))
                  .slice(0, 2);

                return (
                  <ContextMenu key={profile.id}>
                    <ContextMenuTrigger asChild>
                      <article
                        tabIndex={0}
                        data-profile-id={profile.id}
                        data-testid={`profile-row-${profile.id}`}
                        data-status={status}
                        data-running={isRunning ? "true" : undefined}
                        data-selected={isSelected ? "true" : undefined}
                        data-pinned={isPinned ? "true" : undefined}
                        onDoubleClick={(e) => handleCardDoubleClick(e, profile)}
                        onKeyDown={(e) => handleItemKeyDown(e, profile)}
                        style={{ "--profile-glaze": profileColor(profile.name, profile.color) } as React.CSSProperties}
                        className="cfm-studio-card glaze-profile group relative min-w-0 rounded-[var(--radius-card)]"
                      >
                        {flashStamp && (
                          <span
                            key={flashStamp}
                            aria-hidden="true"
                            className="cfm-flash-overlay pointer-events-none absolute inset-0 rounded-[inherit]"
                          />
                        )}
                        <ProfileAvatar
                          name={profile.name}
                          color={profile.color}
                          avatarIcon={profile.avatar_icon}
                          targetOs={profile.target_os}
                          status={status}
                          size={isCompact ? "lg" : "xl"}
                          unframed
                          className="glaze-avatar"
                        />
                        <div className="glaze-identity">
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                            {isRenaming ? (
                              <input
                                type="text"
                                autoFocus
                                data-testid={`profile-inline-rename-${profile.id}`}
                                aria-label={t("profiles.actions.rename")}
                                value={renameDraft}
                                onFocus={(e) => e.currentTarget.select()}
                                onChange={(e) => setRenameDraft(e.target.value)}
                                onBlur={() => void commitInlineRename(profile)}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                                    e.preventDefault();
                                    void commitInlineRename(profile);
                                  } else if (e.key === "Escape") {
                                    e.preventDefault();
                                    setRenamingId(null);
                                  }
                                }}
                                className="w-full rounded-[var(--radius-sm)] bg-[var(--tint-input)] px-1.5 py-0.5 text-[13px] font-semibold text-text-primary outline-none ring-1 ring-border-strong"
                              />
                            ) : (
                              <button
                                type="button"
                                onClick={() =>
                                  openEditProfileDrawer(profile.id, "basic")
                                }
                                className="glaze-name block only:w-full max-w-full truncate text-left font-semibold leading-snug tracking-[-0.01em] text-text-primary hover:underline"
                                title={profile.name}
                              >
                                <DistinctName name={profile.name} />
                              </button>
                            )}
                            {isRunning && (
                              <Badge variant="ok" className="gap-1.5 rounded-full">
                                <span className="size-1.5 rounded-full bg-status-ok" />
                                {t("profiles.status.running")}
                              </Badge>
                            )}
                          </div>
                          {!hiddenCols.has("device") && (
                            <div
                              className="relative mt-0.5 truncate text-[13px] leading-snug text-text-secondary"
                              title={
                                profile.primary_email
                                  ? `${profile.primary_email} · ${deviceSummary}`
                                  : deviceSummary
                              }
                            >
                              {issue ? (
                                <>
                                  <span className="invisible">{deviceSummary}</span>
                                  <LaunchIssue id={profile.id} error={issue} />
                                </>
                              ) : deviceSummary}
                            </div>
                          )}
                        </div>
                        <div className="glaze-more flex items-center">
                          {renderMoreDropdown(profile)}
                          <label
                            data-no-dblclick="true"
                            className="glaze-check flex size-(--control-sm) cursor-pointer items-center justify-center"
                          >
                            <input
                              type="checkbox"
                              data-testid={`profile-select-${profile.id}`}
                              aria-label={t("profiles.dock.selectProfile", {
                                name: profile.name,
                              })}
                              checked={isSelected}
                              onChange={() => {}}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleToggleSelect(
                                  profile.id,
                                  !isSelected,
                                  e.shiftKey
                                );
                              }}
                              style={{ accentColor: "var(--cta-primary-bg)" }}
                              className="size-[14px] cursor-pointer rounded opacity-65 transition-opacity checked:opacity-100 group-hover:opacity-100 focus-visible:opacity-100"
                            />
                          </label>
                        </div>
                        <div className="glaze-meta flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                          {isPinned && (
                            <Badge
                              data-testid={`profile-pinned-badge-${profile.id}`}
                              variant="accent"
                              className="shrink-0 text-[10px]"
                            >
                              <Pin className="h-2.5 w-2.5" />
                              {t("profiles.pinnedBadge")}
                            </Badge>
                          )}
                          <EngineLabel profile={profile} issue={hiddenCols.has("device") ? issue : undefined} />
                          {profile.primary_email && (
                            <span className="max-w-full truncate text-[11px] text-text-secondary">
                              {profile.primary_email}
                            </span>
                          )}
                          {isCustomKernel(profile) && (
                            <Badge
                              variant="neutral"
                              className="max-w-full truncate font-mono text-[10px]"
                              title={profile.kernel_version ?? undefined}
                            >
                              {profile.kernel_version}
                            </Badge>
                          )}
                          {profile.status_badge && (
                            <Badge
                              variant="neutral"
                              className="max-w-full truncate text-[10px]"
                              title={profile.status_badge}
                            >
                              {profile.status_badge}
                            </Badge>
                          )}
                          {!hiddenCols.has("tags") &&
                            visibleTags.map((tag) => (
                              <Badge
                                key={tag.id}
                                variant="neutral"
                                className="max-w-[140px] truncate rounded-full px-2.5 text-[11px]"
                                title={tag.name}
                              >
                                {tag.name}
                              </Badge>
                            ))}
                          {profile.has_totp && !hiddenCols.has("totp") && (
                            <div className="ml-auto min-w-0">
                              <TotpCell
                                hasTotp={profile.has_totp}
                                vaultUnlocked={vaultUnlocked}
                                entry={totp}
                              />
                            </div>
                          )}
                        </div>

                        <div className="glaze-controls flex min-w-0 items-end justify-end gap-2">
                          {!hiddenCols.has("proxy") && (
                            <div data-no-dblclick="true" className="min-w-0 flex-1">
                              <ProxyCapsulePopover
                                variant="card"
                                profileId={profile.id}
                                proxy={proxy}
                                proxies={proxies}
                                proxyBindings={proxyBindings}
                                strictProxyMode={bootstrap.settings.strict_proxy_mode}
                                disabled={isRunningOrTransition}
                              />
                            </div>
                          )}
                          <LaunchControl
                            profileId={profile.id}
                            status={status}
                            variant="sculpted"
                            installHint={installHint(profile.id)}
                            openLabel={t(launchIssues[profile.id] ? "common.retry" : "profiles.actions.open")}
                            stopLabel={t("profiles.actions.stop")}
                            busyLabel={busyLabel}
                            disabled={Boolean(pendingActionIds[profile.id])}
                            onLaunch={() =>
                              void handleLaunchProfile(
                                profile.id,
                                profile.name,
                                status
                              )
                            }
                            onStop={() => void handleStopProfile(profile)}
                          />
                        </div>
                      </article>
                    </ContextMenuTrigger>
                    {renderProfileContextMenu(profile)}
                  </ContextMenu>
                );
              })}
            </ProfileGrid>
          ) : (
            /* ======================== Profile list ======================== */
            <div
              data-density={tablePrefs.density}
              className="table-container min-w-0 overflow-x-auto pb-2"
            >
              <table
                data-density={tablePrefs.density}
                className="cfm-data-table w-full min-w-[470px] table-fixed text-left"
              >
                <thead>
                  <tr>
                    <th
                      scope="col"
                      className={cn(
                        "w-[34px] text-center sm:w-[38px]",
                        isCompact ? "py-0.5" : "py-1"
                      )}
                    >
                      <label className="mx-auto flex size-[24px] cursor-pointer items-center justify-center">
                        <input
                          type="checkbox"
                          aria-label={t("profiles.dock.selectAll")}
                          checked={allVisibleSelected}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSelectedIds(new Set(profiles.map((p) => p.id)));
                            } else {
                              setSelectedIds(new Set());
                            }
                          }}
                          style={{ accentColor: "var(--cta-primary-bg)" }}
                          className="size-[13px] cursor-pointer rounded"
                        />
                      </label>
                    </th>
                    <th
                      scope="col"
                      className={cn(
                        "px-2 sm:px-2.5",
                        isCompact ? "py-1.5" : "py-2"
                      )}
                    >
                      {t("profiles.columns.nameAccount")}
                    </th>
                    {!hiddenCols.has("proxy") && (
                      <th
                        scope="col"
                        className={cn(
                          "w-[100px] px-2 @[560px]:w-[136px] @[620px]:w-[156px] sm:px-2.5 @[700px]:w-[184px] @[900px]:w-[192px]",
                          isCompact ? "py-1.5" : "py-2"
                        )}
                      >
                        {t("profiles.columns.proxy")}
                      </th>
                    )}
                    {!hiddenCols.has("totp") && (
                      <th
                        scope="col"
                        className={cn(
                          "w-[76px] px-2 @[560px]:w-[88px] @[620px]:w-[96px] sm:px-2.5 @[700px]:w-[108px] @[900px]:w-[112px]",
                          isCompact ? "py-1.5" : "py-2"
                        )}
                      >
                        {t("profiles.columns.totp")}
                      </th>
                    )}
                    {!hiddenCols.has("device") && (
                      <th
                        scope="col"
                        className={cn(
                          "hidden w-[150px] px-2.5 @[850px]:table-cell",
                          isCompact ? "py-1.5" : "py-2"
                        )}
                      >
                        {t("profiles.columns.device")}
                      </th>
                    )}
                    {!hiddenCols.has("group") && (
                      <th
                        scope="col"
                        className={cn(
                          "hidden w-[110px] px-2.5 @[1080px]:table-cell",
                          isCompact ? "py-1.5" : "py-2"
                        )}
                      >
                        {t("profiles.columns.group")}
                      </th>
                    )}
                    {!hiddenCols.has("notes") && (
                      <th
                        scope="col"
                        className={cn(
                          "hidden w-[140px] px-2.5 @[1080px]:table-cell",
                          isCompact ? "py-1.5" : "py-2"
                        )}
                      >
                        {t("profiles.columns.notes")}
                      </th>
                    )}
                    <th
                      scope="col"
                      className={cn(
                        "w-[122px] pl-1.5 pr-2.5 text-right sm:w-[128px] sm:pr-3",
                        "@[700px]:w-[156px] @[700px]:pl-2.5",
                        isCompact ? "py-1.5" : "py-2"
                      )}
                    >
                      {t("common.actions")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.map((profile) => {
                    const status = getEffectiveStatus(profile);
                    const isPinned = pinnedSet.has(profile.id);
                    const groupInfo = profile.group_id
                      ? (groupById.get(profile.group_id) ?? null)
                      : null;
                    const noteSummary = profile.notes.trim();
                    const rowCellPy = isCompact ? "py-1.5" : "py-2.5";
                    const proxy = profile.proxy_id
                      ? (proxyById.get(profile.proxy_id) ?? null)
                      : null;
                    const totp = totpByProfile.get(profile.id);
                    const isSelected = selectedIds.has(profile.id);
                    const isRenaming = renamingId === profile.id;
                    const flashStamp = flashingProfileIds[profile.id];
                    const isRunning = status === "running";
                    const isRunningOrTransition = status !== "idle" && status !== "crashed";
                    const issue = isRunningOrTransition ? undefined : launchIssues[profile.id];
                    const osLabel = formatOsLabel(profile.target_os);
                    const deviceSummary = profile.device_label
                      ? profile.device_label
                      : `${osLabel}${profile.gpu_summary ? ` · ${profile.gpu_summary}` : ""}`;
                    const busyLabel =
                      status === "checking_proxy"
                        ? t("profiles.actions.checking")
                        : status === "stopping"
                          ? t("profiles.actions.stopping")
                          : t("profiles.actions.starting");

                    return (
                      <ContextMenu key={profile.id}>
                        <ContextMenuTrigger asChild>
                          <tr
                            tabIndex={0}
                            data-table-row=""
                            data-profile-id={profile.id}
                            data-testid={`profile-row-${profile.id}`}
                            data-status={status}
                            data-running={isRunning ? "true" : undefined}
                            data-selected={isSelected ? "true" : undefined}
                            data-pinned={isPinned ? "true" : undefined}
                            onDoubleClick={(e) => handleCardDoubleClick(e, profile)}
                            onKeyDown={(e) => handleItemKeyDown(e, profile)}
                            className="relative"
                          >
                            <td
                              className={cn(
                                "w-[34px] text-center align-middle sm:w-[38px]",
                                rowCellPy
                              )}
                            >
                              <label
                                data-no-dblclick="true"
                                className="mx-auto flex size-[24px] cursor-pointer items-center justify-center"
                              >
                                <input
                                  type="checkbox"
                                  data-testid={`profile-select-${profile.id}`}
                                  aria-label={t("profiles.dock.selectProfile", {
                                    name: profile.name,
                                  })}
                                  checked={isSelected}
                                  onChange={() => {}}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleToggleSelect(
                                      profile.id,
                                      !isSelected,
                                      e.shiftKey
                                    );
                                  }}
                                  style={{ accentColor: "var(--cta-primary-bg)" }}
                                  className="size-[13px] cursor-pointer rounded"
                                />
                              </label>
                            </td>
                            <td
                              className={cn(
                                "overflow-hidden px-2 align-middle sm:px-2.5",
                                rowCellPy,
                                flashStamp && "cfm-flash-overlay"
                              )}
                            >
                              <div className="flex min-w-0 items-center gap-2.5">
                                <ProfileAvatar
                                  name={profile.name}
                                  color={profile.color}
                                  avatarIcon={profile.avatar_icon}
                                  targetOs={profile.target_os}
                                  status={status}
                                />
                                <div className="min-w-0 flex-1">
                                  <div className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
                                    {isRenaming ? (
                                      <input
                                        type="text"
                                        autoFocus
                                        data-testid={`profile-inline-rename-${profile.id}`}
                                        aria-label={t("profiles.actions.rename")}
                                        value={renameDraft}
                                        onFocus={(e) => e.currentTarget.select()}
                                        onChange={(e) =>
                                          setRenameDraft(e.target.value)
                                        }
                                        onBlur={() =>
                                          void commitInlineRename(profile)
                                        }
                                        onKeyDown={(e) => {
                                          if (
                                            e.key === "Enter" &&
                                            !e.nativeEvent.isComposing
                                          ) {
                                            e.preventDefault();
                                            void commitInlineRename(profile);
                                          } else if (e.key === "Escape") {
                                            e.preventDefault();
                                            setRenamingId(null);
                                          }
                                        }}
                                        className="w-full max-w-[192px] rounded-[var(--radius-sm)] bg-[var(--tint-input)] px-1.5 py-0.5 text-[12.5px] font-semibold text-text-primary outline-none ring-1 ring-border-strong"
                                      />
                                    ) : (
                                      <button
                                        type="button"
                                        title={profile.name}
                                        onClick={() =>
                                          openEditProfileDrawer(
                                            profile.id,
                                            "basic"
                                          )
                                        }
                                        className="min-w-0 truncate text-left text-[12.5px] font-semibold text-text-primary hover:underline"
                                      >
                                        <DistinctName name={profile.name} />
                                      </button>
                                    )}
                                    {isPinned && (
                                      <Badge
                                        data-testid={`profile-pinned-badge-${profile.id}`}
                                        variant="accent"
                                        className="shrink-0 text-[10px]"
                                      >
                                        <Pin className="h-2.5 w-2.5" />
                                        {t("profiles.pinnedBadge")}
                                      </Badge>
                                    )}
                                    <EngineLabel profile={profile} issue={issue} />
                                    {isCustomKernel(profile) && (
                                      <Badge
                                        variant="neutral"
                                        title={profile.kernel_version ?? undefined}
                                        className="max-w-[96px] shrink-0 truncate font-mono text-[10px]"
                                      >
                                        {profile.kernel_version}
                                      </Badge>
                                    )}
                                    {profile.status_badge && (
                                      <Badge
                                        variant="neutral"
                                        title={profile.status_badge}
                                        className="max-w-[96px] shrink-0 truncate text-[10px]"
                                      >
                                        {profile.status_badge}
                                      </Badge>
                                    )}
                                  </div>
                                  {(profile.primary_email ||
                                    !hiddenCols.has("device")) && (
                                    <div
                                      title={
                                        profile.primary_email ?? deviceSummary
                                      }
                                      className={cn(
                                        "truncate text-[11px] text-text-secondary",
                                        !profile.primary_email && "@[850px]:hidden"
                                      )}
                                    >
                                      {profile.primary_email || deviceSummary}
                                    </div>
                                  )}
                                </div>
                              </div>
                            </td>
                            {!hiddenCols.has("proxy") && (
                              <td
                                className={cn(
                                  "overflow-hidden px-2 align-middle sm:px-2.5",
                                  rowCellPy
                                )}
                              >
                                <div className="min-w-0 max-w-full">
                                  <ProxyCapsulePopover
                                    profileId={profile.id}
                                    proxy={proxy}
                                    proxies={proxies}
                                    proxyBindings={proxyBindings}
                                    strictProxyMode={bootstrap.settings.strict_proxy_mode}
                                    disabled={isRunningOrTransition}
                                  />
                                </div>
                              </td>
                            )}
                            {!hiddenCols.has("totp") && (
                              <td
                                className={cn(
                                  "overflow-hidden px-2 align-middle sm:px-2.5",
                                  rowCellPy
                                )}
                              >
                                <TotpCell
                                  hasTotp={profile.has_totp}
                                  vaultUnlocked={vaultUnlocked}
                                  entry={totp}
                                />
                              </td>
                            )}
                            {!hiddenCols.has("device") && (
                              <td
                                className={cn(
                                  "hidden overflow-hidden px-2.5 align-middle text-[11.5px]",
                                  "text-text-secondary @[850px]:table-cell",
                                  rowCellPy
                                )}
                              >
                                <span className="block truncate">
                                  {deviceSummary}
                                </span>
                              </td>
                            )}
                            {!hiddenCols.has("group") && (
                              <td
                                className={cn(
                                  "hidden overflow-hidden px-2.5 align-middle text-[11.5px]",
                                  "text-text-secondary @[1080px]:table-cell",
                                  rowCellPy
                                )}
                              >
                                {groupInfo ? (
                                  <span
                                    title={groupInfo.name}
                                    className="inline-flex max-w-full items-center gap-1.5"
                                  >
                                    <span
                                      aria-hidden="true"
                                      className="h-1.5 w-1.5 shrink-0 rounded-full"
                                      style={{
                                        backgroundColor:
                                          groupInfo.color || "var(--text-muted)",
                                      }}
                                    />
                                    <span className="truncate">
                                      {groupInfo.name}
                                    </span>
                                  </span>
                                ) : (
                                  <span className="text-text-muted">—</span>
                                )}
                              </td>
                            )}
                            {!hiddenCols.has("notes") && (
                              <td
                                className={cn(
                                  "hidden overflow-hidden px-2.5 align-middle text-[11.5px]",
                                  "text-text-secondary @[1080px]:table-cell",
                                  rowCellPy
                                )}
                              >
                                {noteSummary ? (
                                  <span
                                    title={noteSummary}
                                    className="block truncate"
                                  >
                                    {noteSummary}
                                  </span>
                                ) : (
                                  <span className="text-text-muted">—</span>
                                )}
                              </td>
                            )}
                            <td
                              className={cn(
                                "overflow-hidden pl-1.5 pr-2.5 text-right align-middle",
                                "sm:pr-3 @[700px]:pl-2.5",
                                rowCellPy
                              )}
                            >
                              <div className="inline-flex max-w-full items-center justify-end gap-1">
                                <button
                                  type="button"
                                  aria-label={t("profiles.actions.edit")}
                                  onClick={() =>
                                    openEditProfileDrawer(profile.id, "basic")
                                  }
                                  className="cfm-row-reveal cfm-press hidden size-(--control-sm) shrink-0 items-center justify-center rounded-full text-text-muted hover:bg-[var(--tint-hover)] hover:text-text-primary @[700px]:inline-flex"
                                >
                                  <Pencil className="h-3.5 w-3.5" />
                                </button>
                                {renderMoreDropdown(profile)}
                                <LaunchControl
                                  profileId={profile.id}
                                  status={status}
                                  variant="pill"
                                  installHint={installHint(profile.id)}
                                  openLabel={t(launchIssues[profile.id] ? "common.retry" : "profiles.actions.open")}
                                  stopLabel={t("profiles.actions.stop")}
                                  busyLabel={busyLabel}
                                  disabled={Boolean(pendingActionIds[profile.id])}
                                  onLaunch={() =>
                                    void handleLaunchProfile(
                                      profile.id,
                                      profile.name,
                                      status
                                    )
                                  }
                                  onStop={() => void handleStopProfile(profile)}
                                />
                              </div>
                            </td>
                          </tr>
                        </ContextMenuTrigger>
                        {renderProfileContextMenu(profile)}
                      </ContextMenu>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </PageBody>
      </ProfileWorkspace>
      </TotpClock>

      {/* Floating Bottom Frosted Action Dock */}
      <ProfileFloatingDock
        selectedCount={selectedIds.size}
        hiddenSelectedCount={hiddenSelectedCount}
        selectedIdleCount={selectedIdleProfiles.length}
        selectedRunningCount={selectedRunningProfiles.length}
        totalRunningCount={managedRunningCount}
        hasExternalRunning={totalRunningCount > managedRunningCount}
        busy={batchBusy}
        progress={batchProgress}
        groups={groups}
        proxies={proxies}
        onBatchLaunch={handleBatchLaunch}
        onBatchStop={handleBatchStop}
        onBatchMoveGroup={(gid) => void handleBatchMoveGroup(gid)}
        onBatchAssignProxy={(pid) => void handleBatchAssignProxy(pid)}
        onBatchTrash={() => void handleBatchTrash()}
        onClearSelection={() => setSelectedIds(new Set())}
        onStopAllRunning={() => void handleStopAllRunning()}
        onInvertSelection={handleInvertSelection}
        onOpenBulkEdit={() => setBulkEditOpen(true)}
        onOpenProxyDist={() => setProxyDistOpen(true)}
      />

      {/* Bulk Launch/Stop Confirmation (≥ 10 profiles) */}
      <ConfirmDialog
        open={bulkConfirm !== null}
        onOpenChange={(open) => {
          if (!open) setBulkConfirm(null);
        }}
        title={
          bulkConfirm?.kind === "launch"
            ? t("profiles.dock.confirmLaunchTitle", {
                count: bulkConfirm.targets.length,
              })
            : t("profiles.dock.confirmStopTitle", {
                count: bulkConfirm?.targets.length ?? 0,
              })
        }
        description={
          bulkConfirm?.kind === "launch"
            ? t("profiles.dock.confirmLaunchDesc")
            : t("profiles.dock.confirmStopDesc")
        }
        confirmLabel={
          bulkConfirm?.kind === "launch"
            ? t("profiles.dock.launch")
            : t("profiles.dock.stop")
        }
        loading={batchBusy}
        onConfirm={() => {
          if (!bulkConfirm) return;
          const payload = bulkConfirm;
          setBulkConfirm(null);
          if (payload.kind === "launch") {
            void executeBatchLaunch(payload.targets);
          } else {
            void executeBatchStop(payload.targets);
          }
        }}
      />

      {/* Create / Rename Group Modal */}
      <Dialog open={groupDialogOpen} onOpenChange={setGroupDialogOpen}>
        <DialogContent
          aria-describedby={undefined}
          className="max-w-[380px]"
          closeLabel={t("common.close")}
        >
          <form
            onSubmit={handleGroupDialogSubmit}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            <DialogHeader>
              <DialogTitle>
                {editingGroupId ? t("nav.renameGroup") : t("nav.newGroup")}
              </DialogTitle>
            </DialogHeader>
            <DialogBody className="space-y-3">
              <div>
                <label
                  htmlFor="profiles-new-group-name"
                  className="mb-1 block text-[12px] font-medium text-text-secondary"
                >
                  {t("common.name")}
                </label>
                <Input
                  id="profiles-new-group-name"
                  autoFocus
                  value={groupName}
                  onChange={(e) => setGroupName(e.target.value)}
                  placeholder={t("nav.groupNamePlaceholder")}
                  error={groupError !== null}
                />
              </div>

              <div>
                <span className="mb-1.5 block text-[12px] font-medium text-text-secondary">
                  {t("profileDrawer.fields.color")}
                </span>
                <div className="flex items-center gap-2">
                  {GROUP_COLORS.map((color) => (
                    <button
                      key={color}
                      type="button"
                      aria-label={color}
                      onClick={() => setGroupColor(color)}
                      className={cn(
                        "h-5 w-5 rounded-full border-2 transition-transform",
                        groupColor === color
                          ? "scale-110 border-text-primary"
                          : "border-transparent"
                      )}
                      style={{ backgroundColor: color }}
                    />
                  ))}
                </div>
              </div>

              {groupError && (
                <p className="text-[12px] text-status-danger">{groupError}</p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setGroupDialogOpen(false)}
              >
                {t("common.cancel")}
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={!groupName.trim()}
                loading={upsertGroupMutation.isPending}
              >
                {editingGroupId ? t("common.save") : t("common.create")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Group Confirmation */}
      <ConfirmDialog
        open={groupToDelete !== null}
        onOpenChange={(open) => {
          if (!open) setGroupToDelete(null);
        }}
        title={t("nav.deleteGroup")}
        description={t("nav.deleteGroupConfirm", {
          name: groupToDelete?.name ?? "",
        })}
        confirmLabel={t("common.delete")}
        variant="danger"
        loading={deleteGroupMutation.isPending}
        onConfirm={() => {
          if (groupToDelete) {
            deleteGroupMutation.mutate(groupToDelete.id);
          }
        }}
      />

      {/* Modals */}
      <QuickCreateProfileModal
        proxies={proxies}
        groups={groups}
        existingNames={existingProfileNames}
        activeKernelVersion={bootstrap.active_kernel?.version ?? null}
        activeChromiumKernelVersion={
          bootstrap.active_chromium_kernel?.version ?? null
        }
      />
      <ProfileDrawer bootstrap={bootstrap} proxyBindings={proxyBindings} />
      <LaunchPreflightDialog
        engineKind={
          findProfileItem(launchPreflightProfileId)?.engine_kind ?? "camoufox"
        }
      />
      <CookieModal
        profileStatus={findProfileStatus(cookieModalProfileId)}
        engineKind={cookieProfile?.engine_kind ?? "camoufox"}
        cdpEnabled={cookieProfile?.cdp_enabled ?? false}
      />
      <ExportImportModal
        archiveExt={bootstrap.brand.archive_ext || "onp"}
        profileStatus={findProfileStatus(exportImportModal.profileId)}
        engineKind={exportProfile?.engine_kind ?? "camoufox"}
      />
      <CloneProfileDialog
        profileStatus={findProfileStatus(cloneModalProfileId)}
      />
      <BulkEditDialog
        open={bulkEditOpen}
        onOpenChange={setBulkEditOpen}
        profiles={selectedProfiles}
        groups={groups}
        tags={flatTags}
        proxies={proxies}
        installedKernels={installedKernels}
        activeKernelVersion={bootstrap.active_kernel?.version ?? null}
        activeChromiumKernelVersion={
          bootstrap.active_chromium_kernel?.version ?? null
        }
        onApplied={() => setSelectedIds(new Set())}
      />
      <ProxyDistributionDialog
        open={proxyDistOpen}
        onOpenChange={setProxyDistOpen}
        profiles={selectedProfiles.length > 0 ? selectedProfiles : profiles}
        proxies={proxies}
        onApplied={() => setSelectedIds(new Set())}
      />
    </section>
  );
}
