import type { ClearOnExit } from "@/lib/bindings";
import { ClearOnExitFields } from "./ClearOnExitFields";
import { SegmentedChoice } from "@/components/ui/SegmentedChoice";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowUpRight,
  BookTemplate,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  HardDrive,
  KeyRound,
  Link2,
  Pencil,
  Plus,
  Puzzle,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Badge,
  Button,
  ConfirmDialog,
  CountryFlag,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
} from "@/components/ui";
import {
  api,
  type AppBootstrap,
  type CreateProfileRequest,
  type EngineKind,
  type FingerprintPreflightPreview,
  type NetworkPolicy,
  type ProfileAccount,
  type ProfileDetailResponse,
  type TargetOs,
  type TotpAlgorithm,
  type Value,
} from "@/lib/api";
import { buildCdpConnectSnippet, type CdpTool } from "@/lib/apiSnippets";
import { ProfileColors } from "./ProfileColors";
import { registerBeforeAppExit } from "@/lib/beforeAppExit";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { formatBytes } from "@/lib/format";
import { writeClipboardText } from "@/lib/platform";
import { queryKeys } from "@/lib/queryKeys";
import { TEMPLATE_LIMIT } from "@/lib/tablePrefs";
import { useUiStore, type ProfileDrawerTab } from "@/stores/uiStore";
import { planProfileEdit, profileEditValues, type ProfileEditValues } from "./profileEditMerge";
import { AvatarPickerPopover } from "./AvatarPickerPopover";
import type { ProxyBindingSummary } from "./ProxyCapsulePopover";

export interface ProfileDrawerProps {
  bootstrap: AppBootstrap;
  proxyBindings?: ReadonlyMap<string, ProxyBindingSummary>;
}

type FingerprintTier = "auto" | "preset" | "advanced";
type StrictProxyOption = "inherit" | "on" | "off";
type LeaveTarget = "close" | "kernels" | "app";
type DraftAction =
  | { kind: LeaveTarget | "submit" | "reset" | "cancelAccount" | "addAccount" }
  | { kind: "editAccount"; account: ProfileAccount };

const SENTINEL_NONE = "__none__";
const SENTINEL_FOLLOW_KERNEL = "__follow__";

const TOTP_ALGORITHMS: readonly TotpAlgorithm[] = ["SHA1", "SHA256", "SHA512"];
const TARGET_OS_OPTIONS: readonly TargetOs[] = ["windows", "macos", "linux"];

function parseStartupUrls(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function isPlainJsonObject(val: unknown): val is Record<string, Value> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function parseCustomOverrides(raw: string): Record<string, Value> | null {
  if (!raw.trim()) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return isPlainJsonObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function serializeOverrides(val: Value | null | undefined): string {
  if (!isPlainJsonObject(val) || Object.keys(val).length === 0) {
    return "";
  }
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return "";
  }
}

function strictProxyToOption(val: boolean | null): StrictProxyOption {
  if (val === true) return "on";
  if (val === false) return "off";
  return "inherit";
}

function optionToStrictProxy(opt: StrictProxyOption): boolean | null {
  if (opt === "on") return true;
  if (opt === "off") return false;
  return null;
}

function detailEngineKind(detail: ProfileDetailResponse | undefined): EngineKind {
  return (detail?.engine_kind ?? detail?.profile.engine_kind) === "chromium"
    ? "chromium"
    : "camoufox";
}

function detailCdpEnabled(detail: ProfileDetailResponse | undefined): boolean {
  return Boolean(detail?.cdp_enabled ?? detail?.profile.cdp_enabled ?? false);
}

interface AccountFormState {
  id: string | null;
  service_label: string;
  username_or_email: string;
  site_origin: string;
  password: string;
  clear_password: boolean;
  secret_notes: string;
  clear_secret_notes: boolean;
  totp_secret: string;
  clear_totp_secret: boolean;
  totp_digits: 6 | 8;
  totp_period: string;
  totp_algorithm: TotpAlgorithm;
  hasExistingPassword: boolean;
  hasExistingNotes: boolean;
  hasExistingTotp: boolean;
}

function parseClampedTotpPeriod(raw: string): number {
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed)) {
    return 30;
  }
  return Math.min(300, Math.max(5, parsed));
}

function emptyAccountForm(): AccountFormState {
  return {
    id: null,
    service_label: "",
    username_or_email: "",
    site_origin: "",
    password: "",
    clear_password: false,
    secret_notes: "",
    clear_secret_notes: false,
    totp_secret: "",
    clear_totp_secret: false,
    totp_digits: 6,
    totp_period: "30",
    totp_algorithm: "SHA1",
    hasExistingPassword: false,
    hasExistingNotes: false,
    hasExistingTotp: false,
  };
}

function isAccountEditorDirty(
  accountEditorOpen: boolean,
  form: AccountFormState,
  otpauthInput: string,
  existing: ProfileAccount | null
): boolean {
  if (!accountEditorOpen) return false;
  if (otpauthInput.trim().length > 0) return true;
  if (form.id === null) {
    return Boolean(
      form.service_label.trim() ||
        form.username_or_email.trim() ||
        form.site_origin.trim() ||
        form.password ||
        form.secret_notes ||
        form.totp_secret.trim() ||
        form.totp_digits !== 6 ||
        form.totp_period.trim() !== "30" ||
        form.totp_algorithm !== "SHA1"
    );
  }
  if (!existing) return true;
  return (
    form.service_label.trim() !== existing.service_label ||
    form.username_or_email.trim() !== existing.username_or_email ||
    form.site_origin.trim() !== (existing.site_origin ?? "") ||
    form.password.length > 0 ||
    form.clear_password ||
    form.secret_notes.length > 0 ||
    form.clear_secret_notes ||
    form.totp_secret.trim().length > 0 ||
    form.clear_totp_secret ||
    form.totp_digits !== (existing.totp_digits === 8 ? 8 : 6) ||
    form.totp_period.trim() !== String(existing.totp_period || 30) ||
    form.totp_algorithm !== existing.totp_algorithm
  );
}

export function ProfileDrawer({
  bootstrap,
  proxyBindings,
}: ProfileDrawerProps) {
  const { t } = useTranslation();
  const selectionPill = useSelectionPill();
  const queryClient = useQueryClient();

  const drawer = useUiStore((s) => s.profileDrawer);
  const closeDrawer = useUiStore((s) => s.closeProfileDrawer);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const liveStatuses = useUiStore((s) => s.liveStatuses);
  const pushToast = useUiStore((s) => s.pushToast);
  const saveProfileTemplate = useUiStore((s) => s.saveProfileTemplate);

  const isEdit = drawer.mode === "edit" && drawer.profileId !== null;
  const profileId = drawer.profileId;

  const [activeTab, setActiveTab] = React.useState<ProfileDrawerTab>("basic");
  // Keep Radix arrow keys and aria-orientation in sync with md:flex-row.
  const [verticalTabs, setVerticalTabs] = React.useState(true);
  React.useLayoutEffect(() => {
    if (!drawer.open || !window.matchMedia) return;
    const media = window.matchMedia("(min-width: 48rem)");
    const update = () => setVerticalTabs(media.matches);
    update();
    media.addEventListener?.("change", update);
    return () => media.removeEventListener?.("change", update);
  }, [drawer.open]);

  // Basic Tab form state
  const [name, setName] = React.useState("");
  const [engineKind, setEngineKind] = React.useState<EngineKind>("camoufox");
  const [cdpEnabled, setCdpEnabled] = React.useState(false);
  const [groupId, setGroupId] = React.useState<string | null>(null);
  const [tagIds, setTagIds] = React.useState<string[]>([]);
  const [proxyId, setProxyId] = React.useState<string | null>(null);
  const [startupUrlsText, setStartupUrlsText] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [statusBadge, setStatusBadge] = React.useState("");
  const [color, setColor] = React.useState<string | null>(null);
  const [clearOnExit, setClearOnExit] = React.useState<ClearOnExit>({});
  const [browserTheme, setBrowserTheme] = React.useState<string | null>(null);
  const [avatarIcon, setAvatarIcon] = React.useState<string | null>(null);

  // Device & Fingerprint Tab form state
  const [fingerprintTier, setFingerprintTier] =
    React.useState<FingerprintTier>("auto");
  const [targetOs, setTargetOs] = React.useState<TargetOs>("windows");
  const [selectedPresetId, setSelectedPresetId] = React.useState<string | null>(
    null
  );
  const [kernelVersion, setKernelVersion] = React.useState<string | null>(null);
  const [autoProxyAlign, setAutoProxyAlign] = React.useState(true);
  const [strictProxyOption, setStrictProxyOption] =
    React.useState<StrictProxyOption>("inherit");
  const [timezoneOverride, setTimezoneOverride] = React.useState("");
  const [localeLangOverride, setLocaleLangOverride] = React.useState("");
  const [localeRegionOverride, setLocaleRegionOverride] = React.useState("");
  const [webrtcIpv4Only, setWebrtcIpv4Only] = React.useState(true);
  const [advancedExpanded, setAdvancedExpanded] = React.useState(false);
  const [customOverridesText, setCustomOverridesText] = React.useState("");
  const [overridesError, setOverridesError] = React.useState<string | null>(
    null
  );

  // Extensions Tab form state
  const [uboEnabled, setUboEnabled] = React.useState(true);
  const [extensionIds, setExtensionIds] = React.useState<string[]>([]);
  const [defaultsApplied, setDefaultsApplied] = React.useState(false);

  // Accounts & 2FA state (Tab 1 sub-section)
  const [accountEditorOpen, setAccountEditorOpen] = React.useState(false);
  const [accountForm, setAccountForm] =
    React.useState<AccountFormState>(emptyAccountForm);
  const [otpauthInput, setOtpauthInput] = React.useState("");
  const [parsingOtpauth, setParsingOtpauth] = React.useState(false);
  const [savingAccount, setSavingAccount] = React.useState(false);
  const accountWritePending = React.useRef(false);
  const saveAllPending = React.useRef(false);
  const [accountBaseline, setAccountBaseline] = React.useState<ProfileAccount | null>(null);
  const [editBaseline, setEditBaseline] = React.useState<ProfileDetailResponse | null>(null);
  const drawerSession = React.useRef(0);
  const appExitDecision = React.useRef<((allow: boolean) => void) | null>(null);
  const [accountAction, setAccountAction] = React.useState<DraftAction | null>(null);
  const resolveAppExit = React.useCallback((allow: boolean) => {
    const resolve = appExitDecision.current;
    appExitDecision.current = null;
    resolve?.(allow);
  }, []);
  const [accountError, setAccountError] = React.useState<{
    field?: "service" | "uri"; message: string;
  } | null>(null);
  const serviceRef = React.useRef<HTMLInputElement>(null);
  const uriRef = React.useRef<HTMLInputElement>(null);
  const [revealedNotes, setRevealedNotes] = React.useState<
    Record<string, string>
  >({});
  const [revealingId, setRevealingId] = React.useState<string | null>(null);
  const revealRequest = React.useRef<symbol | null>(null);
  const [deleteAccountTarget, setDeleteAccountTarget] =
    React.useState<ProfileAccount | null>(null);
  const [deletingAccount, setDeletingAccount] = React.useState(false);

  // Preflight Preview state (Tab 2)
  const [preflightLoading, setPreflightLoading] = React.useState(false);
  const [preflightPreview, setPreflightPreview] =
    React.useState<FingerprintPreflightPreview | null>(null);
  const [preflightError, setPreflightError] = React.useState<string | null>(
    null
  );

  // Save & validation state
  const [saving, setSaving] = React.useState(false);
  const [nameError, setNameError] = React.useState<string | null>(null);
  const [submitError, setSubmitError] = React.useState<string | null>(null);
  const [saveTemplateOpen, setSaveTemplateOpen] = React.useState(false);
  const [templateNameDraft, setTemplateNameDraft] = React.useState("");
  const [cdpTool, setCdpTool] = React.useState<CdpTool>("playwright");

  const proxyFocusDoneRef = React.useRef(false);
  const nameInputRef = React.useRef<HTMLInputElement | null>(null);
  const proxyTriggerRef = React.useRef<HTMLButtonElement | null>(null);

  // Queries
  const detailQuery = useQuery({
    queryKey: queryKeys.profileDetail(profileId ?? ""),
    queryFn: () => api.getProfileDetail(profileId!),
    enabled: drawer.open && isEdit && Boolean(profileId),
  });

  const diskUsageQuery = useQuery({
    queryKey: queryKeys.profileDiskUsage(profileId ?? ""),
    queryFn: () => api.inspectProfileDiskUsage(profileId!),
    enabled:
      drawer.open &&
      isEdit &&
      Boolean(profileId) &&
      typeof api.inspectProfileDiskUsage === "function",
  });

  const cleanCacheMutation = useMutation({
    mutationFn: (id: string) => api.cleanProfileCache(id),
    onSuccess: (res) => {
      if (profileId) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.profileDiskUsage(profileId),
        });
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.storageUsage });
      pushToast({
        message:
          res.freed_bytes > 0 || res.removed_entries > 0
            ? t("profileDrawer.diskUsage.cleanedToast", {
                size: formatBytes(res.freed_bytes),
                count: res.removed_entries,
              })
            : t("profileDrawer.diskUsage.nothingToClean"),
        tone: "success",
      });
    },
    onError: (err) => {
      pushToast({ message: formatAppError(t, err), tone: "danger" });
    },
  });

  const groupsQuery = useQuery({
    queryKey: queryKeys.groups,
    queryFn: () => api.listGroups(),
    enabled: drawer.open,
  });

  const tagsQuery = useQuery({
    queryKey: queryKeys.tags,
    queryFn: () => api.listTags(),
    enabled: drawer.open,
  });

  const proxiesQuery = useQuery({
    queryKey: queryKeys.proxies,
    queryFn: () => api.listProxies(),
    enabled: drawer.open,
  });

  const kernelsQuery = useQuery({
    queryKey: queryKeys.kernels,
    queryFn: () => api.listInstalledKernels(),
    enabled: drawer.open,
  });

  const extensionsQuery = useQuery({
    queryKey: queryKeys.extensions,
    queryFn: () => api.listExtensions(),
    enabled: drawer.open,
  });

  const presetsQuery = useQuery({
    queryKey: queryKeys.devicePresets(targetOs),
    queryFn: () => api.listDevicePresets(targetOs),
    enabled: drawer.open,
  });

  const selectedProxyUsageQuery = useQuery({
    queryKey: queryKeys.proxyUsage(proxyId ?? ""),
    queryFn: () => api.getProxyUsage(proxyId!),
    enabled: drawer.open && proxyId !== null,
  });

  // A reveal belongs to this editor session and account snapshot. Invalidate
  // pending reads as well as rendered text, even when the same ID is reopened.
  const clearRevealedNotes = React.useCallback(() => {
    revealRequest.current = null;
    setRevealingId(null);
    setRevealedNotes({});
  }, []);

  React.useLayoutEffect(() => {
    clearRevealedNotes();
    return () => { revealRequest.current = null; };
  }, [drawer.open, profileId, bootstrap.vault_status.unlocked, detailQuery.data?.accounts, clearRevealedNotes]);

  // Reset form when drawer opens / mode changes
  React.useEffect(() => {
    setLeaveConfirmOpen(false);
    setAccountAction(null);
    setAccountForm(emptyAccountForm());
    setOtpauthInput("");
    setSavingAccount(false);
    setParsingOtpauth(false);
    setAccountBaseline(null);
    setSaving(false);
    if (!drawer.open) {
      setEditBaseline(null);
      proxyFocusDoneRef.current = false;
      setPendingCloseAction("close");
      setAccountEditorOpen(false);
      setDeleteAccountTarget(null);
      setSaveTemplateOpen(false);
      setTemplateNameDraft("");
      setCdpTool("playwright");
      return;
    }

    proxyFocusDoneRef.current = false;
    setPendingCloseAction("close");
    setActiveTab(
      drawer.focusField === "proxy"
        ? "network"
        : drawer.initialTab || "basic"
    );
    setSaveTemplateOpen(false);
    setTemplateNameDraft("");
    setCdpTool("playwright");
    setNameError(null);
    setOverridesError(null);
    setSubmitError(null);
    setAccountEditorOpen(false);
    setAccountError(null);

    if (!isEdit) {
      setEditBaseline(null);
      setName("");
      setEngineKind("camoufox");
      setCdpEnabled(false);
      setGroupId(null);
      setTagIds([]);
      setProxyId(null);
      setStartupUrlsText("");
      setNotes("");
      setStatusBadge("");
      setColor(null);
      setBrowserTheme(null);
      setClearOnExit({});
      setAvatarIcon(null);
      setFingerprintTier("auto");
      setTargetOs("windows");
      setSelectedPresetId(null);
      setKernelVersion(null);
      setAutoProxyAlign(true);
      setStrictProxyOption("inherit");
      setTimezoneOverride("");
      setLocaleLangOverride("");
      setLocaleRegionOverride("");
      setWebrtcIpv4Only(true);
      setAdvancedExpanded(false);
      setCustomOverridesText("");
      setUboEnabled(true);
      setExtensionIds([]);
      setDefaultsApplied(false);
    }
  }, [drawer.open, drawer.initialTab, drawer.focusField, isEdit, profileId]);

  // Pre-select default extensions when creating a new profile
  React.useEffect(() => {
    if (
      drawer.open &&
      !isEdit &&
      !defaultsApplied &&
      extensionsQuery.data
    ) {
      setExtensionIds(
        extensionsQuery.data
          .filter(
            (ext) =>
              (ext.engine_kind ?? "camoufox") === engineKind &&
              ext.enabled_by_default
          )
          .map((ext) => ext.id)
      );
      setDefaultsApplied(true);
    }
  }, [drawer.open, isEdit, defaultsApplied, extensionsQuery.data, engineKind]);

  const [leaveConfirmOpen, setLeaveConfirmOpen] = React.useState(false);
  const [pendingCloseAction, setPendingCloseAction] = React.useState<LeaveTarget>("close");

  // Both first hydration and explicit discard establish the same edit baseline.
  const hydrateProfile = React.useCallback((detail: ProfileDetailResponse) => {
    setEditBaseline(detail);
    setName(detail.profile.name);
    setEngineKind(detailEngineKind(detail));
    setCdpEnabled(detailCdpEnabled(detail));
    setGroupId(detail.profile.group_id);
    setTagIds(detail.tags.map((tag) => tag.id));
    setProxyId(detail.profile.proxy_id);
    setStartupUrlsText(detail.profile.startup_urls.join("\n"));
    setNotes(detail.profile.notes);
    setStatusBadge(detail.profile.status_badge ?? "");
    setColor(detail.profile.color);
    setClearOnExit(detail.profile.clear_on_exit ?? {});
    setBrowserTheme(detail.profile.browser_theme_color ?? null);
    setAvatarIcon(detail.profile.avatar_icon ?? null);

    const serializedOverrides = serializeOverrides(
      detail.fingerprint.custom_overrides
    );
    setTargetOs(detail.fingerprint.target_os);
    setSelectedPresetId(detail.fingerprint.preset_id);
    setFingerprintTier(serializedOverrides ? "advanced" : "preset");
    setKernelVersion(detail.profile.kernel_version);
    setAutoProxyAlign(detail.fingerprint.network_policy.auto_proxy_align);
    setStrictProxyOption(
      strictProxyToOption(detail.fingerprint.network_policy.strict_proxy)
    );
    setTimezoneOverride(
      detail.fingerprint.network_policy.timezone_override ?? ""
    );
    setLocaleLangOverride(
      detail.fingerprint.network_policy.locale_language_override ?? ""
    );
    setLocaleRegionOverride(
      detail.fingerprint.network_policy.locale_region_override ?? ""
    );
    setWebrtcIpv4Only(detail.fingerprint.network_policy.webrtc_ipv4_only);
    setCustomOverridesText(serializedOverrides);
    setAdvancedExpanded(Boolean(serializedOverrides));

    setUboEnabled(detail.profile.ubo_enabled);
    setExtensionIds(detail.extension_ids);
  }, []);

  // In edit mode, UpdateProfileRequest updates target OS via preset_id, so
  // switching Target OS auto-selects the first preset for the new OS once loaded.
  // Create mode intentionally keeps selectedPresetId = null for backend auto-pick.
  React.useEffect(() => {
    if (!drawer.open || !isEdit || !editBaseline || editBaseline.profile.id !== profileId) return;
    if (targetOs === editBaseline.fingerprint.target_os) return;
    if (selectedPresetId !== null) return;
    const list = presetsQuery.data;
    if (!list || list.length === 0) return;
    const firstForOs = list.find((item) => item.target_os === targetOs);
    if (firstForOs) {
      setSelectedPresetId(firstForOs.preset_id);
    }
  }, [
    drawer.open,
    isEdit,
    editBaseline,
    profileId,
    targetOs,
    selectedPresetId,
    presetsQuery.data,
  ]);

  const baseline = isEdit && editBaseline?.profile.id === profileId ? editBaseline : null;
  const parsedOverrides = React.useMemo(() => parseCustomOverrides(customOverridesText), [customOverridesText]);
  const buildNetworkPolicy = (existing?: NetworkPolicy): NetworkPolicy => ({
    auto_proxy_align: autoProxyAlign,
    strict_proxy: optionToStrictProxy(strictProxyOption),
    timezone_override: timezoneOverride.trim() || null,
    locale_language_override: localeLangOverride.trim() || null,
    locale_region_override: localeRegionOverride.trim() || null,
    geolocation_override: existing?.geolocation_override ?? null,
    webrtc_ipv4_only: webrtcIpv4Only,
  });
  const baseValues = React.useMemo(() => baseline ? profileEditValues(baseline) : null, [baseline]);
  const draftValues: ProfileEditValues | null = baseValues && {
    name: name.trim(), group_id: groupId, proxy_id: proxyId, kernel_version: kernelVersion,
    startup_urls: parseStartupUrls(startupUrlsText), notes, status_badge: statusBadge.trim() || null,
    color, avatar_icon: avatarIcon, browser_theme_color: browserTheme, clear_on_exit: clearOnExit,
    cdp_enabled: engineKind === "chromium" ? cdpEnabled : baseValues.cdp_enabled,
    ubo_enabled: engineKind !== "chromium" ? uboEnabled : baseValues.ubo_enabled,
    preset_id: selectedPresetId ?? baseValues.preset_id,
    network_policy: buildNetworkPolicy(baseValues.network_policy),
    custom_overrides: parsedOverrides ?? baseValues.custom_overrides,
    tag_ids: [...tagIds].sort(), extension_ids: [...extensionIds].sort(),
  };
  const waitingForPreset = Boolean(baseline && targetOs !== baseline.fingerprint.target_os && selectedPresetId === null);
  const plan = baseValues && draftValues && detailQuery.data
    ? planProfileEdit(baseValues, draftValues, profileEditValues(detailQuery.data)) : null;
  const profileDirty = isEdit
    ? Boolean(baseline && (!parsedOverrides || waitingForPreset || (plan && Object.keys(plan.patch).length)))
    : Boolean(name.trim() || notes.trim() || startupUrlsText.trim() || statusBadge.trim() ||
        proxyId !== null || groupId !== null || kernelVersion !== null || color !== null || browserTheme !== null || Object.values(clearOnExit).some(Boolean) ||
        avatarIcon !== null || customOverridesText.trim());
  const accountDirty = isAccountEditorDirty(accountEditorOpen, accountForm, otpauthInput, accountBaseline);
  const isDirty = profileDirty || accountDirty;
  const busy = saving || savingAccount || parsingOtpauth;

  React.useEffect(() => {
    const latest = detailQuery.data;
    if (!drawer.open || !isEdit || !latest || latest.profile.id !== profileId) return;
    // Account saves invalidate this query. A background refetch must not replace
    // an in-progress profile draft, even when the returned revision advances.
    if (baseline !== latest && (!baseline || !profileDirty)) hydrateProfile(latest);
  }, [drawer.open, isEdit, profileId, detailQuery.data, baseline, profileDirty, hydrateProfile]);

  React.useEffect(() => {
    if (!drawer.open || busy || activeTab !== "accounts" || !accountError?.field) return;
    const ref = accountError.field === "service" ? serviceRef : uriRef;
    // Wait for the tab/prompt to mount and for its focus restoration to finish.
    const timer = setTimeout(() => {
      ref.current?.focus({ preventScroll: true });
      ref.current?.scrollIntoView?.({ block: "nearest" });
    }, 0);
    return () => clearTimeout(timer);
  }, [drawer.open, busy, activeTab, accountError]);

  // A late async result or a system Quit must not affect a later drawer session.
  React.useLayoutEffect(() => {
    setPreflightLoading(false);
    setPreflightPreview(null);
    setPreflightError(null);
    return () => {
      drawerSession.current += 1;
      accountWritePending.current = false;
      saveAllPending.current = false;
      resolveAppExit(false);
    };
  }, [drawer.open, profileId, resolveAppExit]);

  React.useLayoutEffect(() => {
    if (!drawer.open) return;
    return registerBeforeAppExit(() => {
      if (busy || saveAllPending.current || accountWritePending.current || accountAction || leaveConfirmOpen || appExitDecision.current) {
        return Promise.resolve(false);
      }
      if (!isDirty) return Promise.resolve(true);
      return new Promise<boolean>((resolve) => {
        appExitDecision.current = resolve;
        if (accountDirty) {
          setAccountAction({ kind: "app" });
        } else {
          setPendingCloseAction("app");
          setLeaveConfirmOpen(true);
        }
      });
    });
  }, [drawer.open, busy, accountAction, leaveConfirmOpen, isDirty, accountDirty]);

  const handleDiscardDraft = () => {
    if (!isEdit || !detailQuery.data) return;
    hydrateProfile(detailQuery.data);
    setAccountEditorOpen(false);
    setAccountForm(emptyAccountForm());
    setOtpauthInput("");
    setAccountError(null);
    setSubmitError(null);
    setNameError(null);
    setOverridesError(null);
  };

  const cancelLeave = () => {
    setLeaveConfirmOpen(false);
    resolveAppExit(false);
    setPendingCloseAction("close");
  };

  const finishLeave = (target: LeaveTarget) => {
    if (target === "app") {
      // The native close policy may hide the window rather than unmount it.
      // If we reach this point with a dirty profile, its discard was confirmed.
      if (profileDirty) {
        if (isEdit && detailQuery.data) handleDiscardDraft();
        else closeDrawer();
      }
      resolveAppExit(true);
      return;
    }
    closeDrawer();
    if (target === "kernels") openSettingsSection("kernels", engineKind);
  };

  // Resume the original intent only after the user has dealt with the account
  // draft. The separate profile draft still has its usual discard confirmation.
  const continueAction = (action: DraftAction) => {
    switch (action.kind) {
      case "submit": void handleSaveProfile(); break;
      case "reset": handleDiscardDraft(); break;
      case "cancelAccount": closeAccountEditor(); break;
      case "addAccount": openAddAccount(); break;
      case "editAccount": openEditAccount(action.account); break;
      default:
        if (profileDirty) {
          setPendingCloseAction(action.kind);
          setLeaveConfirmOpen(true);
        } else {
          finishLeave(action.kind);
        }
    }
  };

  const requestAction = (action: DraftAction) => {
    if (busy || saveAllPending.current || accountWritePending.current || accountAction || leaveConfirmOpen) return;
    if (accountDirty && action.kind !== "submit") {
      setAccountAction(action);
    } else {
      continueAction(action);
    }
  };
  const requestCloseDrawer = () => requestAction({ kind: "close" });
  const handleOpenKernelSettings = () => requestAction({ kind: "kernels" });

  // Focus requested field (e.g. "proxy" from LaunchPreflightDialog)
  React.useEffect(() => {
    if (!drawer.open) return undefined;
    if (drawer.focusField === "proxy") {
      if (proxyFocusDoneRef.current) return undefined;
      setActiveTab("network");
      if (isEdit && detailQuery.isLoading) return undefined;
      const timer = setTimeout(() => {
        const el = proxyTriggerRef.current;
        if (el) {
          proxyFocusDoneRef.current = true;
          el.scrollIntoView?.({ block: "nearest" });
          el.focus();
        }
      }, 40);
      return () => clearTimeout(timer);
    }
    if (drawer.focusField === "name" && !isEdit) {
      const timer = setTimeout(() => {
        nameInputRef.current?.focus();
      }, 40);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [
    drawer.open,
    drawer.focusField,
    isEdit,
    detailQuery.isLoading,
    profileId,
  ]);

  // Compute proxy reuse advisory for selected proxy
  const selectedProxyReuseInfo = React.useMemo(() => {
    if (!proxyId) return null;
    const usage = selectedProxyUsageQuery.data;
    if (usage) {
      const otherIds = usage.profile_ids.filter((id) => id !== profileId);
      if (otherIds.length === 0) return null;
      const otherNames = usage.profile_names.filter(
        (_, idx) => usage.profile_ids[idx] !== profileId
      );
      const alreadyIncludesSelf =
        profileId !== null && usage.profile_ids.includes(profileId);
      return {
        count: alreadyIncludesSelf ? usage.count : usage.count + 1,
        names: otherNames.length > 0 ? otherNames : usage.profile_names,
      };
    }

    const fallback = proxyBindings?.get(proxyId);
    if (!fallback) return null;
    const otherIds = fallback.profileIds.filter((id) => id !== profileId);
    if (otherIds.length === 0) return null;
    const otherNames = fallback.profileNames.filter(
      (_, idx) => fallback.profileIds[idx] !== profileId
    );
    const alreadyIncludesSelf =
      profileId !== null && fallback.profileIds.includes(profileId);
    return {
      count: alreadyIncludesSelf
        ? fallback.profileIds.length
        : fallback.profileIds.length + 1,
      names: otherNames.length > 0 ? otherNames : fallback.profileNames,
    };
  }, [proxyId, selectedProxyUsageQuery.data, proxyBindings, profileId]);

  if (!drawer.open) {
    return null;
  }

  const toggleTag = (id: string) => {
    setTagIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const toggleExtension = (id: string) => {
    setExtensionIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  // Refetch failures leave the previous detail in the cache. Never use it to
  // authorize a retry while its replacement is pending or still unavailable.
  const refreshDetailForWrite = (id: string, force = false) => {
    const queryKey = queryKeys.profileDetail(id);
    const state = queryClient.getQueryState(queryKey);
    if (!force && state?.status === "success" && !state.isInvalidated && state.fetchStatus === "idle") {
      return null;
    }
    return queryClient.fetchQuery({ queryKey, queryFn: () => api.getProfileDetail(id), staleTime: 0 });
  };

  const handleSaveProfile = async () => {
    if (saving || saveAllPending.current || accountWritePending.current) return;
    const session = drawerSession.current;

    setNameError(null);
    setOverridesError(null);
    setSubmitError(null);

    const trimmedName = name.trim();
    if (!trimmedName) {
      setNameError(t("profileDrawer.nameRequired"));
      setActiveTab("basic");
      return;
    }

    if (!parsedOverrides) {
      setOverridesError(t("profileDrawer.fields.customOverridesInvalidJson"));
      setActiveTab("fingerprint");
      setAdvancedExpanded(true);
      return;
    }

    if (isEdit && (!baseline || !baseValues || !draftValues || waitingForPreset)) {
      if (waitingForPreset) setActiveTab("fingerprint");
      return;
    }
    saveAllPending.current = true;
    setSaving(true);
    let savedAccount = false;
    let shouldInvalidateEdit = false;
    try {
      const parsedUrls = parseStartupUrls(startupUrlsText);
      const trimmedBadge = statusBadge.trim() || null;

      if (!isEdit || !profileId) {
        const req: CreateProfileRequest = {
          name: trimmedName,
          engine_kind: engineKind,
          cdp_enabled: engineKind === "chromium" ? cdpEnabled : false,
          group_id: groupId,
          proxy_id: proxyId,
          kernel_version: kernelVersion,
          startup_urls: parsedUrls,
          notes,
          status_badge: trimmedBadge,
          color,
          avatar_icon: avatarIcon,
          browser_theme_color: browserTheme,
          clear_on_exit: clearOnExit,
          ubo_enabled: engineKind === "chromium" ? false : uboEnabled,
          target_os: targetOs,
          preset_id: fingerprintTier === "auto" ? null : selectedPresetId,
          network_policy: buildNetworkPolicy(),
          custom_overrides:
            Object.keys(parsedOverrides).length > 0
              ? parsedOverrides
              : null,
          tag_ids: tagIds,
          extension_ids: extensionIds,
        };

        await api.createProfile(req);
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
        void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
        if (session !== drawerSession.current) return;
        pushToast({
          message: t("profileDrawer.createdToast"),
          tone: "success",
        });
        closeDrawer();
        return;
      }

      if (!baseValues || !draftValues || !detailQuery.data) return;
      const currentPlan = () => {
        const latest = queryClient.getQueryData<ProfileDetailResponse>(queryKeys.profileDetail(profileId)) ?? detailQuery.data!;
        return planProfileEdit(baseValues, draftValues, profileEditValues(latest));
      };
      // Check for known conflicts before writing either entity, then recheck
      // before the profile write in case the account operation triggered a refresh.
      const refresh = refreshDetailForWrite(profileId);
      if (refresh) {
        await refresh;
        if (session !== drawerSession.current) return;
      }
      const beforeAccount = currentPlan();
      if (beforeAccount.conflict) {
        setSubmitError(t("profileDrawer.editConflict"));
        return;
      }
      if (accountDirty) {
        if (!(await handleSaveAccount())) return;
        if (session !== drawerSession.current) return;
        savedAccount = true;
        if (Object.keys(beforeAccount.patch).length) {
          // Account invalidation starts a detail refresh. Wait for its result
          // before basing a whole network_policy write on the cached detail.
          await refreshDetailForWrite(profileId, true);
          if (session !== drawerSession.current) return;
        }
      }
      const { patch, conflict } = currentPlan();
      if (conflict) {
        const message = t("profileDrawer.editConflict");
        setSubmitError(savedAccount ? t("profileDrawer.accountSavedProfileFailed", { message }) : message);
        return;
      }
      if (Object.keys(patch).length > 0) {
        const updated = await api.updateProfile(profileId, patch);
        shouldInvalidateEdit = true;
        if (updated) queryClient.setQueryData(queryKeys.profileDetail(profileId), updated);
      }
      if (session !== drawerSession.current) return;
      if (Object.keys(patch).length > 0 || savedAccount) {
        pushToast({ message: t("profileDrawer.savedToast"), tone: "success" });
      }
      closeDrawer();
    } catch (err) {
      if (session === drawerSession.current) {
        const message = formatAppError(t, err);
        setSubmitError(savedAccount ? t("profileDrawer.accountSavedProfileFailed", { message }) : message);
      }
    } finally {
      if (shouldInvalidateEdit && profileId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.profileDetail(profileId),
        });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
        void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxies });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.proxyUsageAll,
        });
      }
      if (session === drawerSession.current) {
        saveAllPending.current = false;
        setSaving(false);
      }
    }
  };

  // Account & 2FA Handlers
  const openAddAccount = () => {
    setAccountBaseline(null);
    setAccountForm(emptyAccountForm());
    setOtpauthInput("");
    setAccountError(null);
    setAccountEditorOpen(true);
  };

  const openEditAccount = (account: ProfileAccount) => {
    setAccountBaseline(account);
    setAccountForm({
      id: account.id,
      service_label: account.service_label,
      username_or_email: account.username_or_email,
      site_origin: account.site_origin ?? "",
      password: "",
      clear_password: false,
      secret_notes: "",
      clear_secret_notes: false,
      totp_secret: "",
      clear_totp_secret: false,
      totp_digits: account.totp_digits === 8 ? 8 : 6,
      totp_period: String(account.totp_period || 30),
      totp_algorithm: account.totp_algorithm,
      hasExistingPassword: Boolean(account.has_password),
      hasExistingNotes: account.has_secret_notes,
      hasExistingTotp: account.has_totp,
    });
    setOtpauthInput("");
    setAccountError(null);
    setAccountEditorOpen(true);
  };

  const handleParseOtpauth = async () => {
    const uri = otpauthInput.trim();
    if (!uri || parsingOtpauth) return;
    const session = drawerSession.current;
    setParsingOtpauth(true);
    setAccountError(null);
    try {
      const parsed = await api.parseOtpauthUri(uri);
      if (session !== drawerSession.current) return;
      setOtpauthInput("");
      setAccountForm((prev) => ({
        ...prev,
        service_label:
          prev.service_label.trim() || parsed.issuer || parsed.label || "",
        username_or_email:
          prev.username_or_email.trim() || parsed.account_name || "",
        totp_secret: parsed.secret_base32,
        clear_totp_secret: false,
        totp_digits: parsed.digits === 8 ? 8 : 6,
        totp_period: String(parsed.period > 0 ? parsed.period : 30),
        totp_algorithm: parsed.algorithm,
      }));
      pushToast({
        message: t("profileDrawer.accounts.otpauthParsed"),
        tone: "success",
      });
    } catch (err) {
      if (session === drawerSession.current) setAccountError({ field: "uri", message: formatAppError(t, err) });
    } finally {
      if (session === drawerSession.current) setParsingOtpauth(false);
    }
  };

  const handleSaveAccount = async (notify = false): Promise<boolean> => {
    if (!profileId || savingAccount || parsingOtpauth || accountWritePending.current) return false;
    if (otpauthInput.trim()) {
      setActiveTab("accounts");
      setAccountError({ field: "uri", message: t("profileDrawer.accounts.applyUriBeforeSave") });
      return false;
    }
    const session = drawerSession.current;
    const serviceLabel = accountForm.service_label.trim();
    if (!serviceLabel) {
      setActiveTab("accounts");
      setAccountError({ field: "service", message: t("profileDrawer.accounts.serviceRequired") });
      return false;
    }

    const clampedPeriod = parseClampedTotpPeriod(accountForm.totp_period);
    const trimmedOrigin = accountForm.site_origin.trim();

    accountWritePending.current = true;
    setSavingAccount(true);
    setAccountError(null);
    try {
      if (accountBaseline) {
        const refresh = refreshDetailForWrite(profileId);
        if (refresh) {
          await refresh;
          if (session !== drawerSession.current) return false;
        }
        const latest = queryClient.getQueryData<ProfileDetailResponse>(queryKeys.profileDetail(profileId));
        const persisted = latest?.accounts.find((item) => item.id === accountBaseline.id);
        if (!persisted || persisted.revision !== accountBaseline.revision) {
          setActiveTab("accounts");
          setAccountError({ message: t("profileDrawer.accounts.editConflict") });
          return false;
        }
      }
      await api.upsertProfileAccount({
        id: accountForm.id,
        profile_id: profileId,
        service_label: serviceLabel,
        username_or_email: accountForm.username_or_email.trim(),
        site_origin: trimmedOrigin.length > 0 ? trimmedOrigin : null,
        password:
          accountForm.password.length > 0 ? accountForm.password : null,
        clear_password: accountForm.clear_password,
        secret_notes:
          accountForm.secret_notes.length > 0
            ? accountForm.secret_notes
            : null,
        clear_secret_notes: accountForm.clear_secret_notes,
        totp_secret:
          accountForm.totp_secret.trim().length > 0
            ? accountForm.totp_secret.trim()
            : null,
        clear_totp_secret: accountForm.clear_totp_secret,
        totp_digits: accountForm.totp_digits,
        totp_period: clampedPeriod,
        totp_algorithm: accountForm.totp_algorithm,
      });

      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profileId),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileAccounts(profileId),
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileTotpAll,
      });
      if (session !== drawerSession.current) return false;
      // Do not keep displaying an old value while refetch is pending or failed.
      clearRevealedNotes();
      setAccountEditorOpen(false);
      setAccountBaseline(null);
      setAccountForm(emptyAccountForm());
      setOtpauthInput("");
      if (notify) pushToast({ message: t("profileDrawer.accounts.savedToast"), tone: "success" });
      return true;
    } catch (err) {
      if (session === drawerSession.current) {
        setActiveTab("accounts");
        setAccountError({ message: formatAppError(t, err) });
      }
      return false;
    } finally {
      if (session === drawerSession.current) {
        accountWritePending.current = false;
        setSavingAccount(false);
      }
    }
  };

  const closeAccountEditor = () => {
    setAccountEditorOpen(false);
    setAccountForm(emptyAccountForm());
    setOtpauthInput("");
    setAccountError(null);
  };

  const answerAccountPrompt = async (choice: "save" | "discard" | "stay") => {
    if (!accountAction || busy || accountWritePending.current) return;
    const action = accountAction;
    const session = drawerSession.current;
    setAccountAction(null);
    if (choice === "stay") {
      resolveAppExit(false);
      setActiveTab("accounts");
      return;
    }
    if (choice === "save" && !(await handleSaveAccount())) {
      if (session !== drawerSession.current) return;
      resolveAppExit(false);
      setActiveTab("accounts");
      return;
    }
    // App close can hide rather than unmount the drawer. For mixed drafts wait
    // until the profile confirmation too, so cancelling that second prompt is safe.
    if (choice === "discard" && action.kind === "app" && !profileDirty) {
      closeAccountEditor();
    }
    continueAction(action);
  };

  const handleAccountEditorKeyDown = (
    e: React.KeyboardEvent<HTMLDivElement>
  ) => {
    if (e.key !== "Enter" || e.nativeEvent.isComposing || e.keyCode === 229) {
      return;
    }
    const target = e.target as HTMLElement | null;
    if (!target || target.tagName !== "INPUT") {
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    if (target.id === "otpauth-uri-input") {
      if (otpauthInput.trim()) {
        void handleParseOtpauth();
      }
      return;
    }
    void handleSaveAccount(true);
  };

  const handleToggleRevealNotes = async (accountId: string) => {
    if (revealedNotes[accountId] !== undefined) {
      setRevealedNotes((prev) => {
        const next = { ...prev };
        delete next[accountId];
        return next;
      });
      return;
    }
    if (revealRequest.current || !bootstrap.vault_status.unlocked) return;
    const request = Symbol();
    revealRequest.current = request;
    setRevealingId(accountId);
    try {
      const secret = await api.revealAccountSecretNotes(accountId);
      if (request !== revealRequest.current) return;
      setRevealedNotes((prev) => ({
        ...prev,
        [accountId]: secret ?? "",
      }));
    } catch (err) {
      if (request !== revealRequest.current) return;
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      if (request === revealRequest.current) {
        revealRequest.current = null;
        setRevealingId(null);
      }
    }
  };

  const handleConfirmDeleteAccount = async () => {
    if (!deleteAccountTarget || !profileId || deletingAccount) return;
    const session = drawerSession.current;
    setDeletingAccount(true);
    try {
      await api.deleteProfileAccount(deleteAccountTarget.id);
      if (session === drawerSession.current) clearRevealedNotes();
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profileId),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileAccounts(profileId),
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.profileTotpAll,
      });
      setDeleteAccountTarget(null);
    } catch (err) {
      pushToast({
        message: formatAppError(t, err),
        tone: "danger",
      });
    } finally {
      setDeletingAccount(false);
    }
  };

  const handleRunPreflightPreview = async () => {
    if (!profileId || preflightLoading) return;
    const session = drawerSession.current;
    setPreflightLoading(true);
    setPreflightPreview(null);
    setPreflightError(null);
    try {
      const preview = await api.previewFingerprintPreflight(profileId);
      if (session === drawerSession.current) setPreflightPreview(preview);
    } catch (err) {
      if (session === drawerSession.current) setPreflightError(formatAppError(t, err));
    } finally {
      if (session === drawerSession.current) setPreflightLoading(false);
    }
  };

  const isChromium = engineKind === "chromium";
  const accounts = detailQuery.data?.accounts ?? [];
  const groups = groupsQuery.data ?? [];
  const tags = tagsQuery.data ?? [];
  const proxies = proxiesQuery.data ?? [];
  const kernels = (kernelsQuery.data ?? []).filter(
    (k) => (k.engine_kind ?? "camoufox") === engineKind
  );
  const effectiveActiveKernelVersion = isChromium
    ? (bootstrap.active_chromium_kernel?.version ?? null)
    : (bootstrap.active_kernel?.version ?? null);
  const hasMissingEngineKernel =
    !effectiveActiveKernelVersion && kernels.length === 0;
  const hasUninstalledPinnedKernel =
    kernelVersion !== null &&
    !kernels.some((k) => k.version === kernelVersion);
  const followKernelLabel = effectiveActiveKernelVersion
    ? `${t("profileDrawer.fields.followActiveKernel")} (${effectiveActiveKernelVersion})`
    : t("profileDrawer.fields.followActiveKernel");
  const extensions = (extensionsQuery.data ?? []).filter(
    (ext) => (ext.engine_kind ?? "camoufox") === engineKind
  );
  const presets = presetsQuery.data ?? [];
  const effectiveStatus = profileId
    ? (liveStatuses[profileId] ?? detailQuery.data?.runtime_status ?? "idle")
    : "idle";
  const isRunningOrTransition =
    effectiveStatus === "running" ||
    effectiveStatus === "external_running" ||
    effectiveStatus === "starting" ||
    effectiveStatus === "stopping" ||
    effectiveStatus === "checking_proxy";
  const hasCustomAddonOverride = Boolean(
    detailQuery.data?.has_custom_addon_override
  );
  const cdpWsUrl = detailQuery.data?.cdp_ws_url ?? null;
  const liveCdpPort = isEdit ? (detailQuery.data?.cdp_port ?? null) : null;
  const cdpSnippet = buildCdpConnectSnippet(cdpTool, liveCdpPort);
  const diskUsage = diskUsageQuery.data ?? null;

  const handleSaveTemplate = () => {
    const label = templateNameDraft.trim();
    if (!label) return;

    let parsedOverrides: Record<string, unknown> = {};
    const trimmedOverrides = customOverridesText.trim();
    if (trimmedOverrides.length > 0) {
      try {
        const parsed: unknown = JSON.parse(trimmedOverrides);
        if (isPlainJsonObject(parsed)) {
          parsedOverrides = parsed;
        }
      } catch {
        parsedOverrides = {};
      }
    }

    const result = saveProfileTemplate({
      name: label,
      engineType: engineKind,
      kernelVersion,
      targetOs,
      presetId: selectedPresetId,
      groupId,
      tagIds: [...tagIds],
      proxyId,
      notes: notes.trim(),
      startupUrls: parseStartupUrls(startupUrlsText),
      uboEnabled: engineKind === "chromium" ? false : uboEnabled,
      cdpEnabled: engineKind === "chromium" ? cdpEnabled : false,
      autoProxyAlign,
      strictProxy: optionToStrictProxy(strictProxyOption),
      webrtcIpv4Only,
      extensionIds: [...extensionIds],
      customOverrides: parsedOverrides,
    });

    if (result.ok) {
      pushToast({
        message: t("profileDrawer.templateSavedToast", { name: label }),
        tone: "success",
      });
      setSaveTemplateOpen(false);
      setTemplateNameDraft("");
    } else if (result.reason === "limit") {
      pushToast({
        message: t("profileDrawer.templateLimitToast", {
          max: TEMPLATE_LIMIT,
        }),
        tone: "warning",
      });
    }
  };

  const handleCopyText = (text: string) => {
    void writeClipboardText(text).then((ok) => {
      pushToast({
        message: ok ? t("common.copied") : t("common.clipboardFailed"),
        tone: ok ? "success" : "danger",
        durationMs: ok ? 1800 : 4000,
      });
    });
  };

  const drawerTabs: ReadonlyArray<{
    id: ProfileDrawerTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badgeCount?: number;
  }> = [
    {
      id: "basic",
      label: t("profileDrawer.tabs.basic"),
      icon: SlidersHorizontal,
    },
    {
      id: "network",
      label: t("profileDrawer.tabs.network"),
      icon: Globe,
    },
    {
      id: "fingerprint",
      label: t("profileDrawer.tabs.fingerprint"),
      icon: Cpu,
    },
    {
      id: "accounts",
      label: t("profileDrawer.tabs.accounts"),
      icon: KeyRound,
      badgeCount: isEdit && accounts.length > 0 ? accounts.length : undefined,
    },
    {
      id: "automation",
      label: t("profileDrawer.tabs.automation"),
      icon: Terminal,
    },
    {
      id: "extensions",
      label: t("profileDrawer.tabs.extensionsStorage"),
      icon: Puzzle,
      badgeCount: extensionIds.length > 0 ? extensionIds.length : undefined,
    },
  ];

  const drawerTitle = isEdit
    ? t("profileDrawer.editTitle")
    : t("profileDrawer.createTitle");
  const engineLabel = isChromium
    ? t("engines.chromium")
    : t("engines.camoufoxFull");

  return (
    <>
      <Dialog
        open={true}
        onOpenChange={(open) => {
          if (!open && !saving) {
            requestCloseDrawer();
          }
        }}
      >
        <DialogContent
          aria-describedby={undefined}
          closeLabel={t("common.close")}
          data-testid="profile-drawer"
          onEscapeKeyDown={(event) => {
            // Focus can reach Cancel before Radix transfers Escape to the nested dialog.
            if (leaveConfirmOpen) {
              event.preventDefault();
              cancelLeave();
            }
          }}
          className={cn(
            "h-[720px] max-h-[86%] w-[calc(100%-32px)] max-w-[752px]",
            "overflow-hidden p-0"
          )}
        >
          <form
            inert={saving || savingAccount || parsingOtpauth}
            onSubmit={(e) => {
              e.preventDefault();
              requestAction({ kind: "submit" });
            }}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            <DialogHeader className="shrink-0 px-5 pt-4 pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2 pr-8">
                <div className="flex flex-wrap items-center gap-2">
                  <DialogTitle className="text-[14.5px]">
                    {drawerTitle}
                  </DialogTitle>
                  <Badge
                    data-testid="drawer-engine-badge"
                    variant={isChromium ? "accent" : "neutral"}
                    title={t("profileDrawer.engineReadonlyHint")}
                  >
                    {engineLabel}
                  </Badge>
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="xs"
                  data-testid="profile-drawer-save-template-btn"
                  disabled={saving}
                  onClick={() => {
                    setSaveTemplateOpen((prev) => {
                      const next = !prev;
                      if (next) {
                        setTemplateNameDraft("");
                      }
                      return next;
                    });
                  }}
                >
                  <BookTemplate className="h-3 w-3" />
                  <span>{t("profileDrawer.saveAsTemplate")}</span>
                </Button>
              </div>
              {saveTemplateOpen && (
                <div className="mt-2 flex items-center gap-1.5 pr-8">
                  <Input
                    value={templateNameDraft}
                    onChange={(e) => setTemplateNameDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleSaveTemplate();
                      } else if (e.key === "Escape") {
                        e.preventDefault();
                        e.stopPropagation();
                        setSaveTemplateOpen(false);
                      }
                    }}
                    placeholder={t("profileDrawer.templateNamePrompt")}
                    aria-label={t("profileDrawer.saveAsTemplate")}
                    data-testid="profile-drawer-template-name-input"
                    autoFocus
                    className="h-(--control-xs) min-w-0 flex-1 text-[11.5px]"
                  />
                  <Button
                    type="button"
                    variant="primary"
                    size="xs"
                    data-testid="profile-drawer-template-confirm-btn"
                    disabled={!templateNameDraft.trim()}
                    onClick={handleSaveTemplate}
                  >
                    {t("common.save")}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => setSaveTemplateOpen(false)}
                  >
                    {t("common.cancel")}
                  </Button>
                </div>
              )}
            </DialogHeader>

            <Tabs
              value={activeTab}
              onValueChange={(val) => setActiveTab(val as ProfileDrawerTab)}
              orientation={verticalTabs ? "vertical" : "horizontal"}
              className="flex min-h-0 flex-1 flex-col overflow-hidden md:flex-row"
            >
              <TabsList
                plain
                aria-label={drawerTitle}
                className={cn(
                  "flex w-full shrink-0 flex-row items-stretch",
                  "justify-start gap-1 overflow-x-auto rounded-none",
                  "bg-transparent px-4 py-2",
                  "md:w-[164px] md:shrink-0 md:flex-col md:overflow-x-visible",
                  "md:overflow-y-auto md:px-2.5 md:py-3"
                )}
              >
                {drawerTabs.map(({ id, label, icon: Icon, badgeCount }) => (
                  <TabsTrigger
                    key={id}
                    value={id}
                    data-testid={`drawer-tab-${id}`}
                    title={label}
                    className={cn(
                      "mb-0 shrink-0 justify-start gap-1.5",
                      "min-h-(--control-toolbar) rounded-[var(--radius-md)] px-2 py-2 md:px-3",
                      "text-left text-[12.5px] font-normal whitespace-nowrap",
                      "text-text-secondary transition-colors",
                      "data-[state=inactive]:hover:bg-[var(--tint-hover)]",
                      "data-[state=active]:font-medium",
                      "md:w-full"
                    )}
                  >
                    <Icon className="hidden h-3.5 w-3.5 shrink-0 opacity-80 md:block" />
                    <span className="min-w-0 truncate md:flex-1">{label}</span>
                    {badgeCount !== undefined && (
                      <span
                        className={cn(
                          "inline-flex h-4 min-w-4 shrink-0 items-center",
                          "justify-center rounded-full bg-bg-surface px-1",
                          "font-mono text-[10px] tabular-nums text-text-muted",
                          "ring-1 ring-inset ring-border-hairline"
                        )}
                      >
                        {badgeCount}
                      </span>
                    )}
                  </TabsTrigger>
                ))}
              </TabsList>

              <DialogBody key={activeTab} className="@container/editor min-h-0 min-w-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4 [scrollbar-gutter:stable]">
                {isEdit && detailQuery.isLoading ? (
                  <div className="py-12 text-center text-[12px] text-text-muted">
                    {t("common.loading")}
                  </div>
                ) : isEdit && detailQuery.isError && !detailQuery.data ? (
                  <div
                    role="alert"
                    data-testid="profile-drawer-load-error"
                    className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3.5 py-3 text-[12px] text-status-danger"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                      <span className="min-w-0 [overflow-wrap:anywhere]">
                        {formatAppError(t, detailQuery.error)}
                      </span>
                    </div>
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => void detailQuery.refetch()}
                    >
                      {t("common.retry")}
                    </Button>
                  </div>
                ) : (
                  <>
                    {/* ==================== TAB 1: BASIC ==================== */}
                    <TabsContent value="basic" className="space-y-4">
                      {hasCustomAddonOverride && (
                        <div
                          role="alert"
                          data-testid="drawer-custom-addon-override-warning"
                          className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[11.5px] leading-[1.6] text-status-warn"
                        >
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>
                            {t("profileDrawer.customAddonOverrideWarning")}
                          </span>
                        </div>
                      )}
                      {/* Profile Name */}
                      <div className="space-y-1.5">
                        <label
                          htmlFor="profile-name-input"
                          className="block text-[12px] font-medium text-text-primary"
                        >
                          {t("profileDrawer.fields.name")}{" "}
                          <span className="text-status-danger">*</span>
                        </label>
                        <div className="flex items-center gap-2.5">
                          <AvatarPickerPopover
                            name={name}
                            color={color}
                            avatarIcon={avatarIcon}
                            targetOs={targetOs}
                            disabled={saving}
                            size="lg"
                            testId="drawer-avatar-trigger"
                            onChangeAvatarIcon={setAvatarIcon}
                            onChangeColor={setColor}
                          />
                          <Input
                            ref={nameInputRef}
                            id="profile-name-input"
                            value={name}
                            error={Boolean(nameError)}
                            onChange={(e) => {
                              setName(e.target.value);
                              setNameError(null);
                            }}
                            placeholder={t("profileDrawer.fields.namePlaceholder")}
                            className="min-w-0 flex-1"
                          />
                        </div>
                        {nameError && (
                          <p className="text-[11px] text-status-danger">
                            {nameError}
                          </p>
                        )}
                      </div>

                      {/* Browser Engine & Kernel Card */}
                      <div
                        data-testid="drawer-engine-kernel-card"
                        className={cn(
                          "space-y-3 rounded-[var(--radius-lg)]",
                          "bg-[var(--tint-subtle)] p-3.5"
                        )}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div
                            className={cn(
                              "flex items-center gap-1.5 text-[12px]",
                              "font-medium text-text-primary"
                            )}
                          >
                            <Cpu className="h-3.5 w-3.5 text-text-secondary" />
                            <span>
                              {t("profileDrawer.engineKernelSection")}
                            </span>
                          </div>
                          {hasMissingEngineKernel && (
                            <div className="flex items-center gap-1.5">
                              <Badge variant="warn">
                                {t("quickCreate.notInstalledBadge")}
                              </Badge>
                              <button
                                type="button"
                                data-testid="drawer-install-kernel-btn"
                                disabled={saving}
                                onClick={handleOpenKernelSettings}
                                className={cn(
                                  "inline-flex items-center gap-0.5 rounded-full",
                                  "px-2 py-0.5 text-[11px] font-medium",
                                  "text-accent-text transition-colors",
                                  "hover:bg-accent-subtle disabled:opacity-50"
                                )}
                              >
                                <span>
                                  {t("profileDrawer.installKernelLink")}
                                </span>
                                <ArrowUpRight className="h-3 w-3" />
                              </button>
                            </div>
                          )}
                        </div>

                        <div className="grid grid-cols-1 gap-3 @[420px]/editor:grid-cols-2">
                          <div className="space-y-1">
                            <span className="block text-[11px] font-medium text-text-secondary">
                              {t("profileDrawer.engineLabel")}
                            </span>
                            <div
                              title={t("profileDrawer.engineReadonlyHint")}
                              className={cn(
                                "cfm-field flex h-(--control-md) items-center justify-between gap-2",
                                "rounded-[var(--radius-md)] border border-transparent",
                                "bg-[var(--tint-input)] px-3",
                                "text-[12.5px] text-text-primary"
                              )}
                            >
                              <span className="truncate font-medium">
                                {engineLabel}
                              </span>
                              <span className="shrink-0 font-mono text-[10.5px] text-text-muted">
                                {isChromium ? "Blink" : "Gecko"}
                              </span>
                            </div>
                          </div>

                          <div className="space-y-1">
                            <label className="block text-[11px] font-medium text-text-secondary">
                              {isChromium
                                ? t("profileDrawer.fields.chromiumKernelVersion")
                                : t("profileDrawer.fields.kernelVersion")}
                            </label>
                            <Select
                              value={kernelVersion ?? SENTINEL_FOLLOW_KERNEL}
                              onValueChange={(val) =>
                                setKernelVersion(
                                  val === SENTINEL_FOLLOW_KERNEL ? null : val
                                )
                              }
                            >
                              <SelectTrigger data-testid="drawer-kernel-select">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value={SENTINEL_FOLLOW_KERNEL}>
                                  {followKernelLabel}
                                </SelectItem>
                                {hasUninstalledPinnedKernel && kernelVersion && (
                                  <SelectItem value={kernelVersion}>
                                    <span className="font-mono tabular-nums">
                                      {kernelVersion} (
                                      {t("quickCreate.notInstalledBadge")})
                                    </span>
                                  </SelectItem>
                                )}
                                {kernels.map((kernel) => (
                                  <SelectItem
                                    key={kernel.version}
                                    value={kernel.version}
                                  >
                                    <span className="font-mono tabular-nums">
                                      {isChromium
                                        ? kernel.firefox_major > 0
                                          ? `${kernel.version} (Cr ${kernel.firefox_major})`
                                          : kernel.version
                                        : `${kernel.version} (FF ${kernel.firefox_major})`}
                                    </span>
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      </div>

                      {/* Group + Status Badge */}
                      <div className="grid grid-cols-1 gap-3 @[390px]/editor:grid-cols-2">
                        <div className="space-y-1.5">
                          <label className="block text-[12px] font-medium text-text-primary">
                            {t("profileDrawer.fields.group")}
                          </label>
                          <Select
                            value={groupId ?? SENTINEL_NONE}
                            onValueChange={(val) =>
                              setGroupId(val === SENTINEL_NONE ? null : val)
                            }
                          >
                            <SelectTrigger>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value={SENTINEL_NONE}>
                                {t("profileDrawer.fields.noGroup")}
                              </SelectItem>
                              {groups.map((item) => (
                                <SelectItem
                                  key={item.group.id}
                                  value={item.group.id}
                                >
                                  {item.group.name}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>

                        <div className="space-y-1.5">
                          <label
                            htmlFor="profile-badge-input"
                            className="block text-[12px] font-medium text-text-primary"
                          >
                            {t("profileDrawer.fields.statusBadge")}
                          </label>
                          <Input
                            id="profile-badge-input"
                            value={statusBadge}
                            onChange={(e) => setStatusBadge(e.target.value)}
                            placeholder={t("common.optional")}
                          />
                        </div>
                      </div>

                      {/* Tags Toggle Chips */}
                      {tags.length > 0 && (
                        <div className="space-y-1.5">
                          <span className="block text-[12px] font-medium text-text-primary">
                            {t("profileDrawer.fields.tags")}
                          </span>
                          <div className="flex flex-wrap gap-1.5">
                            {tags.map((item) => {
                              const selected = tagIds.includes(item.tag.id);
                              return (
                                <button
                                  key={item.tag.id}
                                  type="button"
                                  onClick={() => toggleTag(item.tag.id)}
                                  className={cn(
                                    "inline-flex items-center gap-1 rounded-[var(--radius-sm)] border px-2 py-0.5 text-[11px] font-medium transition-colors",
                                    selected
                                      ? "border-accent bg-accent-subtle text-accent-text"
                                      : "border-border-hairline bg-bg-surface-subtle text-text-secondary hover:bg-bg-surface-hover"
                                  )}
                                >
                                  {selected && (
                                    <Check className="h-3 w-3 shrink-0" />
                                  )}
                                  <span>{item.tag.name}</span>
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      )}

                      <ProfileColors
                        accent={color}
                        onAccent={setColor}
                        theme={browserTheme}
                        onTheme={setBrowserTheme}
                      />

                      {/* Startup URLs */}
                      <div className="space-y-1.5">
                        <label
                          htmlFor="profile-urls-textarea"
                          className="block text-[12px] font-medium text-text-primary"
                        >
                          {t("profileDrawer.fields.startupUrls")}
                        </label>
                        <Textarea
                          id="profile-urls-textarea"
                          mono
                          rows={3}
                          value={startupUrlsText}
                          onChange={(e) => setStartupUrlsText(e.target.value)}
                          placeholder={t(
                            "profileDrawer.fields.startupUrlsPlaceholder"
                          )}
                        />
                      </div>

                      {/* Notes */}
                      <div className="space-y-1.5">
                        <label
                          htmlFor="profile-notes-textarea"
                          className="block text-[12px] font-medium text-text-primary"
                        >
                          {t("profileDrawer.fields.notes")}
                        </label>
                        <Textarea
                          id="profile-notes-textarea"
                          rows={2}
                          value={notes}
                          onChange={(e) => setNotes(e.target.value)}
                          placeholder={t(
                            "profileDrawer.fields.notesPlaceholder"
                          )}
                        />
                      </div>
                    </TabsContent>

                    {/* ================ TAB 2: PROXY & NETWORK ================ */}
                    <TabsContent
                      value="network"
                      className="space-y-4"
                      data-testid="drawer-network-panel"
                    >
                      {/* Proxy Select + Reuse Advisory */}
                      <div className="space-y-1.5">
                        <label className="block text-[12px] font-medium text-text-primary">
                          {t("profileDrawer.fields.proxy")}
                        </label>
                        <Select
                          value={proxyId ?? SENTINEL_NONE}
                          onValueChange={(val) =>
                            setProxyId(val === SENTINEL_NONE ? null : val)
                          }
                        >
                          <SelectTrigger
                            ref={proxyTriggerRef}
                            data-testid="drawer-proxy-select"
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value={SENTINEL_NONE}>
                              {t("profileDrawer.fields.noProxy")}
                            </SelectItem>
                            {proxies.map((item) => {
                              const binding = proxyBindings?.get(item.id);
                              const otherCount =
                                binding?.profileIds.filter(
                                  (id) => id !== profileId
                                ).length ?? 0;
                              const label =
                                item.name || `${item.host}:${item.port}`;
                              return (
                                <SelectItem key={item.id} value={item.id}>
                                  <span className="inline-flex items-center gap-1.5">
                                    <CountryFlag
                                      countryCode={item.last_country}
                                    />
                                    <span>{label}</span>
                                    {otherCount >= 1 && (
                                      <span className="font-mono text-[11px] text-status-warn">
                                        ({binding?.profileIds.length ??
                                          otherCount})
                                      </span>
                                    )}
                                  </span>
                                </SelectItem>
                              );
                            })}
                          </SelectContent>
                        </Select>

                        {selectedProxyReuseInfo && (
                          <div
                            data-testid="drawer-proxy-reuse-warning"
                            className={cn(
                              "flex items-start gap-2 rounded-[var(--radius-md)]",
                              "border border-status-warn-border bg-status-warn-bg",
                              "px-2.5 py-2 text-[11px] leading-[1.6] text-status-warn"
                            )}
                          >
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                            <span>
                              {t("profileDrawer.proxyReuseWarning", {
                                count: selectedProxyReuseInfo.count,
                                names: selectedProxyReuseInfo.names.join(", "),
                              })}
                            </span>
                          </div>
                        )}
                      </div>

                      {/* Network Alignment Controls */}
                      <div
                        className={cn(
                          "space-y-3 rounded-[var(--radius-md)] border",
                          "border-border-hairline bg-bg-surface-subtle/40 p-3"
                        )}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="space-y-0.5">
                            <label
                              htmlFor="profile-auto-align"
                              className="text-[12px] font-medium text-text-primary"
                            >
                              {t("profileDrawer.fields.autoProxyAlign")}
                            </label>
                            <p className="text-[11px] leading-[1.6] text-text-secondary">
                              {t("profileDrawer.fields.autoProxyAlignDesc")}
                            </p>
                          </div>
                          <Switch
                            id="profile-auto-align"
                            checked={autoProxyAlign}
                            onCheckedChange={setAutoProxyAlign}
                          />
                        </div>

                        <div className="space-y-1">
                          <label className="block text-[12px] font-medium text-text-primary">
                            {t("profileDrawer.fields.strictProxy")}
                          </label>
                          <Select
                            value={strictProxyOption}
                            onValueChange={(val) =>
                              setStrictProxyOption(val as StrictProxyOption)
                            }
                          >
                            <SelectTrigger>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="inherit">
                                {t("profileDrawer.fields.strictProxyInherit")}
                              </SelectItem>
                              <SelectItem value="on">
                                {t("profileDrawer.fields.strictProxyOn")}
                              </SelectItem>
                              <SelectItem value="off">
                                {t("profileDrawer.fields.strictProxyOff")}
                              </SelectItem>
                            </SelectContent>
                          </Select>
                        </div>

                        <div className="space-y-1">
                          <label
                            htmlFor="profile-tz-override"
                            className="block text-[11px] font-medium text-text-secondary"
                          >
                            {t("profileDrawer.fields.timezoneOverride")}
                          </label>
                          <Input
                            id="profile-tz-override"
                            mono
                            value={timezoneOverride}
                            onChange={(e) =>
                              setTimezoneOverride(e.target.value)
                            }
                            placeholder={t(
                              "profileDrawer.fields.timezonePlaceholder"
                            )}
                            className="h-7 text-[12px]"
                          />
                        </div>

                        <div className="grid grid-cols-2 gap-2.5">
                          <div className="space-y-1">
                            <label
                              htmlFor="profile-lang-override"
                              className="block text-[11px] font-medium text-text-secondary"
                            >
                              {t("profileDrawer.fields.localeLang")}
                            </label>
                            <Input
                              id="profile-lang-override"
                              mono
                              value={localeLangOverride}
                              onChange={(e) =>
                                setLocaleLangOverride(e.target.value)
                              }
                              placeholder={t(
                                "profileDrawer.fields.localeLangPlaceholder"
                              )}
                              className="h-7 text-[12px]"
                            />
                          </div>
                          <div className="space-y-1">
                            <label
                              htmlFor="profile-region-override"
                              className="block text-[11px] font-medium text-text-secondary"
                            >
                              {t("profileDrawer.fields.localeRegion")}
                            </label>
                            <Input
                              id="profile-region-override"
                              mono
                              value={localeRegionOverride}
                              onChange={(e) =>
                                setLocaleRegionOverride(e.target.value)
                              }
                              placeholder={t(
                                "profileDrawer.fields.localeRegionPlaceholder"
                              )}
                              className="h-7 text-[12px]"
                            />
                          </div>
                        </div>

                        <div className="flex items-start justify-between gap-3 pt-2.5">
                          <div className="space-y-0.5">
                            <label
                              htmlFor="profile-webrtc-ipv4"
                              className="text-[12px] font-medium text-text-primary"
                            >
                              {t("profileDrawer.fields.webrtcIpv4Only")}
                            </label>
                            <p className="text-[11px] leading-[1.6] text-text-secondary">
                              {t("profileDrawer.fields.webrtcIpv4OnlyDesc")}
                            </p>
                          </div>
                          <Switch
                            id="profile-webrtc-ipv4"
                            checked={webrtcIpv4Only}
                            onCheckedChange={setWebrtcIpv4Only}
                          />
                        </div>
                      </div>
                    </TabsContent>

                    {/* ================= TAB 5: AUTOMATION ================= */}
                    <TabsContent
                      value="automation"
                      className="space-y-4"
                      data-testid="drawer-automation-panel"
                    >
                      {/* Chromium Local CDP Control & Live Endpoint */}
                      {isChromium ? (
                        <div
                          data-testid="drawer-cdp-card"
                          className={cn(
                            "space-y-2.5 rounded-[var(--radius-md)] border",
                            "border-border-hairline bg-bg-surface-subtle/40 p-3"
                          )}
                        >
                          <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0 space-y-0.5">
                              <label
                                htmlFor="profile-cdp-switch"
                                className="flex items-center gap-1.5 text-[12px] font-medium text-text-primary"
                              >
                                <Terminal className="h-3.5 w-3.5 text-text-secondary" />
                                <span>{t("profileDrawer.cdp.title")}</span>
                              </label>
                              <p className="text-[11px] leading-[1.6] text-text-secondary">
                                {t("profileDrawer.cdp.desc")}
                              </p>
                            </div>
                            <Switch
                              id="profile-cdp-switch"
                              data-testid="drawer-cdp-switch"
                              checked={cdpEnabled}
                              onCheckedChange={setCdpEnabled}
                            />
                          </div>

                          {isEdit && cdpEnabled && (
                            <div className="pt-2">
                              {cdpWsUrl ? (
                                <div className="space-y-1">
                                  <span className="block text-[11px] font-medium text-text-secondary">
                                    {t("profileDrawer.cdp.endpointLabel")}
                                  </span>
                                  <div className="flex items-center gap-1.5">
                                    <code
                                      data-testid="drawer-cdp-ws-url"
                                      className={cn(
                                        "min-w-0 flex-1 truncate",
                                        "rounded-[var(--radius-sm)] border",
                                        "border-border-hairline bg-bg-surface",
                                        "px-2 py-1 font-mono text-[11px]",
                                        "text-text-primary"
                                      )}
                                      title={cdpWsUrl}
                                    >
                                      {cdpWsUrl}
                                    </code>
                                    <Button
                                      variant="secondary"
                                      size="xs"
                                      data-testid="drawer-cdp-copy-ws"
                                      aria-label={t(
                                        "profileDrawer.cdp.copyEndpoint"
                                      )}
                                      onClick={() => handleCopyText(cdpWsUrl)}
                                    >
                                      <Copy className="h-3 w-3" />
                                      {t("common.copy")}
                                    </Button>
                                  </div>
                                </div>
                              ) : (
                                <p className="text-[11px] text-text-muted">
                                  {t("profileDrawer.cdp.endpointIdleHint")}
                                </p>
                              )}
                            </div>
                          )}

                          {cdpEnabled && (
                            <div
                              data-testid="profile-drawer-cdp-snippets"
                              className="space-y-1.5 pt-2"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[11px] font-medium text-text-secondary">
                                  {t("profileDrawer.automationSnippetsTitle")}
                                </span>
                                <div className="flex items-center gap-1.5">
                                  <div
                                    role="radiogroup"
                                    aria-label={t(
                                      "profileDrawer.automationSnippetsTitle"
                                    )}
                                    className={cn(
                                      "inline-flex rounded-full bg-[var(--tint-hover)]",
                                      "p-0.5 text-[10.5px]"
                                    )}
                                  >
                                    {(["playwright", "puppeteer"] as const).map(
                                      (tool) => {
                                        const active = cdpTool === tool;
                                        return (
                                          <button
                                            key={tool}
                                            type="button"
                                            role="radio"
                                            aria-checked={active}
                                            data-testid={`cdp-snippet-tool-${tool}`}
                                            onClick={() => setCdpTool(tool)}
                                            className={cn(
                                              "relative isolate",
                                              "rounded-full px-2 py-0.5 transition-colors",
                                              active
                                                ? "font-medium text-text-primary"
                                                : "text-text-secondary hover:text-text-primary"
                                            )}
                                          >
                                            {active && selectionPill}
                                            {tool === "playwright"
                                              ? "Playwright"
                                              : "Puppeteer"}
                                          </button>
                                        );
                                      }
                                    )}
                                  </div>
                                  <Button
                                    type="button"
                                    variant="secondary"
                                    size="xs"
                                    data-testid="cdp-snippet-copy-btn"
                                    onClick={() => handleCopyText(cdpSnippet)}
                                  >
                                    <Copy className="h-3 w-3" />
                                    {t("common.copy")}
                                  </Button>
                                </div>
                              </div>
                              <pre
                                data-testid="cdp-snippet-code"
                                className={cn(
                                  "overflow-x-auto rounded-[var(--radius-sm)] border",
                                  "border-border-hairline bg-bg-surface px-2.5 py-2",
                                  "font-mono text-[10.5px] leading-4 text-text-primary"
                                )}
                              >
                                {cdpSnippet}
                              </pre>
                              {liveCdpPort === null && (
                                <p
                                  data-testid="cdp-snippet-placeholder-hint"
                                  className="text-[11px] leading-[1.6] text-text-muted"
                                >
                                  {t("profileDrawer.cdpPortPlaceholderHint")}
                                </p>
                              )}
                            </div>
                          )}
                        </div>
                      ) : (
                        <div
                          className={cn(
                            "flex items-start gap-2.5 rounded-[var(--radius-md)]",
                            "border border-border-hairline",
                            "bg-bg-surface-subtle/40 px-3.5 py-4 text-[12px]",
                            "leading-5 text-text-secondary"
                          )}
                        >
                          <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-text-muted" />
                          <p>{t("profileDrawer.automationCamoufoxNote")}</p>
                        </div>
                      )}
                    </TabsContent>

                    {/* ================ TAB 4: ACCOUNTS & 2FA ================ */}
                    <TabsContent
                      value="accounts"
                      className="space-y-4"
                      data-testid="drawer-accounts-panel"
                    >
                      {isEdit ? (
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 text-[12px] font-semibold text-text-primary">
                              <KeyRound className="h-3.5 w-3.5 text-text-secondary" />
                              <span>{t("profileDrawer.accounts.title")}</span>
                            </div>
                            <Button
                              variant="secondary"
                              size="xs"
                              onClick={() => requestAction({ kind: "addAccount" })}
                            >
                              <Plus className="h-3 w-3" />
                              {t("profileDrawer.accounts.add")}
                            </Button>
                          </div>

                          {accounts.length === 0 && !accountEditorOpen && (
                            <p className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/50 px-3 py-2.5 text-[12px] text-text-muted">
                              {t("profileDrawer.accounts.empty")}
                            </p>
                          )}

                          {accounts.length > 0 && (
                            <div className="space-y-2">
                              {accounts.map((acc) => {
                                const revealed = acc.has_secret_notes && bootstrap.vault_status.unlocked
                                  ? revealedNotes[acc.id]
                                  : undefined;
                                return (
                                  <div
                                    key={acc.id}
                                    className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-2.5"
                                  >
                                    <div className="flex items-start justify-between gap-2">
                                      <div className="min-w-0 flex-1">
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          <span className="text-[12px] font-medium text-text-primary">
                                            {acc.service_label}
                                          </span>
                                          {acc.site_origin &&
                                            (acc.has_password ||
                                              acc.has_totp) && (
                                              <Badge variant="ok">
                                                {t(
                                                  "profileDrawer.accounts.blindVaultReady"
                                                )}
                                              </Badge>
                                            )}
                                          {acc.has_totp && (
                                            <Badge
                                              variant="accent"
                                              className="tabular-nums"
                                            >
                                              2FA · {acc.totp_digits}d /{" "}
                                              {acc.totp_period}s ·{" "}
                                              {acc.totp_algorithm}
                                            </Badge>
                                          )}
                                        </div>
                                        {acc.username_or_email && (
                                          <div className="truncate text-[11px] text-text-secondary">
                                            {acc.username_or_email}
                                          </div>
                                        )}
                                        {acc.site_origin && (
                                          <div className="truncate font-mono text-[10.5px] text-text-muted">
                                            {acc.site_origin}
                                          </div>
                                        )}
                                      </div>

                                      <div className="flex shrink-0 items-center gap-1">
                                        {acc.has_secret_notes && (
                                          <Button
                                            variant="ghost"
                                            size="xs"
                                            loading={revealingId === acc.id}
                                            onClick={() =>
                                              void handleToggleRevealNotes(
                                                acc.id
                                              )
                                            }
                                          >
                                            {revealed !== undefined ? (
                                              <>
                                                <EyeOff className="h-3 w-3" />
                                                {t(
                                                  "profileDrawer.accounts.hideNotes"
                                                )}
                                              </>
                                            ) : (
                                              <>
                                                <Eye className="h-3 w-3" />
                                                {t(
                                                  "profileDrawer.accounts.revealNotes"
                                                )}
                                              </>
                                            )}
                                          </Button>
                                        )}
                                        <Button
                                          variant="ghost"
                                          size="icon"
                                          aria-label={t(
                                            "profileDrawer.accounts.edit"
                                          )}
                                          onClick={() => requestAction({ kind: "editAccount", account: acc })}
                                          className="h-6 w-6"
                                        >
                                          <Pencil className="h-3 w-3" />
                                        </Button>
                                        <Button
                                          variant="ghost"
                                          size="icon"
                                          aria-label={t(
                                            "profileDrawer.accounts.delete"
                                          )}
                                          onClick={() =>
                                            setDeleteAccountTarget(acc)
                                          }
                                          className="h-6 w-6 text-status-danger hover:bg-status-danger-bg hover:text-status-danger"
                                        >
                                          <Trash2 className="h-3 w-3" />
                                        </Button>
                                      </div>
                                    </div>

                                    {revealed !== undefined && (
                                      <div className="mt-2 flex items-start justify-between gap-2 rounded-[var(--radius-sm)] border border-border-hairline bg-bg-surface px-2.5 py-1.5">
                                        <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-[11px] text-text-primary">
                                          {revealed || "—"}
                                        </pre>
                                        {revealed && (
                                          <Button
                                            variant="ghost"
                                            size="icon"
                                            aria-label={t("common.copy")}
                                            onClick={() =>
                                              handleCopyText(revealed)
                                            }
                                            className="h-6 w-6 shrink-0"
                                          >
                                            <Copy className="h-3 w-3" />
                                          </Button>
                                        )}
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}

                          {/* Inline Add / Edit Account Form */}
                          {accountEditorOpen && (
                            <div
                              data-testid="account-editor-form"
                              onKeyDown={handleAccountEditorKeyDown}
                              className="space-y-3 rounded-[var(--radius-md)] border border-border-strong bg-bg-surface p-3"
                            >
                              <div className="sticky top-0 z-10 -mx-1 flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-md)] bg-bg-surface px-1 py-1">
                                <div>
                                  <div className="text-[12px] font-semibold text-text-primary">
                                    {accountForm.id ? t("profileDrawer.accounts.edit") : t("profileDrawer.accounts.add")}
                                  </div>
                                  <p className="mt-1 text-[11px] leading-[1.6] text-text-muted">
                                    {t("profileDrawer.accounts.saveScope")}
                                  </p>
                                </div>
                                <div className="ml-auto flex items-center gap-1.5">
                                  <Button variant="ghost" size="sm" onClick={() => requestAction({ kind: "cancelAccount" })}>
                                    {t("common.cancel")}
                                  </Button>
                                  <Button variant="primary" size="sm" loading={savingAccount}
                                    onClick={() => void handleSaveAccount(true)}>
                                    <Check aria-hidden="true" className="h-3.5 w-3.5" />
                                    {t("profileDrawer.accounts.saveAccount")}
                                  </Button>
                                </div>
                              </div>

                              {/* otpauth:// parser */}
                              <div className="space-y-1">
                                <label
                                  htmlFor="otpauth-uri-input"
                                  className="flex items-center gap-1 text-[11px] font-medium text-text-secondary"
                                >
                                  <Link2 className="h-3 w-3" />
                                  <span>
                                    {t("profileDrawer.accounts.otpauthLabel")}
                                  </span>
                                </label>
                                <div className="flex items-center gap-1.5">
                                  <Input
                                    id="otpauth-uri-input"
                                    ref={uriRef}
                                    aria-invalid={accountError?.field === "uri" || undefined}
                                    aria-describedby={accountError?.field === "uri" ? "account-uri-error" : undefined}
                                    mono
                                    value={otpauthInput}
                                    onChange={(e) => {
                                      setOtpauthInput(e.target.value);
                                      if (accountError?.field === "uri") setAccountError(null);
                                    }}
                                    placeholder={t(
                                      "profileDrawer.accounts.otpauthPlaceholder"
                                    )}
                                    className="min-w-0 scroll-mt-20 text-[12px]"
                                  />
                                  <Button
                                    variant="secondary"
                                    size="md"
                                    loading={parsingOtpauth}
                                    disabled={!otpauthInput.trim()}
                                    onClick={() => void handleParseOtpauth()}
                                  >
                                    {t("profileDrawer.accounts.parseOtpAuth")}
                                  </Button>
                                </div>
                                {accountError?.field === "uri" && (
                                  <p id="account-uri-error" role="alert" className="text-[12px] leading-[1.6] text-status-danger">{accountError.message}</p>
                                )}
                              </div>

                              <div className="grid grid-cols-2 gap-2.5">
                                <div className="space-y-1">
                                  <label
                                    htmlFor="account-service-label"
                                    className="block text-[11px] font-medium text-text-secondary"
                                  >
                                    {t("profileDrawer.accounts.serviceLabel")} *
                                  </label>
                                  <Input
                                    id="account-service-label"
                                    ref={serviceRef}
                                    aria-required="true"
                                    aria-invalid={accountError?.field === "service" || undefined}
                                    aria-describedby={accountError?.field === "service" ? "account-service-error" : undefined}
                                    error={accountError?.field === "service"}
                                    value={accountForm.service_label}
                                    onChange={(e) => {
                                      const value = e.target.value;
                                      setAccountForm((prev) => ({ ...prev, service_label: value }));
                                      if (accountError?.field === "service" && value.trim()) setAccountError(null);
                                    }}
                                    placeholder={t(
                                      "profileDrawer.accounts.serviceLabelPlaceholder"
                                    )}
                                    className="h-7 scroll-mt-20 text-[12px]"
                                  />
                                  {accountError?.field === "service" && (
                                    <p id="account-service-error" role="alert" className="text-[12px] leading-[1.6] text-status-danger">{accountError.message}</p>
                                  )}
                                </div>
                                <div className="space-y-1">
                                  <label
                                    htmlFor="account-username"
                                    className="block text-[11px] font-medium text-text-secondary"
                                  >
                                    {t(
                                      "profileDrawer.accounts.usernameOrEmail"
                                    )}
                                  </label>
                                  <Input
                                    id="account-username"
                                    value={accountForm.username_or_email}
                                    onChange={(e) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        username_or_email: e.target.value,
                                      }))
                                    }
                                    placeholder={t(
                                      "profileDrawer.accounts.usernamePlaceholder"
                                    )}
                                    className="h-7 text-[12px]"
                                  />
                                </div>
                              </div>

                              <div className="grid grid-cols-2 gap-2.5">
                                <div className="space-y-1">
                                  <label
                                    htmlFor="account-site-origin"
                                    className="block text-[11px] font-medium text-text-secondary"
                                  >
                                    {t("profileDrawer.accounts.siteOrigin")}
                                  </label>
                                  <Input
                                    id="account-site-origin"
                                    data-testid="account-site-origin-input"
                                    mono
                                    value={accountForm.site_origin}
                                    onChange={(e) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        site_origin: e.target.value,
                                      }))
                                    }
                                    placeholder={t(
                                      "profileDrawer.accounts.siteOriginPlaceholder"
                                    )}
                                    className="h-7 text-[11.5px]"
                                  />
                                </div>
                                <div className="space-y-1">
                                  <label
                                    htmlFor="account-blind-password"
                                    className="block text-[11px] font-medium text-text-secondary"
                                  >
                                    {t("profileDrawer.accounts.blindPassword")}
                                  </label>
                                  <Input
                                    id="account-blind-password"
                                    data-testid="account-blind-password-input"
                                    type="password"
                                    value={accountForm.password}
                                    disabled={accountForm.clear_password}
                                    onChange={(e) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        password: e.target.value,
                                      }))
                                    }
                                    placeholder={
                                      accountForm.hasExistingPassword
                                        ? t(
                                            "profileDrawer.accounts.blindPasswordKeepPlaceholder"
                                          )
                                        : t(
                                            "profileDrawer.accounts.blindPasswordPlaceholder"
                                          )
                                    }
                                    className="h-7 text-[12px]"
                                  />
                                  {accountForm.hasExistingPassword && (
                                    <label className="flex cursor-pointer items-center gap-2 text-[11px] text-text-secondary">
                                      <input
                                        type="checkbox"
                                        checked={accountForm.clear_password}
                                        onChange={(e) =>
                                          setAccountForm((prev) => ({
                                            ...prev,
                                            clear_password: e.target.checked,
                                            password: e.target.checked
                                              ? ""
                                              : prev.password,
                                          }))
                                        }
                                        className="accent-accent"
                                      />
                                      <span>
                                        {t(
                                          "profileDrawer.accounts.clearBlindPassword"
                                        )}
                                      </span>
                                    </label>
                                  )}
                                </div>
                              </div>

                              <div className="space-y-1">
                                <label
                                  htmlFor="account-secret-notes"
                                  className="block text-[11px] font-medium text-text-secondary"
                                >
                                  {t("profileDrawer.accounts.secretNotes")}
                                </label>
                                <Textarea
                                  id="account-secret-notes"
                                  mono
                                  rows={2}
                                  value={accountForm.secret_notes}
                                  disabled={accountForm.clear_secret_notes}
                                  onChange={(e) =>
                                    setAccountForm((prev) => ({
                                      ...prev,
                                      secret_notes: e.target.value,
                                    }))
                                  }
                                  placeholder={t(
                                    "profileDrawer.accounts.secretNotesPlaceholder"
                                  )}
                                />
                                {accountForm.hasExistingNotes && (
                                  <label className="flex cursor-pointer items-center gap-2 text-[11px] text-text-secondary">
                                    <input
                                      type="checkbox"
                                      checked={accountForm.clear_secret_notes}
                                      onChange={(e) =>
                                        setAccountForm((prev) => ({
                                          ...prev,
                                          clear_secret_notes: e.target.checked,
                                          secret_notes: e.target.checked
                                            ? ""
                                            : prev.secret_notes,
                                        }))
                                      }
                                      className="accent-accent"
                                    />
                                    <span>
                                      {t(
                                        "profileDrawer.accounts.clearSecretNotes"
                                      )}
                                    </span>
                                  </label>
                                )}
                              </div>

                              <div className="space-y-1">
                                <label
                                  htmlFor="account-totp-secret"
                                  className="block text-[11px] font-medium text-text-secondary"
                                >
                                  {t("profileDrawer.accounts.totpSecret")}
                                </label>
                                <Input
                                  id="account-totp-secret"
                                  mono
                                  value={accountForm.totp_secret}
                                  disabled={accountForm.clear_totp_secret}
                                  onChange={(e) =>
                                    setAccountForm((prev) => ({
                                      ...prev,
                                      totp_secret: e.target.value,
                                    }))
                                  }
                                  placeholder={t(
                                    "profileDrawer.accounts.totpSecretPlaceholder"
                                  )}
                                  className="h-7 text-[12px]"
                                />
                                {accountForm.hasExistingTotp && (
                                  <label className="flex cursor-pointer items-center gap-2 text-[11px] text-text-secondary">
                                    <input
                                      type="checkbox"
                                      checked={accountForm.clear_totp_secret}
                                      onChange={(e) =>
                                        setAccountForm((prev) => ({
                                          ...prev,
                                          clear_totp_secret: e.target.checked,
                                          totp_secret: e.target.checked
                                            ? ""
                                            : prev.totp_secret,
                                        }))
                                      }
                                      className="accent-accent"
                                    />
                                    <span>
                                      {t(
                                        "profileDrawer.accounts.clearTotpSecret"
                                      )}
                                    </span>
                                  </label>
                                )}
                              </div>

                              <div className="grid grid-cols-3 gap-2">
                                <div className="space-y-1">
                                  <label className="block text-[11px] font-medium text-text-secondary">
                                    {t("profileDrawer.accounts.digits")}
                                  </label>
                                  <Select
                                    value={String(accountForm.totp_digits)}
                                    onValueChange={(val) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        totp_digits: val === "8" ? 8 : 6,
                                      }))
                                    }
                                  >
                                    <SelectTrigger>
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      <SelectItem value="6">6</SelectItem>
                                      <SelectItem value="8">8</SelectItem>
                                    </SelectContent>
                                  </Select>
                                </div>

                                <div className="space-y-1">
                                  <label
                                    htmlFor="account-totp-period"
                                    className="block text-[11px] font-medium text-text-secondary"
                                  >
                                    {t("profileDrawer.accounts.period")}
                                  </label>
                                  <Input
                                    id="account-totp-period"
                                    type="number"
                                    min={5}
                                    max={300}
                                    mono
                                    value={accountForm.totp_period}
                                    onChange={(e) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        totp_period: e.target.value,
                                      }))
                                    }
                                    onBlur={() =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        totp_period: String(
                                          parseClampedTotpPeriod(
                                            prev.totp_period
                                          )
                                        ),
                                      }))
                                    }
                                  />
                                </div>

                                <div className="space-y-1">
                                  <label className="block text-[11px] font-medium text-text-secondary">
                                    {t("profileDrawer.accounts.algorithm")}
                                  </label>
                                  <Select
                                    value={accountForm.totp_algorithm}
                                    onValueChange={(val) =>
                                      setAccountForm((prev) => ({
                                        ...prev,
                                        totp_algorithm: val as TotpAlgorithm,
                                      }))
                                    }
                                  >
                                    <SelectTrigger>
                                      <SelectValue />
                                    </SelectTrigger>
                                    <SelectContent>
                                      {TOTP_ALGORITHMS.map((alg) => (
                                        <SelectItem key={alg} value={alg}>
                                          {alg}
                                        </SelectItem>
                                      ))}
                                    </SelectContent>
                                  </Select>
                                </div>
                              </div>

                            </div>
                          )}
                        </div>
                      ) : (
                        <div
                          className={cn(
                            "flex items-start gap-2.5 rounded-[var(--radius-md)]",
                            "border border-border-hairline",
                            "bg-bg-surface-subtle/40 px-3.5 py-4 text-[12px]",
                            "leading-5 text-text-secondary"
                          )}
                        >
                          <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-text-muted" />
                          <p>{t("profileDrawer.accountsCreateHint")}</p>
                        </div>
                      )}
                    </TabsContent>

                    {/* ============= TAB 3: DEVICE & FINGERPRINT ============= */}
                    <TabsContent
                      value="fingerprint"
                      className="space-y-4"
                      data-testid="drawer-fingerprint-panel"
                    >
                      <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle px-3.5 py-3 text-[12px] leading-[1.6] text-text-secondary">
                        <Cpu className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                        <span>{t("profileDrawer.hardwarePinnedNote")}</span>
                      </div>

                      {/* Automatic selection is a creation strategy, not a persistent profile mode. */}
                      {!isEdit && (
                        <SegmentedChoice<FingerprintTier>
                          label={t("profileDrawer.tabs.fingerprint")}
                          options={(["auto", "preset", "advanced"] as const).map((id) => ({
                            id,
                            label: t(`profileDrawer.fingerprintMode.${id}`),
                          }))}
                          value={fingerprintTier}
                          onChange={(tier) => {
                            setFingerprintTier(tier);
                            if (tier === "auto") setSelectedPresetId(null);
                            if (tier === "advanced") setAdvancedExpanded(true);
                          }}
                        />
                      )}

                      <div className="max-w-[340px] space-y-2">
                        <span className="block text-[12.5px] font-medium text-text-primary">
                          {t("profileDrawer.fields.targetOs")}
                        </span>
                        <SegmentedChoice<TargetOs>
                          label={t("profileDrawer.fields.targetOs")}
                          testIdPrefix="drawer-os"
                          options={TARGET_OS_OPTIONS.map((id) => ({
                            id,
                            label: t(`profileDrawer.osLabels.${id}`),
                          }))}
                          value={targetOs}
                          onChange={(os) => {
                            setTargetOs(os);
                            setSelectedPresetId(
                              isEdit && baseline?.fingerprint.target_os === os
                                ? baseline.fingerprint.preset_id
                                : null
                            );
                          }}
                        />
                      </div>

                      {/* Real-Device Hardware Preset Picker */}
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-[12px] font-medium text-text-primary">
                            {t("profileDrawer.fields.preset")}
                          </span>
                          {fingerprintTier === "auto" && !isEdit && (
                            <Badge variant="neutral">
                              {t("profileDrawer.fields.autoPreset")}
                            </Badge>
                          )}
                        </div>

                        <div
                          data-testid="device-preset-list"
                          className="grid max-h-[clamp(176px,36vh,308px)] grid-cols-[repeat(auto-fit,minmax(min(100%,222px),1fr))] gap-2.5 overflow-y-auto overscroll-contain rounded-[var(--radius-lg)] bg-[var(--tint-subtle)] p-2.5 [scrollbar-gutter:stable]"
                        >
                          {presetsQuery.isLoading && (
                            <div className="col-span-full py-4 text-center text-[12px] text-text-muted">
                              {t("common.loading")}
                            </div>
                          )}
                          {!presetsQuery.isLoading && (presetsQuery.isError || presets.length === 0) && (
                            <div className="col-span-full flex flex-wrap items-center justify-between gap-2 p-2 text-[12px] leading-[1.6] text-text-secondary">
                              <span>{t(presetsQuery.isError ? "profileDrawer.presetLoadFailed" : "profileDrawer.presetEmpty")}</span>
                              <Button size="sm" variant="secondary" onClick={() => void presetsQuery.refetch()}>{t("common.retry")}</Button>
                            </div>
                          )}
                          {presets.map((preset) => {
                            const selected =
                              selectedPresetId === preset.preset_id;
                            const dpr = preset.device_pixel_ratio ?? 1;
                            return (
                              <button
                                key={preset.preset_id}
                                aria-pressed={selected}
                                type="button"
                                onClick={() => {
                                  setSelectedPresetId(preset.preset_id);
                                  if (fingerprintTier === "auto") {
                                    setFingerprintTier("preset");
                                  }
                                }}
                                className={cn(
                                  "flex w-full items-start justify-between gap-2 rounded-[var(--radius-md)] border px-3 py-3 text-left transition-colors",
                                  selected
                                    ? "border-accent bg-accent-subtle/70"
                                    : "border-border-hairline bg-bg-surface hover:bg-bg-surface-hover"
                                )}
                              >
                                <div className="min-w-0 flex-1">
                                  <div title={preset.display_label} className="truncate text-[12.5px] font-semibold text-text-primary">
                                    {preset.display_label}
                                  </div>
                                  <div title={preset.gpu_summary} className="mt-1 truncate text-[11.5px] text-text-secondary">
                                    {preset.gpu_summary}
                                  </div>
                                  <div className="mt-1 text-[11.5px] tabular-nums text-text-muted">
                                    {preset.cpu_cores}C · {preset.memory_gb}GB ·{" "}
                                    {preset.screen_width}×{preset.screen_height}{" "}
                                    @{dpr}x
                                  </div>
                                </div>
                                {selected && (
                                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                                )}
                              </button>
                            );
                          })}
                        </div>
                      </div>

                      {/* Collapsible Advanced JSON Overrides */}
                      <div className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface">
                        <button
                          type="button"
                          onClick={() => setAdvancedExpanded((v) => !v)}
                          aria-expanded={advancedExpanded}
                          className="flex min-h-(--control-toolbar) w-full items-center justify-between rounded-[var(--radius-md)] px-3 py-2 text-[12px] font-medium text-text-primary hover:bg-bg-surface-hover"
                        >
                          <span>
                            {t("profileDrawer.fields.customOverrides")}
                          </span>
                          {advancedExpanded ? (
                            <ChevronDown className="h-3.5 w-3.5 text-text-muted" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-text-muted" />
                          )}
                        </button>

                        {advancedExpanded && (
                          <div className="space-y-1.5 p-3">
                            <Textarea
                              id="profile-custom-overrides"
                              data-testid="custom-overrides-textarea"
                              mono
                              rows={5}
                              value={customOverridesText}
                              error={Boolean(overridesError)}
                              onChange={(e) => {
                                setCustomOverridesText(e.target.value);
                                setOverridesError(null);
                              }}
                              placeholder={t(
                                "profileDrawer.fields.customOverridesPlaceholder"
                              )}
                            />
                            {overridesError && (
                              <p className="text-[11px] text-status-danger">
                                {overridesError}
                              </p>
                            )}
                          </div>
                        )}
                      </div>

                      {/* Preflight Preview (edit mode) */}
                      {isEdit && (
                        <div className="space-y-2 pt-3">
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={preflightLoading}
                            onClick={() => void handleRunPreflightPreview()}
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                            {t("profileDrawer.previewPreflight")}
                          </Button>

                          {preflightError && (
                            <div className="rounded-[var(--radius-md)] border border-status-danger-border bg-status-danger-bg px-3 py-2 text-[12px] text-status-danger">
                              {preflightError}
                            </div>
                          )}

                          {preflightPreview && (
                            <div className="space-y-2 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/60 p-3 text-[12px]">
                              <div className="flex flex-wrap items-center gap-2">
                                {preflightPreview.passed ? (
                                  <span className="inline-flex items-center gap-1.5 font-medium text-status-ok">
                                    <CheckCircle2 className="h-3.5 w-3.5" />
                                    {t("profileDrawer.preflightPassed")}
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1.5 font-medium text-status-danger">
                                    <AlertTriangle className="h-3.5 w-3.5" />
                                    {t("profileDrawer.preflightBlocked")}
                                  </span>
                                )}
                                {preflightPreview.warnings.length > 0 && (
                                  <Badge variant="warn" className="tabular-nums">
                                    {t("profileDrawer.preflightWarnings", {
                                      count: preflightPreview.warnings.length,
                                    })}
                                  </Badge>
                                )}
                              </div>

                              {preflightPreview.diagnostics.length > 0 && (
                                <ul className="space-y-1">
                                  {preflightPreview.diagnostics.map(
                                    (diag, idx) => (
                                      <li
                                        key={`${diag.error.code}-${idx}`}
                                        className="flex items-start gap-1.5 text-[11px]"
                                      >
                                        <Badge
                                          variant={
                                            diag.severity === "blocking"
                                              ? "danger"
                                              : "warn"
                                          }
                                        >
                                          {diag.severity === "blocking"
                                            ? t("preflight.blockingBadge")
                                            : t("preflight.warningBadge")}
                                        </Badge>
                                        <span className="text-text-secondary">
                                          {formatAppError(t, diag.error)}
                                        </span>
                                      </li>
                                    )
                                  )}
                                </ul>
                              )}

                              {preflightPreview.filtered_keys.length > 0 && (
                                <p className="text-[11px] text-text-muted">
                                  {t("profileDrawer.preflightFilteredKeys", {
                                    keys: preflightPreview.filtered_keys.join(
                                      ", "
                                    ),
                                  })}
                                </p>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </TabsContent>

                    {/* ============ TAB 6: EXTENSIONS & STORAGE ============ */}
                    <TabsContent
                      value="extensions"
                      className="space-y-4"
                      data-testid="drawer-extensions-panel"
                    >
                      <ClearOnExitFields value={clearOnExit} onChange={setClearOnExit} />
                      {hasCustomAddonOverride && (
                        <div
                          role="alert"
                          data-testid="drawer-extensions-custom-override-warning"
                          className="flex items-start gap-2 rounded-[var(--radius-md)] border border-status-warn-border bg-status-warn-bg px-3 py-2 text-[11.5px] leading-[1.6] text-status-warn"
                        >
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>
                            {t("profileDrawer.customAddonOverrideWarning")}
                          </span>
                        </div>
                      )}

                      {/* Built-in uBlock Origin Switch (Camoufox / Firefox only) */}
                      {!isChromium && (
                        <div className="flex items-start justify-between gap-3 rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/50 p-3">
                          <div className="space-y-0.5">
                            <label
                              htmlFor="profile-ubo-switch"
                              className="text-[13px] font-medium text-text-primary"
                            >
                              {t("profileDrawer.fields.uboEnabled")}
                            </label>
                            <p className="text-[12px] leading-[1.6] text-text-secondary">
                              {t("profileDrawer.fields.uboEnabledDesc")}
                            </p>
                          </div>
                          <Switch
                            id="profile-ubo-switch"
                            data-testid="drawer-ubo-switch"
                            checked={uboEnabled}
                            onCheckedChange={setUboEnabled}
                          />
                        </div>
                      )}

                      {/* Installed Extensions */}
                      <div className="space-y-2">
                        {extensions.length === 0 ? (
                          <div className="rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 px-3 py-5 text-center text-[12px] text-text-muted">
                            {isChromium
                              ? t("profileDrawer.fields.extensionsEmptyChromium")
                              : t("profileDrawer.extensionsEmpty")}
                          </div>
                        ) : (
                          extensions.map((ext) => {
                            const checked = extensionIds.includes(ext.id);
                            return (
                              <label
                                key={ext.id}
                                className={cn(
                                  "flex cursor-pointer items-center justify-between gap-3 rounded-[var(--radius-md)] border px-3 py-2 transition-colors",
                                  checked
                                    ? "border-accent bg-accent-subtle/50"
                                    : "border-border-hairline bg-bg-surface hover:bg-bg-surface-hover"
                                )}
                              >
                                <div className="flex min-w-0 items-center gap-2.5">
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => toggleExtension(ext.id)}
                                    className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                                  />
                                  <Puzzle className="h-4 w-4 shrink-0 text-text-muted" />
                                  <div className="min-w-0">
                                    <div className="truncate text-[12px] font-medium text-text-primary">
                                      {ext.name}
                                    </div>
                                    <div className="truncate font-mono text-[11px] tabular-nums text-text-muted">
                                      {ext.addon_id}
                                    </div>
                                  </div>
                                </div>
                                <Badge variant="neutral" className="tabular-nums">
                                  v{ext.version}
                                </Badge>
                              </label>
                            );
                          })
                        )}
                      </div>

                      {/* Profile Disk Usage & Strict Allowlist Safe Cache Clean */}
                      {isEdit && profileId && (
                        <div className="pt-4">
                          <div
                            data-testid="drawer-disk-usage-card"
                            className={cn(
                              "space-y-2 rounded-[var(--radius-md)] border",
                              "border-border-hairline bg-bg-surface-subtle/40 p-3"
                            )}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div
                                className={cn(
                                  "flex items-center gap-1.5 text-[12px]",
                                  "font-semibold text-text-primary"
                                )}
                              >
                                <HardDrive className="h-3.5 w-3.5 text-text-secondary" />
                                <span>{t("profileDrawer.diskUsage.title")}</span>
                              </div>
                              <Button
                                variant="secondary"
                                size="xs"
                                data-testid="drawer-clean-cache-btn"
                                loading={cleanCacheMutation.isPending}
                                disabled={
                                  isRunningOrTransition ||
                                  cleanCacheMutation.isPending ||
                                  (diskUsage !== null &&
                                    diskUsage.safe_cache_bytes === 0)
                                }
                                title={
                                  isRunningOrTransition
                                    ? t(
                                        "profileDrawer.diskUsage.runningDisabledHint"
                                      )
                                    : undefined
                                }
                                onClick={() =>
                                  cleanCacheMutation.mutate(profileId)
                                }
                              >
                                {cleanCacheMutation.isPending
                                  ? t("profileDrawer.diskUsage.cleaning")
                                  : t("profileDrawer.diskUsage.cleanBtn")}
                              </Button>
                            </div>

                            {diskUsageQuery.isLoading ? (
                              <p className="text-[11px] text-text-muted">
                                {t("common.loading")}
                              </p>
                            ) : diskUsage ? (
                              <div className="space-y-1.5">
                                {(() => {
                                  const total = Math.max(
                                    1,
                                    diskUsage.total_bytes
                                  );
                                  const statePct = Math.min(
                                    100,
                                    Math.round(
                                      (diskUsage.state_bytes / total) * 100
                                    )
                                  );
                                  const cachePct = Math.min(
                                    100 - statePct,
                                    Math.round(
                                      (diskUsage.safe_cache_bytes / total) * 100
                                    )
                                  );
                                  return (
                                    <div
                                      aria-hidden="true"
                                      className={cn(
                                        "flex h-2 w-full overflow-hidden",
                                        "rounded-full bg-[var(--tint-subtle)]"
                                      )}
                                    >
                                      {statePct > 0 && (
                                        <div
                                          className="h-full bg-accent transition-all"
                                          style={{ width: `${statePct}%` }}
                                        />
                                      )}
                                      {cachePct > 0 && (
                                        <div
                                          className="h-full bg-status-warn transition-all"
                                          style={{ width: `${cachePct}%` }}
                                        />
                                      )}
                                    </div>
                                  );
                                })()}

                                <div
                                  className={cn(
                                    "flex flex-wrap items-center gap-x-4 gap-y-1",
                                    "font-mono text-[11px] tabular-nums",
                                    "text-text-secondary"
                                  )}
                                >
                                  <span className="inline-flex items-center gap-1.5">
                                    <span
                                      aria-hidden="true"
                                      className="h-2 w-2 rounded-full bg-accent"
                                    />
                                    <span>
                                      {t("profileDrawer.diskUsage.stateLabel")}:{" "}
                                      {formatBytes(diskUsage.state_bytes)}
                                    </span>
                                  </span>
                                  <span className="inline-flex items-center gap-1.5">
                                    <span
                                      aria-hidden="true"
                                      className="h-2 w-2 rounded-full bg-status-warn"
                                    />
                                    <span>
                                      {t("profileDrawer.diskUsage.cacheLabel")}:{" "}
                                      {formatBytes(diskUsage.safe_cache_bytes)}
                                    </span>
                                  </span>
                                  <span className="ml-auto font-medium text-text-primary">
                                    {t("profileDrawer.diskUsage.totalLabel")}:{" "}
                                    {formatBytes(diskUsage.total_bytes)}
                                  </span>
                                </div>
                              </div>
                            ) : null}

                            {isRunningOrTransition && (
                              <p className="text-[11px] text-status-warn">
                                {t("profileDrawer.diskUsage.runningDisabledHint")}
                              </p>
                            )}
                            <p className="text-[11px] leading-[1.6] text-text-muted">
                              {t("profileDrawer.diskUsage.safetyNote")}
                            </p>
                          </div>
                        </div>
                      )}
                    </TabsContent>
                  </>
                )}

              </DialogBody>
            </Tabs>

            {(submitError || (accountError && !accountError.field)) && (
              <p role="alert" data-testid="profile-save-error"
                className="mx-5 mb-1 max-h-20 shrink-0 overflow-y-auto rounded-[var(--radius-md)] bg-status-danger-bg px-3 py-2 text-[12px] leading-[1.6] text-status-danger">
                {submitError || accountError?.message}
              </p>
            )}
            {waitingForPreset && (
              <p id="profile-preset-needed" role="status"
                className="mx-5 mb-1 shrink-0 text-[12px] leading-[1.6] text-text-secondary">
                {t("profileDrawer.presetNeeded")}
                {activeTab !== "fingerprint" && (
                  <Button variant="ghost" size="xs" onClick={() => setActiveTab("fingerprint")}>{t("profileDrawer.tabs.fingerprint")}</Button>
                )}
              </p>
            )}
            <DialogFooter
              data-testid="profile-draft-save-bar"
              data-dirty={isDirty ? "true" : undefined}
              className="shrink-0 justify-between px-5 py-3"
            >
              <div className="flex min-w-0 items-center gap-2 text-[11.5px]">
                {isDirty ? (
                  <>
                    <span
                      aria-hidden="true"
                      className="h-1.5 w-1.5 shrink-0 rounded-full bg-status-warn"
                    />
                    <span className="truncate font-medium text-text-secondary">
                      {t("profileDrawer.unsavedChanges")}
                    </span>
                    {isEdit && (
                      <button
                        type="button"
                        data-testid="profile-draft-discard-btn"
                        disabled={saving}
                        onClick={() => requestAction({ kind: "reset" })}
                        className="shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary disabled:opacity-45"
                      >
                        {t("profileDrawer.discardDraft")}
                      </button>
                    )}
                  </>
                ) : (
                  <span className="inline-flex items-center gap-1 text-text-muted">
                    {isEdit && Boolean(baseline) && (
                      <>
                        <CheckCircle2 className="h-3.5 w-3.5 text-status-ok/80" />
                        <span>{t("profileDrawer.allChangesSaved")}</span>
                      </>
                    )}
                  </span>
                )}
              </div>

              <div className="flex shrink-0 items-center gap-2">
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={requestCloseDrawer}
                >
                  {t("common.cancel")}
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  className="rounded-full px-4"
                  loading={saving}
                  disabled={busy || (isEdit && (!baseline || waitingForPreset))}
                  aria-describedby={waitingForPreset ? "profile-preset-needed" : undefined}
                >
                  {saving
                    ? t("common.saving")
                    : isEdit
                      ? t("profileDrawer.saveAll")
                      : t("common.create")}
                </Button>
              </div>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={accountAction !== null}
        onOpenChange={(open) => { if (!open) void answerAccountPrompt("stay"); }}
      >
        <DialogContent className="max-w-[430px]" closeLabel={t("common.close")}>
          <DialogHeader>
            <DialogTitle>{t("profileDrawer.accounts.unsavedTitle")}</DialogTitle>
            <DialogDescription>{t("profileDrawer.accounts.unsavedDesc")}</DialogDescription>
          </DialogHeader>
          <DialogFooter className="flex-wrap">
            <Button variant="ghost" onClick={() => void answerAccountPrompt("stay")}>{t("profileDrawer.keepEditing")}</Button>
            <Button variant="danger-outline" onClick={() => void answerAccountPrompt("discard")}>
              {t("profileDrawer.discardDraft")}
            </Button>
            <Button variant="primary" onClick={() => void answerAccountPrompt("save")}>
              {t("profileDrawer.accounts.saveAccount")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={leaveConfirmOpen}
        onOpenChange={(open) => {
          if (!open) cancelLeave();
        }}
        title={t("profileDrawer.leaveTitle")}
        description={t("profileDrawer.leaveDesc")}
        confirmLabel={t("profileDrawer.discardDraft")}
        variant="danger"
        onConfirm={() => {
          const action = pendingCloseAction;
          setLeaveConfirmOpen(false);
          setPendingCloseAction("close");
          finishLeave(action);
        }}
      />

      <ConfirmDialog
        open={deleteAccountTarget !== null}
        onOpenChange={(open) => {
          if (!open && !deletingAccount) {
            setDeleteAccountTarget(null);
          }
        }}
        title={t("profileDrawer.accounts.delete")}
        description={t("profileDrawer.accounts.deleteConfirm", {
          label: deleteAccountTarget?.service_label ?? "",
        })}
        confirmLabel={t("common.delete")}
        loading={deletingAccount}
        onConfirm={handleConfirmDeleteAccount}
      />
    </>
  );
}
