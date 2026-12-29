import type { ClearOnExit } from "@/lib/bindings";
import { ClearOnExitFields } from "./ClearOnExitFields";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronRight,
  Cpu,
  Folder,
  Globe,
  Minus,
  Plus,
  Puzzle,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { m } from "motion/react";
import { useTranslation } from "react-i18next";
import {
  Button,
  ConfirmDialog,
  CountryFlag,
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
} from "@/components/ui";
import { ProxyFormModal } from "@/features/proxies/ProxyFormModal";
import {
  api,
  type CreateProfileRequest,
  type DevicePresetSummary,
  type EngineKind,
  type ExtensionRecord,
  type GroupWithCount,
  type KernelRecord,
  type ProxyNode,
  type TagWithCount,
  type TargetOs,
  type Value,
} from "@/lib/api";
import { ProfileColors } from "./ProfileColors";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { MOTION_DURATION, MOTION_EASE_OUT, useMotionAllowed } from "@/lib/motion";
import { queryKeys } from "@/lib/queryKeys";
import { nextProfileName } from "@/lib/shortcuts";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";
import { AvatarPickerPopover } from "./AvatarPickerPopover";

export interface QuickCreateProfileModalProps {
  proxies: readonly ProxyNode[];
  groups: readonly GroupWithCount[];
  existingNames?: readonly string[];
  activeKernelVersion?: string | null;
  activeChromiumKernelVersion?: string | null;
}

const SENTINEL_NONE = "__none__";
const SENTINEL_NEW_PROXY = "__create_new_proxy__";
const SENTINEL_AUTO_PRESET = "__auto__";
const SENTINEL_FOLLOW_KERNEL = "__follow__";
export const MAX_BULK_PROFILES = 50;
const MAX_BATCH = MAX_BULK_PROFILES;
const TARGET_OS_OPTIONS: readonly TargetOs[] = ["windows", "macos", "linux"];
const ENGINE_OPTIONS: readonly EngineKind[] = ["camoufox", "chromium"];
const STEPPER_BUTTON_CLASS = cn(
  "inline-flex aspect-square h-full shrink-0 items-center justify-center rounded-full",
  "text-text-secondary transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary",
  "focus-visible:-outline-offset-2 disabled:opacity-35"
);

// Mount the scroll observer with the portal so clipped fields fade before the fixed actions.
function QuickCreateBody({ children }: React.PropsWithChildren) {
  const scrollFadeRef = useScrollFade();
  return (
    <div
      ref={scrollFadeRef}
      data-testid="quick-create-scroll-body"
      className="cfm-scroll-fade min-h-0 flex-1 scroll-py-5 overflow-y-auto [scrollbar-gutter:stable] px-5 pb-5"
    >
      {children}
    </div>
  );
}

type BatchCursor = {
  requests: readonly CreateProfileRequest[];
  nextIndex: number;
};

type QuickCreateTab = "basic" | "fingerprint" | "extensions";
type StrictProxyOption = "inherit" | "on" | "off";

function hasInstalledKernelForEngine(
  installed: readonly KernelRecord[],
  engine: EngineKind,
  version: string
): boolean {
  return installed.some(
    (kernel) =>
      (kernel.engine_kind ?? "camoufox") === engine &&
      kernel.version === version
  );
}

function parseStartupUrls(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function resolveTemplateExtensionIds(
  installed: readonly ExtensionRecord[],
  engine: EngineKind,
  templateIds: readonly string[]
): string[] {
  const compatible = installed.filter(
    (ext) => (ext.engine_kind ?? "camoufox") === engine
  );
  const compatibleSet = new Set(compatible.map((ext) => ext.id));
  const matched = templateIds.filter((id) => compatibleSet.has(id));
  if (matched.length > 0) {
    return Array.from(new Set(matched));
  }
  return compatible
    .filter((ext) => ext.enabled_by_default)
    .map((ext) => ext.id);
}

function strictProxyToOption(val: boolean | null): StrictProxyOption {
  if (val === true) return "on";
  if (val === false) return "off";
  return "inherit";
}

/**
 * Unified two-layer progressive Create Profile modal:
 * - Top-anchored (`10vh`) with pinned header & footer (`shrink-0`) and scrollable body
 *   so expanding options pushes smoothly downward without ever clipping the Create button.
 * - Supports dual-core engine selection (`Camoufox (Firefox)` default vs `Chromium`) with
 *   engine-scoped kernels/extensions, Chromium local CDP opt-in (default off), and
 *   hiding Firefox-only uBlock Origin for Chromium.
 */
export function QuickCreateProfileModal({
  proxies,
  groups,
  existingNames = [],
  activeKernelVersion = null,
  activeChromiumKernelVersion = null,
}: QuickCreateProfileModalProps) {
  const { t } = useTranslation();
  const selectionPill = useSelectionPill();
  const queryClient = useQueryClient();
  const motionAllowed = useMotionAllowed();

  const open = useUiStore((s) => s.quickCreateOpen);
  const closeQuickCreateModal = useUiStore((s) => s.closeQuickCreateModal);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const flashProfiles = useUiStore((s) => s.flashProfiles);
  const pushToast = useUiStore((s) => s.pushToast);
  const templates = useUiStore((s) => s.profileTablePrefs.templates);
  const deleteProfileTemplate = useUiStore((s) => s.deleteProfileTemplate);

  const nameInputRef = React.useRef<HTMLInputElement | null>(null);
  const stepperInputRef = React.useRef<HTMLInputElement | null>(null);
  const prefilledNameRef = React.useRef<string>("");
  const initialGroupId = React.useRef<string | null>(null);
  const [leaveTarget, setLeaveTarget] = React.useState<"close" | "kernels" | null>(null);

  const [name, setName] = React.useState("");
  const [engineKind, setEngineKind] = React.useState<EngineKind>("camoufox");
  const [targetOs, setTargetOs] = React.useState<TargetOs>("windows");
  const [proxyId, setProxyId] = React.useState<string | null>(null);
  const [groupId, setGroupId] = React.useState<string | null>(null);
  const [uboEnabled, setUboEnabled] = React.useState(true);
  const [cdpEnabled, setCdpEnabled] = React.useState(false);

  // Layer 2 (unified full editor inside the same modal)
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState<QuickCreateTab>("basic");
  const [statusBadge, setStatusBadge] = React.useState("");
  const [color, setColor] = React.useState<string | null>(null);
  const [clearOnExit, setClearOnExit] = React.useState<ClearOnExit>({});
  const [browserTheme, setBrowserTheme] = React.useState<string | null>(null);
  const [avatarIcon, setAvatarIcon] = React.useState<string | null>(null);
  const [kernelVersion, setKernelVersion] = React.useState<string | null>(null);
  const [selectedTagIds, setSelectedTagIds] = React.useState<string[]>([]);
  const [presetId, setPresetId] = React.useState<string | null>(null);
  const [startupUrlsText, setStartupUrlsText] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [autoProxyAlign, setAutoProxyAlign] = React.useState(true);
  const [strictProxy, setStrictProxy] = React.useState<StrictProxyOption>("inherit");
  const [webrtcIpv4Only, setWebrtcIpv4Only] = React.useState(true);
  const [customOverridesText, setCustomOverridesText] = React.useState("");
  const [selectedExtensionIds, setSelectedExtensionIds] = React.useState<string[]>([]);
  const extensionsInitializedRef = React.useRef(false);
  const pendingTemplateExtRef = React.useRef<{
    engine: EngineKind;
    ids: string[];
  } | null>(null);
  const [templateId, setTemplateId] = React.useState<string>(SENTINEL_NONE);

  // Batch stepper & inline progress (no button reflow)
  const [batchCount, setBatchCount] = React.useState(1);
  const [batchDraft, setBatchDraft] = React.useState("1");
  const [roundRobinProxies, setRoundRobinProxies] = React.useState(false);
  const [batchProgress, setBatchProgress] = React.useState<{
    done: number;
    total: number;
  } | null>(null);
  const [pendingBatch, setPendingBatch] = React.useState<BatchCursor | null>(null);
  const busy = React.useRef(false);
  const retryButton = React.useRef<HTMLButtonElement>(null);
  const [submitting, setSubmitting] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  // Inline "+ New Proxy" sub-modal
  const [proxyFormOpen, setProxyFormOpen] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    const autoName = nextProfileName(existingNames, t("quickCreate.defaultPrefix"));
    prefilledNameRef.current = autoName;
    setLeaveTarget(null);
    setName(autoName);
    setEngineKind("camoufox");
    setTargetOs("windows");
    setProxyId(null);
    initialGroupId.current = useUiStore.getState().selectedGroupId;
    setGroupId(initialGroupId.current);
    setUboEnabled(true);
    setCdpEnabled(false);
    setAdvancedOpen(false);
    setActiveTab("basic");
    setStatusBadge("");
    setColor(null);
    setBrowserTheme(null);
    setClearOnExit({});
    setAvatarIcon(null);
    setKernelVersion(null);
    setSelectedTagIds([]);
    setPresetId(null);
    setStartupUrlsText("");
    setNotes("");
    setAutoProxyAlign(true);
    setStrictProxy("inherit");
    setWebrtcIpv4Only(true);
    setCustomOverridesText("");
    setSelectedExtensionIds([]);
    extensionsInitializedRef.current = false;
    pendingTemplateExtRef.current = null;
    setTemplateId(SENTINEL_NONE);
    setBatchCount(1);
    setBatchDraft("1");
    setRoundRobinProxies(false);
    setPendingBatch(null);
    setBatchProgress(null);
    setErrorMsg(null);
    setProxyFormOpen(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  React.useEffect(() => {
    if (pendingBatch && !submitting) retryButton.current?.focus();
  }, [pendingBatch, submitting]);

  const templateSelected = templateId !== SENTINEL_NONE;

  const presetsQuery = useQuery({
    queryKey: queryKeys.devicePresets(targetOs),
    queryFn: () => api.listDevicePresets(targetOs),
    enabled: open && (advancedOpen || templateSelected),
  });

  const kernelsQuery = useQuery({
    queryKey: queryKeys.kernels,
    queryFn: () => api.listInstalledKernels(),
    enabled: open && (advancedOpen || templateSelected),
  });

  const tagsQuery = useQuery({
    queryKey: queryKeys.tags,
    queryFn: () => api.listTags(),
    enabled: open && (advancedOpen || templateSelected),
  });

  const extensionsQuery = useQuery({
    queryKey: queryKeys.extensions,
    queryFn: () => api.listExtensions(),
    enabled: open && (advancedOpen || templateSelected),
  });

  const allKernels = kernelsQuery.data ?? [];
  const allExtensions = extensionsQuery.data ?? [];

  const kernels = React.useMemo(
    () =>
      allKernels.filter(
        (k) => (k.engine_kind ?? "camoufox") === engineKind
      ),
    [allKernels, engineKind]
  );

  const extensions = React.useMemo(
    () =>
      allExtensions.filter(
        (ext) => (ext.engine_kind ?? "camoufox") === engineKind
      ),
    [allExtensions, engineKind]
  );

  React.useEffect(() => {
    if (!open || extensionsInitializedRef.current) return;
    const pending = pendingTemplateExtRef.current;
    if (!advancedOpen && pending === null) return;
    if (!extensionsQuery.data) return;
    extensionsInitializedRef.current = true;
    if (pending && pending.engine === engineKind) {
      pendingTemplateExtRef.current = null;
      setSelectedExtensionIds(
        resolveTemplateExtensionIds(
          extensionsQuery.data,
          engineKind,
          pending.ids
        )
      );
      return;
    }
    pendingTemplateExtRef.current = null;
    setSelectedExtensionIds(
      extensionsQuery.data
        .filter(
          (e) =>
            (e.engine_kind ?? "camoufox") === engineKind && e.enabled_by_default
        )
        .map((e) => e.id)
    );
  }, [advancedOpen, engineKind, extensionsQuery.data, open]);

  React.useEffect(() => {
    if (!open || !tagsQuery.data) return;
    const validIds = new Set(tagsQuery.data.map((item) => item.tag.id));
    setSelectedTagIds((prev) => {
      const filtered = prev.filter((id) => validIds.has(id));
      return filtered.length === prev.length ? prev : filtered;
    });
  }, [open, tagsQuery.data]);

  React.useEffect(() => {
    if (!open || !presetsQuery.data) return;
    const available = presetsQuery.data;
    setPresetId((prev) => {
      if (prev === null) return null;
      return available.some((p) => p.preset_id === prev) ? prev : null;
    });
  }, [open, presetsQuery.data]);

  React.useEffect(() => {
    if (!open || !kernelsQuery.data) return;
    const available = kernelsQuery.data;
    setKernelVersion((prev) => {
      if (prev === null) return null;
      return hasInstalledKernelForEngine(available, engineKind, prev)
        ? prev
        : null;
    });
  }, [engineKind, kernelsQuery.data, open]);

  React.useEffect(() => {
    if (batchCount <= 1) {
      setRoundRobinProxies(false);
    }
  }, [batchCount]);

  const handleEngineSwitch = (nextEngine: EngineKind) => {
    if (nextEngine === engineKind) return;
    pendingTemplateExtRef.current = null;
    setEngineKind(nextEngine);
    setKernelVersion(null);
    if (nextEngine === "chromium") {
      setCdpEnabled(false);
    }
    if (extensionsQuery.data) {
      extensionsInitializedRef.current = true;
      setSelectedExtensionIds(
        extensionsQuery.data
          .filter(
            (e) =>
              (e.engine_kind ?? "camoufox") === nextEngine &&
              e.enabled_by_default
          )
          .map((e) => e.id)
      );
    } else {
      setSelectedExtensionIds([]);
      extensionsInitializedRef.current = false;
    }
  };

  const presets = presetsQuery.data ?? [];
  const tags = tagsQuery.data ?? [];
  const isChromium = engineKind === "chromium";
  const effectiveActiveKernelVersion = isChromium
    ? activeChromiumKernelVersion
    : activeKernelVersion;

  const selectedPreset = React.useMemo(
    () => presets.find((p) => p.preset_id === presetId) ?? null,
    [presets, presetId]
  );

  const selectedProxy = React.useMemo(
    () => (proxyId ? proxies.find((p) => p.id === proxyId) ?? null : null),
    [proxies, proxyId]
  );

  const selectedTemplate = React.useMemo(
    () =>
      templateId === SENTINEL_NONE
        ? null
        : (templates.find((tpl) => tpl.id === templateId) ?? null),
    [templateId, templates]
  );

  const roundRobinPool = React.useMemo(() => {
    const healthy = proxies.filter((p) => p.health_status !== "error");
    return healthy.length > 0 ? healthy : proxies;
  }, [proxies]);

  const applyTemplate = (nextId: string) => {
    if (nextId === SENTINEL_NONE) {
      setTemplateId(SENTINEL_NONE);
      pendingTemplateExtRef.current = null;
      return;
    }
    const tpl = templates.find((item) => item.id === nextId);
    if (!tpl) {
      setTemplateId(SENTINEL_NONE);
      pendingTemplateExtRef.current = null;
      return;
    }

    setTemplateId(tpl.id);
    setEngineKind(tpl.engineType);
    setTargetOs(tpl.targetOs);

    const tplKernelVersion = tpl.kernelVersion?.trim() || null;
    const knownKernels =
      kernelsQuery.data ??
      queryClient.getQueryData<KernelRecord[]>(queryKeys.kernels);
    if (!tplKernelVersion) {
      setKernelVersion(null);
    } else if (knownKernels !== undefined) {
      setKernelVersion(
        hasInstalledKernelForEngine(
          knownKernels,
          tpl.engineType,
          tplKernelVersion
        )
          ? tplKernelVersion
          : null
      );
    } else {
      setKernelVersion(tplKernelVersion);
    }

    setNotes(tpl.notes);
    setStartupUrlsText(tpl.startupUrls.join("\n"));
    setUboEnabled(tpl.engineType === "chromium" ? false : tpl.uboEnabled);
    setCdpEnabled(tpl.engineType === "chromium" ? tpl.cdpEnabled : false);
    setAutoProxyAlign(tpl.autoProxyAlign);
    setStrictProxy(strictProxyToOption(tpl.strictProxy));
    setWebrtcIpv4Only(tpl.webrtcIpv4Only);
    setCustomOverridesText(
      Object.keys(tpl.customOverrides).length > 0
        ? JSON.stringify(tpl.customOverrides, null, 2)
        : ""
    );

    const hasGroup =
      tpl.groupId !== null && groups.some((g) => g.group.id === tpl.groupId);
    setGroupId(hasGroup ? tpl.groupId : null);

    const hasProxy =
      tpl.proxyId !== null && proxies.some((p) => p.id === tpl.proxyId);
    setProxyId(hasProxy ? tpl.proxyId : null);

    const targetPresets =
      tpl.targetOs === targetOs
        ? (presetsQuery.data ??
          queryClient.getQueryData<DevicePresetSummary[]>(
            queryKeys.devicePresets(tpl.targetOs)
          ))
        : queryClient.getQueryData<DevicePresetSummary[]>(
            queryKeys.devicePresets(tpl.targetOs)
          );
    if (!tpl.presetId) {
      setPresetId(null);
    } else if (targetPresets !== undefined) {
      setPresetId(
        targetPresets.some((p) => p.preset_id === tpl.presetId)
          ? tpl.presetId
          : null
      );
    } else {
      setPresetId(tpl.presetId);
    }

    const knownTags =
      tagsQuery.data ?? queryClient.getQueryData<TagWithCount[]>(queryKeys.tags);
    if (knownTags !== undefined) {
      const validTagIds = new Set(knownTags.map((item) => item.tag.id));
      setSelectedTagIds(tpl.tagIds.filter((id) => validTagIds.has(id)));
    } else {
      setSelectedTagIds([...tpl.tagIds]);
    }

    const knownExtensions =
      extensionsQuery.data ??
      queryClient.getQueryData<ExtensionRecord[]>(queryKeys.extensions);
    if (knownExtensions !== undefined) {
      pendingTemplateExtRef.current = null;
      extensionsInitializedRef.current = true;
      setSelectedExtensionIds(
        resolveTemplateExtensionIds(
          knownExtensions,
          tpl.engineType,
          tpl.extensionIds
        )
      );
    } else {
      setSelectedExtensionIds([]);
      extensionsInitializedRef.current = false;
      pendingTemplateExtRef.current = {
        engine: tpl.engineType,
        ids: [...tpl.extensionIds],
      };
    }
  };

  const handleDeleteTemplate = () => {
    if (!selectedTemplate) return;
    deleteProfileTemplate(selectedTemplate.id);
    setTemplateId(SENTINEL_NONE);
    pendingTemplateExtRef.current = null;
    pushToast({
      message: t("quickCreate.templateDeletedToast", {
        name: selectedTemplate.name,
      }),
      tone: "success",
    });
  };

  const updateBatchCount = (rawNext: number, sourceBtn?: HTMLButtonElement) => {
    const clamped = Math.max(1, Math.min(MAX_BATCH, Math.floor(rawNext)));
    setBatchCount(clamped);
    setBatchDraft(String(clamped));
    if (
      sourceBtn &&
      (clamped <= 1 || clamped >= MAX_BATCH) &&
      document.activeElement === sourceBtn
    ) {
      stepperInputRef.current?.focus();
    }
  };

  const handleToggleTag = (tagId: string) => {
    setSelectedTagIds((prev) =>
      prev.includes(tagId) ? prev.filter((id) => id !== tagId) : [...prev, tagId]
    );
  };

  const handleToggleExtension = (extId: string) => {
    pendingTemplateExtRef.current = null;
    setSelectedExtensionIds((prev) =>
      prev.includes(extId) ? prev.filter((id) => id !== extId) : [...prev, extId]
    );
  };

  const runBatch = async ({ requests, nextIndex: start }: BatchCursor) => {
    if (busy.current) return;
    busy.current = true;
    setSubmitting(true);
    setErrorMsg(null);
    const total = requests.length;
    let done = start;
    const createdIds: string[] = [];
    if (total > 1) setBatchProgress({ done, total });
    try {
      while (done < total) {
        const created = await api.createProfile(requests[done]);
        done += 1; // Only advance after the backend acknowledges this item.
        if (created?.profile?.id) createdIds.push(created.profile.id);
        if (total > 1) setBatchProgress({ done, total });
      }
    } catch (err) {
      if (done > 0) setPendingBatch({ requests, nextIndex: done });
      setErrorMsg(formatAppError(t, err));
      return;
    } finally {
      busy.current = false;
      setSubmitting(false);
      setBatchProgress(null);
      if (done > start) {
        if (createdIds.length) flashProfiles(createdIds);
        void queryClient.invalidateQueries({ queryKey: queryKeys.profilesAll });
        void queryClient.invalidateQueries({ queryKey: queryKeys.bootstrap });
        void queryClient.invalidateQueries({ queryKey: queryKeys.groups });
        void queryClient.invalidateQueries({ queryKey: queryKeys.tags });
        void queryClient.invalidateQueries({ queryKey: queryKeys.proxyUsageAll });
      }
    }

    pushToast({
      message: total > 1
        ? t("quickCreate.createdBatchToast", { count: total })
        : t("profileDrawer.createdToast"),
      tone: "success",
    });
    setPendingBatch(null);
    closeQuickCreateModal();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || busy.current) return;

    let parsedOverrides: Value | null = null;
    const rawOverrides = customOverridesText.trim();
    if (rawOverrides.length > 0) {
      try {
        const parsed = JSON.parse(rawOverrides) as Value;
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          setErrorMsg(t("profileDrawer.fields.customOverridesInvalidJson"));
          setAdvancedOpen(true);
          setActiveTab("fingerprint");
          return;
        }
        parsedOverrides = parsed;
      } catch {
        setErrorMsg(t("profileDrawer.fields.customOverridesInvalidJson"));
        setAdvancedOpen(true);
        setActiveTab("fingerprint");
        return;
      }
    }

    const urls = parseStartupUrls(startupUrlsText);
    const count = Math.max(1, Math.min(MAX_BATCH, batchCount));
    const strictProxyVal =
      strictProxy === "inherit" ? null : strictProxy === "on";
    const knownTags =
      tagsQuery.data ?? queryClient.getQueryData<TagWithCount[]>(queryKeys.tags);
    const effectiveTagIds =
      knownTags !== undefined
        ? selectedTagIds.filter((id) =>
            knownTags.some((item) => item.tag.id === id)
          )
        : selectedTagIds;
    const knownExtensions =
      extensionsQuery.data ??
      queryClient.getQueryData<ExtensionRecord[]>(queryKeys.extensions);
    const effectiveExtensionIds = extensionsInitializedRef.current
      ? knownExtensions !== undefined
        ? selectedExtensionIds.filter((id) =>
            knownExtensions.some(
              (ext) =>
                ext.id === id && (ext.engine_kind ?? "camoufox") === engineKind
            )
          )
        : selectedExtensionIds
      : undefined;

    const knownKernels =
      kernelsQuery.data ??
      queryClient.getQueryData<KernelRecord[]>(queryKeys.kernels);
    const effectiveKernelVersion =
      kernelVersion !== null && knownKernels !== undefined
        ? hasInstalledKernelForEngine(knownKernels, engineKind, kernelVersion)
          ? kernelVersion
          : null
        : kernelVersion;

    // Freeze numbering, proxy rotation and options for the entire operation.
    const requests = Array.from({ length: count }, (_, idx): CreateProfileRequest => {
      const profileName = count === 1 ? trimmed : `${trimmed} ${idx + 1}`;
      const effectiveProxyId =
        count > 1 && roundRobinProxies && roundRobinPool.length > 0
          ? roundRobinPool[idx % roundRobinPool.length].id
          : proxyId;
      return {
        name: profileName,
        engine_kind: engineKind,
        cdp_enabled: isChromium ? cdpEnabled : false,
        group_id: groupId,
        proxy_id: effectiveProxyId,
        kernel_version: effectiveKernelVersion,
        target_os: targetOs,
        preset_id: count === 1 ? presetId : null,
        startup_urls: urls,
        notes: notes.trim(),
        status_badge: statusBadge.trim() ? statusBadge.trim() : null,
        color,
        avatar_icon: avatarIcon,
        browser_theme_color: browserTheme,
        clear_on_exit: clearOnExit,
        ubo_enabled: isChromium ? false : uboEnabled,
        tag_ids: effectiveTagIds,
        extension_ids: effectiveExtensionIds,
        custom_overrides: parsedOverrides,
        network_policy: {
          auto_proxy_align: autoProxyAlign,
          strict_proxy: strictProxyVal,
          timezone_override: null,
          locale_language_override: null,
          locale_region_override: null,
          geolocation_override: null,
          webrtc_ipv4_only: webrtcIpv4Only,
        },
      };
    });
    await runBatch({ requests, nextIndex: 0 });
  };

  const leave = (target: "close" | "kernels") => {
    setLeaveTarget(null);
    closeQuickCreateModal();
    if (target === "kernels") openSettingsSection("kernels", engineKind);
  };

  const requestLeave = (target: "close" | "kernels") => {
    if (busy.current || proxyFormOpen || leaveTarget) return;
    // Simply selecting a missing engine should still take the user straight to installation.
    const hasEdits = name !== prefilledNameRef.current || batchCount > 1 ||
      groupId !== initialGroupId.current || proxyId !== null || targetOs !== "windows" ||
      templateSelected || selectedTagIds.length > 0 || presetId || kernelVersion ||
      avatarIcon || color || browserTheme || Object.values(clearOnExit).some(Boolean) || statusBadge || startupUrlsText || notes || customOverridesText ||
      !autoProxyAlign || !webrtcIpv4Only || strictProxy !== "inherit" ||
      (isChromium ? cdpEnabled : !uboEnabled) ||
      (extensionsInitializedRef.current && extensions.some(
        (ext) => ext.enabled_by_default !== selectedExtensionIds.includes(ext.id)
      ));
    if (!pendingBatch && hasEdits) setLeaveTarget(target);
    else leave(target);
  };

  const progressRatio = batchProgress
    ? batchProgress.total > 0
      ? batchProgress.done / batchProgress.total
      : 0
    : 0;

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) requestLeave("close");
        }}
      >
        <DialogContent
          topAnchored
          aria-describedby={undefined}
          data-testid="quick-create-profile-modal"
          closeLabel={t("common.close")}
          className={cn(
            "p-0 transition-[max-width] duration-200 ease-out",
            advancedOpen && !pendingBatch ? "h-[720px] max-w-[650px]" : "max-w-[496px]"
          )}
        >
          {pendingBatch ? (
            <>
              <DialogHeader className="px-5 pt-4 pb-2 pr-12">
                <DialogTitle>{t("quickCreate.batchRecoveryTitle")}</DialogTitle>
              </DialogHeader>
              <div className="space-y-2 px-5 pb-2 text-[13px] leading-[1.6]">
                <p role="status">
                  {t("quickCreate.batchRecoverySummary", {
                    done: batchProgress?.done ?? pendingBatch.nextIndex,
                    total: pendingBatch.requests.length,
                  })}
                </p>
                {errorMsg && <p role="alert" className="text-status-danger">{errorMsg}</p>}
              </div>
              <DialogFooter className="px-5 py-3">
                <Button variant="ghost" size="sm" disabled={submitting} onClick={closeQuickCreateModal}>
                  {t("common.close")}
                </Button>
                <Button
                  ref={retryButton}
                  variant="primary"
                  size="sm"
                  data-testid="quick-create-retry"
                  loading={submitting}
                  onClick={() => void runBatch(pendingBatch)}
                >
                  {submitting ? t("quickCreate.creating") : t("quickCreate.retryRemaining", {
                    remaining: pendingBatch.requests.length - pendingBatch.nextIndex,
                  })}
                </Button>
              </DialogFooter>
            </>
          ) : (
          <form
            onSubmit={(e) => void handleSubmit(e)}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            {/* Pinned Header (never scrolls away) */}
            <DialogHeader className="shrink-0 flex-row items-center justify-between gap-2 px-5 pt-4 pb-3 pr-13">
              <DialogTitle className="truncate text-[15px] font-semibold tracking-[-0.015em]">
                {t("quickCreate.title")}
              </DialogTitle>
              {templates.length > 0 && (
                <div className="flex shrink-0 items-center gap-1">
                  <Select
                    value={selectedTemplate ? templateId : SENTINEL_NONE}
                    onValueChange={applyTemplate}
                    disabled={submitting}
                  >
                    <SelectTrigger
                      data-testid="quick-create-template-select"
                      aria-label={t("quickCreate.templateLabel")}
                      className="h-7 w-auto min-w-[92px] max-w-[172px] rounded-full px-2.5 text-[11.5px] font-medium"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent
                      align="end"
                      className="w-auto min-w-[200px] max-w-[280px]"
                    >
                      <SelectItem value={SENTINEL_NONE}>
                        {t("quickCreate.templateNone")}
                      </SelectItem>
                      {templates.map((tpl) => (
                        <SelectItem key={tpl.id} value={tpl.id}>
                          {tpl.name} ({tpl.engineType} · {tpl.targetOs})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {selectedTemplate && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      data-testid="quick-create-template-delete-btn"
                      aria-label={t("quickCreate.deleteTemplate")}
                      title={t("quickCreate.deleteTemplate")}
                      disabled={submitting}
                      onClick={handleDeleteTemplate}
                      className="h-7 w-7 shrink-0 rounded-full text-text-muted hover:text-status-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              )}
            </DialogHeader>

            <QuickCreateBody>
              <div className="space-y-3.5">
                {/* Browser Engine Segmented Selector (Camoufox Firefox default vs Chromium) */}
                <div
                  role="radiogroup"
                  aria-label={t("quickCreate.engineLabel")}
                  data-testid="quick-create-engine-switcher"
                  className="grid grid-cols-2 cfm-segments"
                >
                  {ENGINE_OPTIONS.map((eng) => {
                    const active = engineKind === eng;
                    const isInstalled =
                      eng === "chromium"
                        ? Boolean(activeChromiumKernelVersion)
                        : Boolean(activeKernelVersion);
                    return (
                      <button
                        key={eng}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        data-testid={`quick-create-engine-${eng}`}
                        disabled={submitting}
                        onClick={() => handleEngineSwitch(eng)}
                        className={cn(
                          "relative isolate",
                          "inline-flex h-(--control-sm) min-w-0 items-center justify-center",
                          "rounded-full px-3 text-[12px] transition-colors",
                          active
                            ? "font-medium text-text-primary"
                            : "font-medium text-text-secondary hover:text-text-primary"
                        )}
                      >
                        {active && selectionPill}
                        <span className="truncate">
                          {eng === "camoufox"
                            ? t("engines.camoufoxFull")
                            : t("engines.chromium")}
                        </span>
                        {!isInstalled && (
                          <span
                            data-testid={`quick-create-engine-missing-${eng}`}
                            className={cn(
                              "ml-1.5 shrink-0 rounded-full border",
                              "border-status-warn-border bg-status-warn-bg",
                              "px-1.5 py-px text-[10px] leading-tight",
                              "font-medium text-status-warn"
                            )}
                          >
                            {t("quickCreate.notInstalledBadge")}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>

                {!effectiveActiveKernelVersion && (
                  <div
                    role="status"
                    data-testid="quick-create-missing-engine-hint"
                    className={cn(
                      "flex flex-wrap items-center justify-between gap-2",
                      "rounded-[var(--radius-md)] border border-status-warn-border",
                      "bg-status-warn-bg px-3 py-2 text-[11.5px] leading-[1.6]",
                      "text-status-warn"
                    )}
                  >
                    <span className="min-w-0 flex-1">
                      {t("quickCreate.missingEngineHint", {
                        engine: isChromium
                          ? t("engines.chromium")
                          : t("engines.camoufox"),
                      })}
                    </span>
                    <button
                      type="button"
                      data-testid="quick-create-open-kernels-btn"
                      disabled={submitting}
                      onClick={() => requestLeave("kernels")}
                      className={cn(
                        "shrink-0 font-semibold underline underline-offset-2",
                        "transition-opacity hover:opacity-80 disabled:opacity-45"
                      )}
                    >
                      {t("quickCreate.openKernelSettings")}
                    </button>
                  </div>
                )}

                {/* Identity Row: Clickable Avatar Picker + Prefilled Name + Inline OS Pill */}
                <div className="cfm-field flex items-center gap-2.5 rounded-[var(--radius-card)] border border-transparent bg-[var(--tint-input)] px-2.5 py-2 transition-colors focus-within:border-border-strong focus-within:bg-bg-surface">
                  <AvatarPickerPopover
                    name={name}
                    color={color}
                    avatarIcon={avatarIcon}
                    targetOs={targetOs}
                    disabled={submitting}
                    size="lg"
                    testId="quick-create-avatar-trigger"
                    onChangeAvatarIcon={setAvatarIcon}
                    onChangeColor={setColor}
                  />

                  <input
                    ref={nameInputRef}
                    type="text"
                    autoFocus
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="quick-create-name-input"
                    aria-label={t("profileDrawer.fields.name")}
                    value={name}
                    onFocus={(e) => {
                      if (e.currentTarget.value === prefilledNameRef.current) {
                        e.currentTarget.select();
                      }
                    }}
                    onChange={(e) => setName(e.target.value)}
                    placeholder={t("quickCreate.namePlaceholder")}
                    disabled={submitting}
                    className="min-w-0 flex-1 bg-transparent px-1 text-[14px] font-medium text-text-primary placeholder:text-text-muted focus:outline-none"
                  />

                  <div className="shrink-0">
                    <Select
                      value={targetOs}
                      onValueChange={(val) => {
                        setTargetOs(val as TargetOs);
                        setPresetId(null);
                      }}
                      disabled={submitting}
                    >
                      <SelectTrigger
                        data-testid="quick-create-os-select"
                        aria-label={t("profileDrawer.fields.targetOs")}
                        className="h-(--control-sm) w-auto min-w-[100px] rounded-full bg-[var(--tint-hover)] px-3 text-[12px] font-medium hover:bg-[var(--tint-active)]"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent align="end" className="w-auto min-w-[124px]">
                        {TARGET_OS_OPTIONS.map((os) => (
                          <SelectItem key={os} value={os}>
                            {t(`profileDrawer.osLabels.${os}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                {/* Quick Configuration Pills Row */}
                <div className="flex flex-wrap items-center gap-2">
                  {/* Proxy Select with offline SVG CountryFlag + Inline "+ New Proxy" */}
                  <div className="min-w-0 max-w-full">
                    <Select
                      value={proxyId ?? SENTINEL_NONE}
                      onValueChange={(val) => {
                        if (val === SENTINEL_NEW_PROXY) {
                          setProxyFormOpen(true);
                          return;
                        }
                        setProxyId(val === SENTINEL_NONE ? null : val);
                      }}
                      disabled={submitting}
                    >
                      <SelectTrigger
                        data-testid="quick-create-proxy-select"
                        aria-label={t("profileDrawer.fields.proxy")}
                        className="h-(--control-sm) w-auto max-w-[260px] rounded-full px-3 text-[12px]"
                      >
                        <span className="inline-flex min-w-0 items-center gap-1.5 truncate">
                          {selectedProxy ? (
                            <>
                              <CountryFlag countryCode={selectedProxy.last_country} />
                              <span className="truncate">
                                {selectedProxy.name ||
                                  `${selectedProxy.host}:${selectedProxy.port}`}
                              </span>
                            </>
                          ) : (
                            <>
                              <Globe className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                              <span className="truncate text-text-secondary">
                                {t("profileDrawer.fields.noProxy")}
                              </span>
                            </>
                          )}
                        </span>
                      </SelectTrigger>
                      <SelectContent className="w-auto min-w-[220px] max-w-[320px]">
                        <SelectItem value={SENTINEL_NONE}>
                          {t("profileDrawer.fields.noProxy")}
                        </SelectItem>
                        {proxies.map((item) => (
                          <SelectItem key={item.id} value={item.id}>
                            <span className="inline-flex items-center gap-1.5">
                              <CountryFlag countryCode={item.last_country} />
                              <span className="truncate">
                                {item.name || `${item.host}:${item.port}`}
                              </span>
                            </span>
                          </SelectItem>
                        ))}
                        <SelectSeparator />
                        <SelectItem
                          value={SENTINEL_NEW_PROXY}
                          data-testid="quick-create-inline-new-proxy"
                        >
                          <span className="inline-flex items-center gap-1.5 font-medium text-text-primary">
                            <Plus className="h-3.5 w-3.5" />
                            <span>{t("quickCreate.addProxyInline")}</span>
                          </span>
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  {/* Compact Group Pill (shown in compact mode when groups exist) */}
                  {!advancedOpen && groups.length > 0 && (
                    <div className="min-w-0 max-w-[164px] shrink-0">
                      <Select
                        value={groupId ?? SENTINEL_NONE}
                        onValueChange={(val) =>
                          setGroupId(val === SENTINEL_NONE ? null : val)
                        }
                        disabled={submitting}
                      >
                        <SelectTrigger
                          data-testid="quick-create-group-select"
                          aria-label={t("profileDrawer.fields.group")}
                          className="h-(--control-sm) w-auto max-w-[164px] rounded-full px-3 text-[12px]"
                        >
                          <span className="inline-flex min-w-0 items-center gap-1.5 truncate">
                            <Folder className="h-3.5 w-3.5 shrink-0 text-text-muted" />
                            <SelectValue />
                          </span>
                        </SelectTrigger>
                        <SelectContent className="w-auto min-w-[148px] max-w-[220px]">
                          <SelectItem value={SENTINEL_NONE}>
                            {t("profileDrawer.fields.noGroup")}
                          </SelectItem>
                          {groups.map(({ group }) => (
                            <SelectItem key={group.id} value={group.id}>
                              {group.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  )}

                  {/* Engine-specific pill: Camoufox built-in uBO OR Chromium optional local CDP (default off) */}
                  {!isChromium ? (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={uboEnabled}
                      data-testid="quick-create-ubo-pill"
                      disabled={submitting}
                      onClick={() => setUboEnabled((v) => !v)}
                      className={cn(
                        "cfm-press inline-flex h-(--control-sm) shrink-0 items-center gap-1.5",
                        "rounded-full px-3 text-[12px] font-medium transition-colors",
                        uboEnabled
                          ? "bg-status-ok-bg text-status-ok hover:opacity-90"
                          : "bg-[var(--tint-input)] text-text-secondary hover:bg-[var(--tint-input-hover)] hover:text-text-primary"
                      )}
                    >
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                      <span>
                        {uboEnabled
                          ? t("quickCreate.uboOn")
                          : t("quickCreate.uboOff")}
                      </span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={cdpEnabled}
                      title={t("quickCreate.cdpTooltip")}
                      data-testid="quick-create-cdp-pill"
                      disabled={submitting}
                      onClick={() => setCdpEnabled((v) => !v)}
                      className={cn(
                        "cfm-press inline-flex h-(--control-sm) shrink-0 items-center gap-1.5",
                        "rounded-full px-3 text-[12px] font-medium transition-colors",
                        cdpEnabled
                          ? "bg-accent-subtle text-accent-text hover:opacity-90"
                          : "bg-[var(--tint-input)] text-text-secondary hover:bg-[var(--tint-input-hover)] hover:text-text-primary"
                      )}
                    >
                      <Terminal className="h-3.5 w-3.5 shrink-0" />
                      <span>
                        {cdpEnabled
                          ? t("quickCreate.cdpOn")
                          : t("quickCreate.cdpOff")}
                      </span>
                    </button>
                  )}
                </div>

                {/* Healthy-Proxy Round-Robin Option for Bulk Create */}
                {batchCount > 1 && proxies.length > 0 && (
                  <label
                    className={cn(
                      "flex cursor-pointer items-center gap-2 rounded-[var(--radius-md)]",
                      "bg-[var(--tint-subtle)] px-3 py-2 text-[12px] text-text-secondary"
                    )}
                  >
                    <input
                      type="checkbox"
                      data-testid="quick-create-round-robin-proxies"
                      checked={roundRobinProxies}
                      disabled={submitting}
                      onChange={(e) => setRoundRobinProxies(e.target.checked)}
                      className="h-3.5 w-3.5 cursor-pointer rounded accent-accent"
                    />
                    <span>
                      {t("quickCreate.bulkRoundRobinProxies", {
                        count: roundRobinPool.length,
                      })}
                    </span>
                  </label>
                )}

                {/* Calm auto-fingerprint reassurance line */}
                {!advancedOpen && (
                  <p className="text-[11px] leading-[1.6] text-text-muted">
                    {t("quickCreate.presetAutoHint", {
                      os: t(`profileDrawer.osLabels.${targetOs}`),
                    })}
                    {isChromium && activeChromiumKernelVersion
                      ? ` · ${t("quickCreate.chromiumKernelHint", { version: activeChromiumKernelVersion })}`
                      : ""}
                  </p>
                )}

                {/* Layer 2: Unified In-Place Complete Tabbed Configuration (0 draft loss!) */}
                {advancedOpen && (
                  <m.div
                    initial={motionAllowed ? { opacity: 0, y: -6 } : false}
                    animate={{ opacity: 1, y: 0 }}
                    transition={
                      motionAllowed
                        ? { duration: MOTION_DURATION.base, ease: MOTION_EASE_OUT }
                        : { duration: 0 }
                    }
                    data-testid="quick-create-advanced-panel"
                    className="pt-4"
                  >
                    <Tabs
                      value={activeTab}
                      onValueChange={(v) => setActiveTab(v as QuickCreateTab)}
                    >
                      <TabsList className="mb-4">
                        <TabsTrigger
                          value="basic"
                          data-testid="quick-create-tab-basic"
                        >
                          {t("profileDrawer.tabs.basic")}
                        </TabsTrigger>
                        <TabsTrigger
                          value="fingerprint"
                          data-testid="quick-create-tab-fingerprint"
                        >
                          <Cpu className="mr-1.5 h-3.5 w-3.5 opacity-70" />
                          {t("profileDrawer.tabs.fingerprint")}
                        </TabsTrigger>
                        <TabsTrigger
                          value="extensions"
                          data-testid="quick-create-tab-extensions"
                        >
                          <Puzzle className="mr-1.5 h-3.5 w-3.5 opacity-70" />
                          {t("profileDrawer.tabs.extensionsStorage")}
                        </TabsTrigger>
                      </TabsList>

                      {/* Tab 1: Basic */}
                      <TabsContent value="basic" className="mt-0 space-y-4">
                        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
                          <div className="space-y-1.5">
                            <label className="block text-[12px] font-medium text-text-secondary">
                              {t("profileDrawer.fields.group")}
                            </label>
                            <Select
                              value={groupId ?? SENTINEL_NONE}
                              onValueChange={(val) =>
                                setGroupId(val === SENTINEL_NONE ? null : val)
                              }
                              disabled={submitting}
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value={SENTINEL_NONE}>
                                  {t("profileDrawer.fields.noGroup")}
                                </SelectItem>
                                {groups.map(({ group }) => (
                                  <SelectItem key={group.id} value={group.id}>
                                    {group.name}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>

                          <div className="space-y-1.5">
                            <label
                              htmlFor="qc-status-badge"
                              className="block text-[12px] font-medium text-text-secondary"
                            >
                              {t("profileDrawer.fields.statusBadge")}
                            </label>
                            <Input
                              id="qc-status-badge"
                              value={statusBadge}
                              onChange={(e) => setStatusBadge(e.target.value)}
                              placeholder={t("common.optional")}
                              disabled={submitting}
                            />
                          </div>
                        </div>

                        {/* Optional per-profile kernel version pin */}
                        {kernels.length > 0 && (
                          <div className="space-y-1.5">
                            <label className="block text-[12px] font-medium text-text-secondary">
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
                              disabled={submitting}
                            >
                              <SelectTrigger className="font-mono text-[12px]">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value={SENTINEL_FOLLOW_KERNEL}>
                                  {effectiveActiveKernelVersion
                                    ? `${t("profileDrawer.fields.followActiveKernel")} (${effectiveActiveKernelVersion})`
                                    : t("profileDrawer.fields.followActiveKernel")}
                                </SelectItem>
                                {kernels.map((k) => (
                                  <SelectItem key={k.version} value={k.version}>
                                    {k.version}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                        )}

                        <ProfileColors
                          accent={color}
                          onAccent={setColor}
                          theme={browserTheme}
                          onTheme={setBrowserTheme}
                        />

                        {/* Tags */}
                        {tags.length > 0 && (
                          <div className="space-y-2">
                            <span className="block text-[12px] font-medium text-text-secondary">
                              {t("profileDrawer.fields.tags")}
                            </span>
                            <div className="flex flex-wrap gap-1.5">
                              {tags.map(({ tag }) => {
                                const on = selectedTagIds.includes(tag.id);
                                return (
                                  <button
                                    key={tag.id}
                                    type="button"
                                    onClick={() => handleToggleTag(tag.id)}
                                    className={cn(
                                      "rounded-full px-3 py-1 text-[11.5px] transition-colors",
                                      on
                                        ? "bg-cta-primary-bg font-medium text-cta-primary-text"
                                        : "bg-[var(--tint-input)] text-text-secondary hover:bg-[var(--tint-input-hover)] hover:text-text-primary"
                                    )}
                                  >
                                    {tag.name}
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        {/* Startup URLs */}
                        <div className="space-y-1.5">
                          <label
                            htmlFor="qc-startup-urls"
                            className="block text-[12px] font-medium text-text-secondary"
                          >
                            {t("profileDrawer.fields.startupUrls")}
                          </label>
                          <Textarea
                            id="qc-startup-urls"
                            mono
                            rows={2}
                            value={startupUrlsText}
                            onChange={(e) => setStartupUrlsText(e.target.value)}
                            placeholder={t("profileDrawer.fields.startupUrlsPlaceholder")}
                            disabled={submitting}
                          />
                        </div>

                        {/* Notes */}
                        <div className="space-y-1.5">
                          <label
                            htmlFor="qc-notes"
                            className="block text-[12px] font-medium text-text-secondary"
                          >
                            {t("profileDrawer.fields.notes")}
                          </label>
                          <Input
                            id="qc-notes"
                            value={notes}
                            onChange={(e) => setNotes(e.target.value)}
                            placeholder={t("profileDrawer.fields.notesPlaceholder")}
                            disabled={submitting}
                          />
                        </div>
                      </TabsContent>

                      {/* Tab 2: Device & Fingerprint */}
                      <TabsContent value="fingerprint" className="mt-0 space-y-4">
                        <div className="space-y-1.5">
                          <label className="block text-[12px] font-medium text-text-secondary">
                            {t("profileDrawer.fields.preset")}
                          </label>
                          <Select
                            value={presetId ?? SENTINEL_AUTO_PRESET}
                            onValueChange={(val) =>
                              setPresetId(val === SENTINEL_AUTO_PRESET ? null : val)
                            }
                            disabled={submitting || batchCount > 1}
                          >
                            <SelectTrigger data-testid="quick-create-preset-select">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value={SENTINEL_AUTO_PRESET}>
                                {t("profileDrawer.fields.autoPreset")}
                              </SelectItem>
                              {presets.map((preset) => (
                                <SelectItem
                                  key={preset.preset_id}
                                  value={preset.preset_id}
                                >
                                  {preset.display_label} ({preset.screen_width}×
                                  {preset.screen_height})
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                          {batchCount > 1 && (
                            <p className="text-[11px] text-text-muted">
                              {t("quickCreate.batchRandomizeHint")}
                            </p>
                          )}
                          {selectedPreset && batchCount === 1 && (
                            <p className="font-mono text-[10.5px] text-text-muted">
                              {selectedPreset.gpu_summary} ·{" "}
                              {selectedPreset.screen_width}×
                              {selectedPreset.screen_height} ·{" "}
                              {selectedPreset.cpu_cores}C /{" "}
                              {selectedPreset.memory_gb}GB
                            </p>
                          )}
                        </div>

                        <div className="rounded-[var(--radius-lg)] bg-[var(--tint-subtle)] px-3.5">
                          <div className="flex items-center justify-between gap-3 py-3">
                            <span className="text-[12.5px] text-text-primary">
                              {t("profileDrawer.fields.autoProxyAlign")}
                            </span>
                            <Switch
                              checked={autoProxyAlign}
                              onCheckedChange={setAutoProxyAlign}
                              disabled={submitting}
                            />
                          </div>
                          <div className="flex items-center justify-between gap-3 py-3">
                            <span className="text-[12.5px] text-text-primary">
                              {t("profileDrawer.fields.webrtcIpv4Only")}
                            </span>
                            <Switch
                              checked={webrtcIpv4Only}
                              onCheckedChange={setWebrtcIpv4Only}
                              disabled={submitting}
                            />
                          </div>
                          <div className="flex items-center justify-between gap-3 py-2.5">
                            <span className="text-[12.5px] text-text-primary">
                              {t("profileDrawer.fields.strictProxy")}
                            </span>
                            <div className="w-[152px]">
                              <Select
                                value={strictProxy}
                                onValueChange={(v) =>
                                  setStrictProxy(v as StrictProxyOption)
                                }
                                disabled={submitting}
                              >
                                <SelectTrigger className="h-(--control-sm) rounded-full bg-bg-surface px-3 text-[12px] shadow-[var(--shadow-pill)] hover:bg-bg-surface">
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
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <label
                            htmlFor="qc-overrides"
                            className="block text-[12px] font-medium text-text-secondary"
                          >
                            {t("profileDrawer.fields.customOverrides")}
                          </label>
                          <Textarea
                            id="qc-overrides"
                            mono
                            rows={2}
                            value={customOverridesText}
                            onChange={(e) => setCustomOverridesText(e.target.value)}
                            placeholder='{"navigator.doNotTrack": "1"}'
                            disabled={submitting}
                            className="text-[11.5px]"
                          />
                        </div>
                      </TabsContent>

                      {/* Tab 3: Extensions */}
                      <TabsContent value="extensions" className="mt-0 space-y-4">
                        <ClearOnExitFields value={clearOnExit} onChange={setClearOnExit} />
                        {!isChromium && (
                          <div
                            data-testid="quick-create-ubo-card"
                            className="flex items-center justify-between gap-3 rounded-[var(--radius-lg)] bg-[var(--tint-subtle)] px-3.5 py-3"
                          >
                            <div className="min-w-0">
                              <div className="text-[12.5px] font-medium text-text-primary">
                                uBlock Origin
                              </div>
                              <div className="text-[11.5px] text-text-muted">
                                {t("profileDrawer.fields.uboEnabledDesc")}
                              </div>
                            </div>
                            <Switch
                              checked={uboEnabled}
                              onCheckedChange={setUboEnabled}
                              disabled={submitting}
                            />
                          </div>
                        )}

                        {extensions.length === 0 ? (
                          <p className="px-1 py-2 text-[12px] text-text-muted">
                            {isChromium
                              ? t("profileDrawer.fields.extensionsEmptyChromium")
                              : t("profileDrawer.extensionsEmpty")}
                          </p>
                        ) : (
                          <div className="rounded-[var(--radius-lg)] bg-[var(--tint-subtle)] px-3.5">
                            {extensions.map((ext) => {
                              const checked = selectedExtensionIds.includes(ext.id);
                              return (
                                <label
                                  key={ext.id}
                                  className="flex cursor-pointer items-center justify-between gap-3 py-2 text-[12px]"
                                >
                                  <span className="min-w-0 truncate text-text-primary">
                                    {ext.name}
                                    {ext.version && (
                                      <span className="ml-1.5 font-mono text-[10.5px] text-text-muted">
                                        v{ext.version}
                                      </span>
                                    )}
                                  </span>
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => handleToggleExtension(ext.id)}
                                    style={{ accentColor: "var(--cta-primary-bg)" }}
                                    className="h-3.5 w-3.5 cursor-pointer rounded"
                                  />
                                </label>
                              );
                            })}
                          </div>
                        )}
                      </TabsContent>
                    </Tabs>
                  </m.div>
                )}

                {errorMsg && (
                  <p
                    role="alert"
                    className="rounded-[var(--radius-md)] bg-status-danger-bg px-3.5 py-2.5 text-[12px] text-status-danger"
                  >
                    {errorMsg}
                  </p>
                )}
              </div>
            </QuickCreateBody>

            {/* Pinned Footer (ALWAYS visible — zero button reflow during batch creation!) */}
            <DialogFooter
              data-testid="quick-create-footer"
              className="shrink-0 justify-between px-5 py-3.5"
            >
              <div className="relative flex min-w-0 flex-1 items-center">
                <button
                  type="button"
                  data-testid="quick-create-advanced-toggle"
                  aria-expanded={advancedOpen}
                  disabled={submitting}
                  onClick={() => setAdvancedOpen((prev) => !prev)}
                  className={cn(
                    "cfm-press inline-flex h-(--control-toolbar) items-center gap-1.5 rounded-full",
                    "bg-[var(--tint-subtle)] px-3 text-[12px] font-medium",
                    "text-text-secondary transition-colors",
                    "hover:bg-[var(--tint-hover)] hover:text-text-primary",
                    "disabled:opacity-45",
                    batchProgress && "invisible"
                  )}
                >
                  <ChevronRight
                    className={cn(
                      "h-3.5 w-3.5 shrink-0 transition-transform duration-150",
                      advancedOpen && "rotate-90"
                    )}
                  />
                  <span className="truncate">
                    {advancedOpen
                      ? t("quickCreate.hideAdvanced")
                      : t("quickCreate.advancedOptions")}
                  </span>
                </button>

                {batchProgress && (
                  <div
                    role="status"
                    data-testid="quick-create-batch-progress"
                    className="pointer-events-none absolute inset-0 flex items-center gap-2 text-[11.5px] tabular-nums text-text-secondary"
                  >
                    <span className="h-1.5 w-16 overflow-hidden rounded-full bg-[var(--tint-active)]">
                      <span
                        className="block h-full rounded-full bg-cta-primary-bg transition-[width] duration-150"
                        style={{ width: `${Math.round(progressRatio * 100)}%` }}
                      />
                    </span>
                    <span>
                      {batchProgress.done} / {batchProgress.total}
                    </span>
                  </div>
                )}
              </div>

              {/* Equal tracks keep the count and submit pills aligned as the label changes. */}
              <div className="grid h-(--control-toolbar) shrink-0 grid-cols-[auto_1fr_1fr] items-center gap-2">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-full rounded-full"
                  disabled={submitting}
                  onClick={() => requestLeave("close")}
                >
                  {t("common.cancel")}
                </Button>

                {/* Typeable Numeric Batch Stepper (- [1] +) */}
                <div
                  role="group"
                  aria-label={t("quickCreate.batchCountLabel")}
                  className="inline-flex h-full min-w-[100px] items-center rounded-full bg-[var(--tint-subtle)] has-[input:focus]:inset-ring-2 has-[input:focus]:inset-ring-accent/60"
                >
                  <button
                    type="button"
                    aria-label={t("quickCreate.batchDecrease")}
                    disabled={submitting || batchCount <= 1}
                    onClick={(e) =>
                      updateBatchCount(batchCount - 1, e.currentTarget)
                    }
                    className={STEPPER_BUTTON_CLASS}
                  >
                    <Minus className="size-[14px]" />
                  </button>
                  <input
                    ref={stepperInputRef}
                    type="text"
                    inputMode="numeric"
                    aria-label={t("quickCreate.batchCountLabel")}
                    data-testid="quick-create-batch-count"
                    disabled={submitting}
                    value={batchDraft}
                    onChange={(e) => {
                      const digits = e.target.value.replace(/\D/g, "");
                      if (!digits) {
                        setBatchDraft("");
                        return;
                      }
                      const parsed = Number.parseInt(digits, 10);
                      const clamped = Math.max(1, Math.min(MAX_BATCH, parsed));
                      setBatchCount(clamped);
                      setBatchDraft(String(clamped));
                    }}
                    onBlur={() => {
                      if (!batchDraft) setBatchDraft(String(batchCount));
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "ArrowUp") {
                        e.preventDefault();
                        updateBatchCount(batchCount + 1);
                      } else if (e.key === "ArrowDown") {
                        e.preventDefault();
                        updateBatchCount(batchCount - 1);
                      }
                    }}
                    className="h-full w-[28px] grow bg-transparent text-center font-mono text-[12px] font-medium tabular-nums text-text-primary focus:outline-none"
                  />
                  <button
                    type="button"
                    aria-label={t("quickCreate.batchIncrease")}
                    disabled={submitting || batchCount >= MAX_BATCH}
                    onClick={(e) =>
                      updateBatchCount(batchCount + 1, e.currentTarget)
                    }
                    className={STEPPER_BUTTON_CLASS}
                  >
                    <Plus className="size-[14px]" />
                  </button>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  data-testid="quick-create-submit"
                  className="h-full rounded-full px-3"
                  disabled={!name.trim() || submitting}
                  loading={submitting}
                >
                  {submitting
                    ? t("quickCreate.creating")
                    : batchCount > 1
                      ? t("quickCreate.createMany", { count: batchCount })
                      : t("common.create")}
                </Button>
              </div>
            </DialogFooter>
          </form>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={open && leaveTarget !== null}
        onOpenChange={(next) => { if (!next) setLeaveTarget(null); }}
        title={t("quickCreate.leaveTitle")}
        description={t(leaveTarget === "kernels" ? "quickCreate.leaveForKernels" : "quickCreate.leaveDesc")}
        cancelLabel={t("profileDrawer.keepEditing")}
        confirmLabel={t(leaveTarget === "kernels" ? "quickCreate.discardAndInstall" : "profileDrawer.discardAndClose")}
        onConfirm={() => { if (leaveTarget) leave(leaveTarget); }}
      />

      {/* Inline "+ New Proxy" Sub-Modal (auto-selects saved proxy!) */}
      <ProxyFormModal
        open={proxyFormOpen}
        onOpenChange={setProxyFormOpen}
        onSaved={(savedProxy) => {
          setProxyId(savedProxy.id);
          setProxyFormOpen(false);
        }}
      />
    </>
  );
}
