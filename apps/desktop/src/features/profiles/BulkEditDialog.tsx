import { useWork } from "@/features/work/context";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Layers } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Textarea,
} from "@/components/ui";
import {
  api,
  type EngineKind,
  type GroupWithCount,
  type KernelRecord,
  type ProfileListItem,
  type ProxyNode,
  type Tag,
  type UpdateProfileRequest,
} from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatAppError } from "@/lib/errors";
import { queryKeys } from "@/lib/queryKeys";
import { useUiStore } from "@/stores/uiStore";

export interface BulkEditDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profiles: readonly ProfileListItem[];
  groups: readonly GroupWithCount[];
  tags: readonly Tag[];
  proxies: readonly ProxyNode[];
  installedKernels?: readonly KernelRecord[];
  activeKernelVersion?: string | null;
  activeChromiumKernelVersion?: string | null;
  onApplied?: () => void;
}

type NotesMode = "replace" | "append";

const SENTINEL_NONE = "__none__";
const SENTINEL_FOLLOW_KERNEL = "__follow__";
const NOTES_MODES: readonly NotesMode[] = ["replace", "append"];

function toggleIdInSet(
  setter: React.Dispatch<React.SetStateAction<Set<string>>>,
  id: string
): void {
  setter((prev) => {
    const next = new Set(prev);
    if (next.has(id)) {
      next.delete(id);
    } else {
      next.add(id);
    }
    return next;
  });
}

function buildProfilePatch(
  profile: ProfileListItem,
  options: {
    editGroup: boolean;
    groupId: string;
    editKernel: boolean;
    kernelVersion: string;
    notesActive: boolean;
    notesMode: NotesMode;
    notesText: string;
    editAddTags: boolean;
    addTagIds: ReadonlySet<string>;
    editRemoveTags: boolean;
    removeTagIds: ReadonlySet<string>;
  }
): UpdateProfileRequest {
  const patch: UpdateProfileRequest = {};

  if (options.editGroup) {
    patch.group_id = options.groupId === SENTINEL_NONE ? null : options.groupId;
  }

  if (options.editKernel) {
    patch.kernel_version =
      options.kernelVersion === SENTINEL_FOLLOW_KERNEL
        ? null
        : options.kernelVersion;
  }

  if (options.notesActive) {
    const existing = profile.notes.trim();
    patch.notes =
      options.notesMode === "append" && existing.length > 0
        ? `${existing}\n${options.notesText}`
        : options.notesText;
  }

  const updatingTags =
    (options.editAddTags && options.addTagIds.size > 0) ||
    (options.editRemoveTags && options.removeTagIds.size > 0);
  if (updatingTags) {
    const nextTags = new Set(profile.tag_ids);
    if (options.editAddTags) {
      for (const id of options.addTagIds) {
        nextTags.add(id);
      }
    }
    if (options.editRemoveTags) {
      for (const id of options.removeTagIds) {
        nextTags.delete(id);
      }
    }
    patch.tag_ids = [...nextTags];
  }

  return patch;
}

export function BulkEditDialog({
  open,
  onOpenChange,
  profiles,
  groups,
  tags,
  proxies,
  installedKernels,
  activeKernelVersion = null,
  activeChromiumKernelVersion = null,
  onApplied,
}: BulkEditDialogProps) {
  const { t } = useTranslation();
  const work = useWork();
  const selectionPill = useSelectionPill();
  const queryClient = useQueryClient();
  const pushToast = useUiStore((s) => s.pushToast);

  const [editGroup, setEditGroup] = React.useState(false);
  const [groupId, setGroupId] = React.useState<string>(SENTINEL_NONE);
  const [editProxy, setEditProxy] = React.useState(false);
  const [proxyId, setProxyId] = React.useState<string>(SENTINEL_NONE);
  const [editKernel, setEditKernel] = React.useState(false);
  const [kernelVersion, setKernelVersion] = React.useState<string>(
    SENTINEL_FOLLOW_KERNEL
  );
  const [editAddTags, setEditAddTags] = React.useState(false);
  const [addTagIds, setAddTagIds] = React.useState<Set<string>>(
    () => new Set()
  );
  const [editRemoveTags, setEditRemoveTags] = React.useState(false);
  const [removeTagIds, setRemoveTagIds] = React.useState<Set<string>>(
    () => new Set()
  );
  const [editNotes, setEditNotes] = React.useState(false);
  const [notesMode, setNotesMode] = React.useState<NotesMode>("replace");
  const [notesText, setNotesText] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setEditGroup(false);
    setGroupId(SENTINEL_NONE);
    setEditProxy(false);
    setProxyId(SENTINEL_NONE);
    setEditKernel(false);
    setKernelVersion(SENTINEL_FOLLOW_KERNEL);
    setEditAddTags(false);
    setAddTagIds(new Set());
    setEditRemoveTags(false);
    setRemoveTagIds(new Set());
    setEditNotes(false);
    setNotesMode("replace");
    setNotesText("");
    setBusy(false);
  }, [open]);

  const sharedEngine = React.useMemo<EngineKind | null>(() => {
    if (profiles.length === 0) return null;
    const engines = new Set<EngineKind>(
      profiles.map((profile) => profile.engine_kind ?? "camoufox")
    );
    return engines.size === 1 ? [...engines][0] : null;
  }, [profiles]);

  const matchingKernels = React.useMemo(() => {
    if (!sharedEngine || !installedKernels) return [];
    return installedKernels.filter(
      (kernel) => (kernel.engine_kind ?? "camoufox") === sharedEngine
    );
  }, [installedKernels, sharedEngine]);

  const activeEngineKernelVersion =
    sharedEngine === "chromium"
      ? activeChromiumKernelVersion
      : sharedEngine === "camoufox"
        ? activeKernelVersion
        : null;

  const kernelActive = editKernel && sharedEngine !== null;
  const notesActive =
    editNotes && (notesMode === "replace" || notesText.trim().length > 0);

  const anyEnabled =
    editGroup ||
    editProxy ||
    kernelActive ||
    (editAddTags && addTagIds.size > 0) ||
    (editRemoveTags && removeTagIds.size > 0) ||
    notesActive;

  const invalidateBulkCaches = () => {
    const keys = [
      queryKeys.profilesAll,
      queryKeys.groups,
      queryKeys.tags,
      queryKeys.proxies,
      queryKeys.proxyUsageAll,
      queryKeys.bootstrap,
    ];
    for (const key of keys) {
      void queryClient.invalidateQueries({ queryKey: key });
    }
  };

  const handleApply = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!anyEnabled || busy || profiles.length === 0) return;

    const patchFor = (profile: ProfileListItem) => buildProfilePatch(profile, {
          editGroup,
          groupId,
          editKernel: kernelActive,
          kernelVersion,
          notesActive,
          notesMode,
          notesText,
          editAddTags,
          addTagIds,
          editRemoveTags,
          removeTagIds,
        });

    if (work) {
      work.submit(profiles.map(profile => ({
        kind: "edit", id: profile.id, revision: profile.revision,
        patch: {...patchFor(profile), ...(editProxy ? { proxy_id: proxyId === SENTINEL_NONE ? null : proxyId } : {})}
      })), profiles.map(p => p.name));
      onOpenChange(false);
      onApplied?.();
      return;
    }
    setBusy(true);
    let succeeded = 0;
    let failed = 0;
    let firstError: unknown = null;
    let anyMutated = false;

    try {
      const targetProxyId = proxyId === SENTINEL_NONE ? null : proxyId;

      for (const profile of profiles) {
        const patch = patchFor(profile);
        try {
          if (Object.keys(patch).length > 0) {
            await api.updateProfile(profile.id, patch);
            anyMutated = true;
          }
          if (editProxy) {
            await api.assignProfileProxy(profile.id, targetProxyId);
            anyMutated = true;
          }
          succeeded += 1;
        } catch (err) {
          if (failed === 0) {
            firstError = err;
          }
          failed += 1;
        }
      }

      if (succeeded > 0 || anyMutated) {
        invalidateBulkCaches();
      }

      if (failed === 0) {
        pushToast({
          message: t("profiles.bulkEdit.appliedToast", { count: succeeded }),
          tone: "success",
        });
        onApplied?.();
        onOpenChange(false);
      } else if (succeeded > 0) {
        pushToast({
          message: t("profiles.bulkEdit.partialToast", {
            succeeded,
            failed,
            error: formatAppError(t, firstError),
          }),
          tone: "warning",
        });
        onApplied?.();
        onOpenChange(false);
      } else {
        pushToast({
          message: formatAppError(t, firstError),
          tone: "danger",
        });
      }
    } finally {
      setBusy(false);
    }
  };

  const tagSections = [
    {
      key: "add" as const,
      enabled: editAddTags,
      setEnabled: setEditAddTags,
      selected: addTagIds,
      setSelected: setAddTagIds,
      label: t("profiles.bulkEdit.addTagsField"),
    },
    {
      key: "remove" as const,
      enabled: editRemoveTags,
      setEnabled: setEditRemoveTags,
      selected: removeTagIds,
      setSelected: setRemoveTagIds,
      label: t("profiles.bulkEdit.removeTagsField"),
    },
  ];

  const sectionCardClass =
    "rounded-[var(--radius-md)] border border-border-hairline bg-bg-surface-subtle/40 p-2.5";
  const checkboxLabelClass =
    "flex cursor-pointer items-center gap-2 text-[12px] font-medium text-text-primary";

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!busy) {
          onOpenChange(nextOpen);
        }
      }}
    >
      <DialogContent
        className="max-w-[500px]"
        closeLabel={t("common.close")}
        data-testid="bulk-edit-dialog"
      >
        <form
          onSubmit={(e) => void handleApply(e)}
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DialogHeader className="shrink-0">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-text-secondary" />
              <DialogTitle>{t("profiles.bulkEdit.title")}</DialogTitle>
            </div>
            <DialogDescription>
              {t("profiles.bulkEdit.description", { count: profiles.length })}
            </DialogDescription>
          </DialogHeader>

          <DialogBody className="min-h-0 space-y-3">
            {/* Group */}
            <div className={cn("space-y-1.5", sectionCardClass)}>
              <label className={checkboxLabelClass}>
                <input
                  type="checkbox"
                  data-testid="bulk-edit-group-toggle"
                  checked={editGroup}
                  onChange={(e) => setEditGroup(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("profiles.bulkEdit.groupField")}</span>
              </label>
              {editGroup && (
                <Select value={groupId} onValueChange={setGroupId}>
                  <SelectTrigger data-testid="bulk-edit-group-select">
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
              )}
            </div>

            {/* Proxy */}
            <div className={cn("space-y-1.5", sectionCardClass)}>
              <label className={checkboxLabelClass}>
                <input
                  type="checkbox"
                  data-testid="bulk-edit-proxy-toggle"
                  checked={editProxy}
                  onChange={(e) => setEditProxy(e.target.checked)}
                  className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                />
                <span>{t("profiles.bulkEdit.proxyField")}</span>
              </label>
              {editProxy && (
                <Select value={proxyId} onValueChange={setProxyId}>
                  <SelectTrigger data-testid="bulk-edit-proxy-select">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={SENTINEL_NONE}>
                      {t("profiles.directProxy")}
                    </SelectItem>
                    {proxies.map((px) => (
                      <SelectItem key={px.id} value={px.id}>
                        {px.name || `${px.host}:${px.port}`}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </div>

            {/* Kernel Version */}
            {profiles.length > 0 && (
              <div className={cn("space-y-1.5", sectionCardClass)}>
                <label
                  className={cn(
                    checkboxLabelClass,
                    sharedEngine === null && "cursor-not-allowed opacity-60"
                  )}
                >
                  <input
                    type="checkbox"
                    data-testid="bulk-edit-kernel-toggle"
                    disabled={sharedEngine === null}
                    checked={kernelActive}
                    onChange={(e) => setEditKernel(e.target.checked)}
                    className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                  />
                  <span>{t("profiles.bulkEdit.kernelField")}</span>
                </label>
                {sharedEngine === null ? (
                  <p
                    data-testid="bulk-edit-kernel-mixed-hint"
                    className="pl-5 text-[11px] leading-[1.6] text-text-muted"
                  >
                    {t("profiles.bulkEdit.kernelMixedHint")}
                  </p>
                ) : (
                  editKernel && (
                    <Select
                      value={kernelVersion}
                      onValueChange={setKernelVersion}
                    >
                      <SelectTrigger
                        data-testid="bulk-edit-kernel-select"
                        className="font-mono text-[11.5px]"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={SENTINEL_FOLLOW_KERNEL}>
                          {activeEngineKernelVersion
                            ? `${t("profileDrawer.fields.followActiveKernel")} (${activeEngineKernelVersion})`
                            : t("profileDrawer.fields.followActiveKernel")}
                        </SelectItem>
                        {matchingKernels.map((kernel) => (
                          <SelectItem
                            key={kernel.version}
                            value={kernel.version}
                          >
                            {kernel.version}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )
                )}
              </div>
            )}

            {/* Add / Remove Tags */}
            {tags.length > 0 && (
              <div className={cn("space-y-2", sectionCardClass)}>
                {tagSections.map((section) => (
                  <div key={section.key} className="space-y-1.5">
                    <label className={checkboxLabelClass}>
                      <input
                        type="checkbox"
                        data-testid={`bulk-edit-${section.key}-tags-toggle`}
                        checked={section.enabled}
                        onChange={(e) => section.setEnabled(e.target.checked)}
                        className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                      />
                      <span>{section.label}</span>
                    </label>
                    {section.enabled && (
                      <div className="flex flex-wrap gap-1.5 pl-5">
                        {tags.map((tg) => {
                          const active = section.selected.has(tg.id);
                          return (
                            <button
                              key={tg.id}
                              type="button"
                              aria-pressed={active}
                              data-testid={`bulk-edit-${section.key}-tag-${tg.id}`}
                              onClick={() =>
                                toggleIdInSet(section.setSelected, tg.id)
                              }
                              className={cn(
                                "rounded-full border px-2 py-0.5 text-[11px] transition-colors",
                                active
                                  ? "border-accent bg-accent-subtle font-medium text-text-primary"
                                  : "border-border-hairline bg-bg-surface text-text-secondary hover:text-text-primary"
                              )}
                            >
                              {tg.name}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {/* Notes */}
            <div className={cn("space-y-1.5", sectionCardClass)}>
              <div className="flex items-center justify-between gap-2">
                <label className={checkboxLabelClass}>
                  <input
                    type="checkbox"
                    data-testid="bulk-edit-notes-toggle"
                    checked={editNotes}
                    onChange={(e) => setEditNotes(e.target.checked)}
                    className="h-3.5 w-3.5 rounded-[var(--radius-sm)] accent-accent"
                  />
                  <span>{t("profiles.bulkEdit.notesField")}</span>
                </label>
                {editNotes && (
                  <div
                    role="radiogroup"
                    aria-label={t("profiles.bulkEdit.notesField")}
                    className="inline-flex rounded-full bg-[var(--tint-hover)] p-0.5 text-[10.5px]"
                  >
                    {NOTES_MODES.map((modeOption) => (
                      <button
                        key={modeOption}
                        type="button"
                        role="radio"
                        aria-checked={notesMode === modeOption}
                        data-testid={`bulk-edit-notes-mode-${modeOption}`}
                        onClick={() => setNotesMode(modeOption)}
                        className={cn(
                          "relative isolate",
                          "rounded-full px-2 py-0.5 transition-colors",
                          notesMode === modeOption
                            ? "font-medium text-text-primary"
                            : "text-text-muted hover:text-text-primary"
                        )}
                      >
                        {notesMode === modeOption && selectionPill}
                        {t(`profiles.bulkEdit.notesMode.${modeOption}`)}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              {editNotes && (
                <Textarea
                  rows={2}
                  data-testid="bulk-edit-notes-input"
                  value={notesText}
                  onChange={(e) => setNotesText(e.target.value)}
                  placeholder={t("profiles.bulkEdit.notesPlaceholder")}
                />
              )}
            </div>
          </DialogBody>

          <DialogFooter className="shrink-0">
            <Button
              variant="secondary"
              size="sm"
              disabled={busy}
              onClick={() => onOpenChange(false)}
            >
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              data-testid="bulk-edit-submit-btn"
              disabled={!anyEnabled || profiles.length === 0}
              loading={busy}
            >
              {t("profiles.bulkEdit.applyBtn", { count: profiles.length })}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
