import { useProfilePosition } from "./useProfilePosition";
import { useId, type ReactNode } from "react";
import {
  BriefcaseBusiness, Folder, House, LayoutGrid, ListFilter,
  PanelLeftClose, PanelLeftOpen, Pencil, Plus, Trash2,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuLabel, ContextMenuTrigger,
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger, SimpleTooltip,
} from "@/components/ui";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import type { GroupWithCount } from "@/lib/bindings";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore } from "@/stores/uiStore";
import "./ProfilesView.css";

interface ProfileGroupsProps {
  groups: GroupWithCount[];
  total: number;
  onCreate: () => void;
  onRename: (id: string, name: string, color: string | null) => void;
  onDelete: (target: { id: string; name: string }) => void;
}

function groupIcon(name: string) {
  if (/^(工作|work)$/i.test(name)) return BriefcaseBusiness;
  if (/^(个人|personal)$/i.test(name)) return House;
  return Folder;
}

interface ProfileWorkspaceProps extends ProfileGroupsProps {
  showGroups: boolean;
  view: string;
  ready: boolean;
  children: ReactNode;
}

export function ProfileWorkspace({ showGroups, view, ready, children, ...groupProps }: ProfileWorkspaceProps) {
  const scrollFadeRef = useScrollFade<HTMLDivElement>();
  useProfilePosition(scrollFadeRef, view, ready);
  return (
    <div className="glaze-workspace">
      {showGroups && <ProfileGroups {...groupProps} />}
      <div ref={scrollFadeRef} tabIndex={-1} className="glaze-scroll cfm-scroll-fade">
        {children}
      </div>
    </div>
  );
}

function ProfileGroups({ groups, total, onCreate, onRename, onDelete }: ProfileGroupsProps) {
  const { t } = useTranslation();
  const expanded = useUiStore((s) => s.sidebarExpanded);
  const toggle = useUiStore((s) => s.toggleSidebarExpanded);
  const selected = useUiStore((s) => s.selectedGroupId);
  const select = useUiStore((s) => s.setSelectedGroupId);
  const pill = useSelectionPill("group");
  const listId = useId();
  const label = t(expanded ? "nav.collapseSidebar" : "nav.expandSidebar");
  const Fold = expanded ? PanelLeftClose : PanelLeftOpen;

  const addGroup = (
    <SimpleTooltip content={t("nav.newGroup")} side="right">
      <button
        type="button"
        className="glaze-add-group"
        data-testid="profiles-add-group-btn"
        aria-label={t("nav.newGroup")}
        onClick={onCreate}
      >
        <Plus size={17} />
      </button>
    </SimpleTooltip>
  );

  function item(id: string | null, name: string, count: number, color?: string | null) {
    const Icon = id === null ? LayoutGrid : groupIcon(name);
    return (
      <SimpleTooltip content={`${name} · ${count}`} side="right">
        <button
          type="button"
          className="glaze-group"
          data-testid={`group-tab-${id ?? "all"}`}
          aria-label={`${name} (${count})`}
          aria-pressed={selected === id}
          onClick={() => select(id)}
        >
          {selected === id && pill}
          <Icon aria-hidden="true" size={16} style={{ color: color || undefined }} />
          <span className="glaze-group-label">{name}</span>
          <span className="glaze-group-count tabular-nums">{count}</span>
        </button>
      </SimpleTooltip>
    );
  }

  return (
    <nav className="glaze-groups" aria-label={t("nav.groups")} data-expanded={expanded}>
      <div className="glaze-group-heading">
        <SimpleTooltip content={label} side="right">
          <button
            type="button"
            data-testid="profiles-group-toggle"
            aria-label={label}
            aria-expanded={expanded}
            aria-controls={listId}
            onClick={toggle}
          >
            <Fold size={16} />
          </button>
        </SimpleTooltip>
        <strong>{t("nav.groups")}</strong>
        {expanded && addGroup}
      </div>
      <div id={listId} data-testid="profiles-group-tabs" className="glaze-group-list">
        {item(null, t("nav.allProfiles"), total)}
        {groups.map(({ group, profile_count }) => (
          <ContextMenu key={group.id}>
            <ContextMenuTrigger asChild>
              <div>{item(group.id, group.name, profile_count, group.color)}</div>
            </ContextMenuTrigger>
            <ContextMenuContent>
              <ContextMenuLabel>{group.name}</ContextMenuLabel>
              <ContextMenuItem onSelect={() => onRename(group.id, group.name, group.color ?? null)}>
                <Pencil />{t("profiles.actions.rename")}
              </ContextMenuItem>
              <ContextMenuItem danger onSelect={() => onDelete({ id: group.id, name: group.name })}>
                <Trash2 />{t("nav.deleteGroup")}
              </ContextMenuItem>
            </ContextMenuContent>
          </ContextMenu>
        ))}
      </div>
      {groups.length > 1 && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="glaze-group-menu"
              data-testid="profiles-group-menu"
              aria-label={t("nav.groups")}
            >
              <ListFilter size={16} />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="[--menu-max-height:280px]">
            <DropdownMenuItem onSelect={() => select(null)}>{t("nav.allProfiles")} ({total})</DropdownMenuItem>
            {groups.map(({ group, profile_count }) => (
              <DropdownMenuItem key={group.id} onSelect={() => select(group.id)}>
                <span className="truncate">{group.name}</span>
                <span className="ml-auto tabular-nums">{profile_count}</span>
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
      {!expanded && addGroup}
    </nav>
  );
}
