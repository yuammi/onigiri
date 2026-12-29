import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { useSelectionPill } from "@/components/ui/SelectionPill";
import * as React from "react";
import { StableLabel } from "@/components/ui/StableLabel";
import { useQuery } from "@tanstack/react-query";
import {
  Bot,
  Cpu,
  Database,
  Globe,
  Shield,
  SlidersHorizontal,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge, Button, EmptyState, SearchField } from "@/components/ui";
import { api, type AppBootstrap } from "@/lib/api";
import { cn } from "@/lib/cn";
import { queryKeys } from "@/lib/queryKeys";
import { useScrollFade } from "@/lib/useScrollFade";
import { useUiStore, type SettingsSection } from "@/stores/uiStore";
import { AgentsSettingsSection } from "./AgentsSettingsSection";
import { BackupsSettingsSection } from "./BackupsSettingsSection";
import { GeneralSettingsSection } from "./GeneralSettingsSection";
import { KernelsSettingsSection } from "./KernelsSettingsSection";
import { NetworkGeoIpSection } from "./NetworkGeoIpSection";
import { VaultSecuritySection } from "./VaultSecuritySection";

export interface SettingsViewProps {
  bootstrap: AppBootstrap;
}

const SECTION_META: ReadonlyArray<{
  id: SettingsSection;
  labelKey: `settings.sections.${SettingsSection}`;
  icon: React.ComponentType<{ className?: string }>;
  keywords: string;
}> = [
  {
    id: "general",
    labelKey: "settings.sections.general",
    icon: SlidersHorizontal,
    keywords:
      "general appearance theme palette preset light dark system tokyo night catppuccin nord rose pine gruvbox github paper void avatar icon emoji onigiri squircle circle orb monogram dpi scale zoom language english chinese browser window size launch quarter screen custom geometry width height remember position firefox extension auto update manual 常规 外观 主题 配色 预设 浅色 深色 跟随系统 头像 图标 饭团 圆角方形 柔角方 圆形 圆珠 瓷珠 首字母 系统图标 缩放 比例 大小 清晰度 语言 中文 英文 浏览器 窗口 尺寸 启动 四分之一 1/4 硬件预设 自定义 宽高 记住 位置 扩展 自动更新 数据目录 便携 协议 社区许可 license",
  },
  {
    id: "kernels",
    labelKey: "settings.sections.kernels",
    icon: Cpu,
    keywords:
      "kernel camoucat camoufox firefox chromium apostate aliasmode byo custom binary dialect ovobrowser version download mirror proxy ubo zip tar zst offline gpl 内核 版本 下载 镜像 离线 代理 自定义 本地 方言",
  },
  {
    id: "network",
    labelKey: "settings.sections.network",
    icon: Globe,
    keywords:
      "network strict proxy geoip mmdb maxmind location timezone 网络 严格代理 地理位置 离线库",
  },
  {
    id: "agents",
    labelKey: "settings.sections.agents",
    icon: Bot,
    keywords:
      "agent ai mcp api key bearer local loopback firewall egress domain allowlist ssrf blind vault autofill totp takeover hitl audit log kill switch claude cursor codex adspower 智能体 代理 接口 密钥 防火墙 白名单 盲填 审计 急停 接管",
  },
  {
    id: "vault",
    labelKey: "settings.sections.vault",
    icon: Shield,
    keywords:
      "vault security master password lock idle timeout keyring portable 保险库 安全 主密码 锁定 空闲 密钥 便携",
  },
  {
    id: "backups",
    labelKey: "settings.sections.backups",
    icon: Database,
    keywords:
      "database backup sqlite snapshot restore history storage disk usage cache breakdown footprint 数据库 备份 快照 历史 存储 磁盘 占用 缓存 分布",
  },
];

export function SettingsView({ bootstrap }: SettingsViewProps) {
  const { t } = useTranslation();
  const searchRef = React.useRef<HTMLInputElement>(null);
  const navPill = useSelectionPill("nav");

  const activeSettingsSection = useUiStore((s) => s.activeSettingsSection);
  const openSettingsSection = useUiStore((s) => s.openSettingsSection);
  const [searchQuery, setSearchQuery] = React.useState("");
  const scrollFadeRef = useScrollFade<HTMLDivElement>();

  const settingsQuery = useQuery({
    queryKey: queryKeys.settings,
    queryFn: () => api.getSettings(),
    placeholderData: bootstrap.settings,
  });

  const vaultStatusQuery = useQuery({
    queryKey: queryKeys.vaultStatus,
    queryFn: () => api.getVaultStatus(),
    placeholderData: bootstrap.vault_status,
  });

  const settings = settingsQuery.data ?? bootstrap.settings;
  const vaultStatus = vaultStatusQuery.data ?? bootstrap.vault_status;

  const trimmedQuery = searchQuery.trim().toLowerCase();

  const visibleSections = React.useMemo<SettingsSection[]>(() => {
    if (!trimmedQuery) {
      return [activeSettingsSection];
    }
    return SECTION_META.filter(({ labelKey, keywords }) => {
      const label = t(labelKey).toLowerCase();
      return label.includes(trimmedQuery) || keywords.includes(trimmedQuery);
    }).map((item) => item.id);
  }, [activeSettingsSection, t, trimmedQuery]);

  const renderSectionPanel = (id: SettingsSection) => {
    const meta = SECTION_META.find((item) => item.id === id);
    if (!meta) return null;
    const Icon = meta.icon;
    const showVisibleHeader = Boolean(trimmedQuery);

    return (
      <section
        key={id}
        id={`settings-section-${id}`}
        data-testid={`settings-section-${id}`}
        data-active={activeSettingsSection === id ? "true" : undefined}
        className="cfm-settings-card overflow-hidden"
      >
        {showVisibleHeader ? (
          <div className="flex items-center justify-between gap-2 px-4 pt-4 pb-1">
            <div className="flex items-center gap-1.5">
              <Icon className="h-3.5 w-3.5 shrink-0 text-text-muted" />
              <h2 className="text-[12px] font-semibold text-text-primary">
                {t(meta.labelKey)}
              </h2>
            </div>
            {id === "kernels" && (
              <div className="flex items-center gap-1.5">
                {bootstrap.active_kernel && (
                  <Badge variant="ok" className="tabular-nums">
                    {bootstrap.active_kernel.version}
                  </Badge>
                )}
                {bootstrap.active_chromium_kernel && (
                  <Badge variant="accent" className="tabular-nums">
                    {bootstrap.active_chromium_kernel.version}
                  </Badge>
                )}
              </div>
            )}
          </div>
        ) : (
          <h2 className="sr-only">{t(meta.labelKey)}</h2>
        )}

        {id === "general" && (
          <GeneralSettingsSection
            bootstrap={bootstrap}
            settings={settings}
            vaultStatus={vaultStatus}
          />
        )}
        {id === "kernels" && (
          <KernelsSettingsSection
            settings={settings}
            brand={bootstrap.brand}
          />
        )}
        {id === "network" && (
          <NetworkGeoIpSection bootstrap={bootstrap} settings={settings} />
        )}
        {id === "agents" && <AgentsSettingsSection settings={settings} />}
        {id === "vault" && (
          <VaultSecuritySection vaultStatus={vaultStatus} settings={settings} />
        )}
        {id === "backups" && <BackupsSettingsSection dataRoot={bootstrap.data_root} />}
      </section>
    );
  };

  return (
    <div
      data-testid="settings-view"
      className="flex min-h-0 flex-1 flex-col overflow-hidden bg-bg-canvas"
    >
      {/* Unified Studio Scrollable Canvas (matches Profiles / Proxies / Extensions / Trash) */}
      <div
        ref={scrollFadeRef}
        className="cfm-scroll-fade flex min-h-0 flex-1 flex-col overflow-auto bg-bg-canvas"
      >
        <PageBody narrow>
          <PageHeader title={t("settings.title")}>
            <SearchField
              className="w-[200px] max-w-full sm:w-[240px]"
              inputRef={searchRef}
              data-testid="settings-search-input"
              data-global-search="settings"
              value={searchQuery}
              onChange={setSearchQuery}
              placeholder={t("settings.searchPlaceholder")}
              aria-label={t("settings.searchPlaceholder")}
            />
          </PageHeader>

          {/* Keep all six sections visible even with longer translations. */}
          <div className="mb-5 flex min-w-0 max-w-full items-center [container-type:inline-size]">
            <nav
              aria-label={t("settings.title")}
              className="cfm-settings-nav inline-flex max-w-full items-center cfm-segments"
            >
              {SECTION_META.map(({ id, labelKey }) => {
                const isActive = !trimmedQuery && activeSettingsSection === id;
                const showVaultDot =
                  id === "vault" && vaultStatus.portable_unprotected;
                return (
                  <button
                    key={id}
                    type="button"
                    data-testid={`settings-nav-${id}`}
                    aria-current={isActive ? "true" : undefined}
                    onClick={() => {
                      setSearchQuery("");
                      openSettingsSection(id);
                    }}
                    className={cn(
                      "relative inline-flex h-(--control-sm) shrink-0 items-center gap-1.5 rounded-full px-[9px] text-[11.5px] leading-none whitespace-nowrap transition-colors duration-120 lg:px-[12px] lg:text-[12px]",
                      isActive
                        ? "font-semibold text-text-primary"
                        : "font-medium text-text-secondary hover:text-text-primary"
                    )}
                  >
                    {isActive && navPill}
                    <StableLabel>{t(labelKey)}</StableLabel>
                    {showVaultDot && (
                      <span
                        aria-hidden="true"
                        className="relative z-10 h-1.5 w-1.5 rounded-full bg-status-warn"
                      />
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Clean Single-Category Content Column (or Filtered Search Matches) */}
          <div
            key={trimmedQuery ? "__search__" : activeSettingsSection}
            className="cfm-view-enter w-full space-y-4"
          >
            {visibleSections.length === 0 ? (
              <div className="cfm-settings-card" role="status">
                <EmptyState
                  title={t("settings.noMatches")}
                  description={t("settings.noSearchResults", { query: searchQuery.trim() })}
                  action={
                    <Button size="sm" onClick={() => {
                      setSearchQuery("");
                      searchRef.current?.focus();
                    }}>
                      {t("settings.clearSearch")}
                    </Button>
                  }
                />
              </div>
            ) : (
              visibleSections.map((id) => renderSectionPanel(id))
            )}
          </div>
        </PageBody>
      </div>
    </div>
  );
}
