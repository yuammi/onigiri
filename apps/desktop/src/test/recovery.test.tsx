import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { RecoveryButton } from "@/features/recovery/RecoveryButton";
import { RecoveryCenter } from "@/features/recovery/RecoveryCenter";
import { changeAppLanguage } from "@/i18n";
import { api, CfmAppError } from "@/lib/api";
import { registerBeforeAppExit } from "@/lib/beforeAppExit";
import { createAppQueryClient } from "@/lib/queryClient";

const backup = {
  file_name: "manager-20261210-130600.db",
  rel_path: "db/backups/manager-20261210-130600.db",
  size_bytes: 1024,
  created_at: 1796907960000,
};
const counts = { version: 4, profiles: 3, groups: 2, proxies: 1 };
const catalog = {
  rolling: [backup],
  safety: [{ ...backup, file_name: "previous", rel_path: "db/recovery/previous/manager.db" }],
  safety_dir: "db/recovery",
};
const mount = (ui = <RecoveryCenter startupFailed />) =>
  render(<QueryClientProvider client={createAppQueryClient()}>{ui}</QueryClientProvider>);
const confirm = () => screen.getByRole("button", { name: "确认恢复" });
const check = () => screen.getByRole("checkbox");

describe("standalone database recovery", () => {
  beforeEach(async () => {
    await changeAppLanguage("zh-CN");
    vi.spyOn(api, "recoveryCatalog").mockResolvedValue(catalog);
    vi.spyOn(api, "recoveryPreview").mockImplementation(async (name) => ({
      current: { ...counts, profiles: 5 }, backup: counts, token: "digest-" + name,
    }));
    vi.spyOn(api, "recoveryRestore").mockResolvedValue("db/recovery/new");
    vi.spyOn(api, "recoveryReopen").mockResolvedValue(undefined);
  });
  afterEach(() => { vi.restoreAllMocks(); });

  it("never starts normal services and requires fresh confirmation after changing selection", async () => {
    const bootstrap = vi.spyOn(api, "getAppBootstrap");
    mount();
    await screen.findByRole("checkbox");
    expect(screen.getByText(/主数据库无法打开/)).toBeInTheDocument();
    expect(bootstrap).not.toHaveBeenCalled();
    expect(confirm()).toBeDisabled();
    fireEvent.click(check());
    expect(confirm()).toBeEnabled();
    fireEvent.mouseDown(screen.getByRole("tab", { name: /安全副本/ }), { button: 0 });
    await waitFor(() => expect(api.recoveryPreview).toHaveBeenCalledWith("previous"));
    await screen.findByRole("checkbox");
    expect(confirm()).toBeDisabled();
    fireEvent.click(check());
    fireEvent.click(confirm());
    await screen.findByText("db/recovery/new");
    expect(api.recoveryRestore).toHaveBeenCalledWith("previous", "digest-previous");
    expect(api.recoveryRestore).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: /启动 Onigiri/ }));
    await waitFor(() => expect(api.recoveryReopen).toHaveBeenCalledTimes(1));
  });

  it("hides restore on invalid backups and can preview with an unreadable current DB", async () => {
    vi.mocked(api.recoveryPreview)
      .mockRejectedValueOnce(new CfmAppError("BACKUP_FAILED", { reason: "invalid_backup" }))
      .mockResolvedValueOnce({ current: null, backup: counts, token: "digest" });
    mount();
    expect(await screen.findByRole("alert")).toHaveTextContent("备份损坏");
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    expect(await screen.findByText(/当前数据库缺失/)).toBeInTheDocument();
    expect(confirm()).toBeDisabled();
    expect(api.recoveryRestore).not.toHaveBeenCalled();
  });

  it("rechecks instead of resubmitting a stale confirmation", async () => {
    vi.mocked(api.recoveryRestore).mockRejectedValueOnce(
      new CfmAppError("BACKUP_FAILED", { reason: "preview_changed" })
    );
    mount();
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.click(confirm());
    expect(await screen.findByRole("alert")).toHaveTextContent("预览后文件发生变化");
    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    await screen.findByRole("checkbox");
    expect(confirm()).toBeDisabled();
    expect(api.recoveryPreview).toHaveBeenCalledTimes(2);
    expect(api.recoveryRestore).toHaveBeenCalledTimes(1);
  });

  it("retries after a busy manager exits and handles an empty data root", async () => {
    vi.mocked(api.recoveryCatalog)
      .mockRejectedValueOnce(new CfmAppError("BACKUP_FAILED", { reason: "database_busy" }))
      .mockResolvedValueOnce({ ...catalog, rolling: [], safety: [] });
    mount();
    expect(await screen.findByRole("alert")).toHaveTextContent("数据库仍在使用");
    fireEvent.click(screen.getByRole("button", { name: "重试" }));
    await screen.findByText("暂无可用备份");
    expect(api.recoveryPreview).not.toHaveBeenCalled();
    expect(api.recoveryRestore).not.toHaveBeenCalled();
  });

  it("respects the editor's exit guard when leaving settings", async () => {
    const launch = vi.spyOn(api, "openRecoveryCenter").mockResolvedValue(undefined);
    const remove = registerBeforeAppExit(async () => false);
    try {
      mount(<RecoveryButton />);
      fireEvent.click(screen.getByRole("button", { name: "数据库恢复中心" }));
      expect(await screen.findByText(/onigiri --recovery/)).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "退出并打开恢复中心" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expect(launch).not.toHaveBeenCalled();
    } finally { remove(); }
  });
});
