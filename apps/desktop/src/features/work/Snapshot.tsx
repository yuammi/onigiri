import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ArchiveRestore, FolderLock } from "lucide-react";
import { Button, Input } from "@/components/ui";
import { pickDirectory, pickOpenFile, pickSaveFile } from "@/lib/platform";
import { useWork } from "./context";

export function Snapshot() {
  const { t } = useTranslation();
  const work = useWork()!;
  const [restore, setRestore] = useState(false);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [path, setPath] = useState("");
  const [parent, setParent] = useState("");
  const [error, setError] = useState(false);
  const choose = async (directory = false) => {
    const filters = [{ name: "Onigiri", extensions: ["onb"] }];
    try {
      const file = directory
        ? await pickDirectory()
        : restore
          ? await pickOpenFile({ filters })
          : await pickSaveFile({
              filters,
              defaultPath:
                "Onigiri-" + new Date().toISOString().slice(0, 10) + ".onb",
            });
      if (file) (directory ? setParent : setPath)(file);
      setError(false);
    } catch {
      setError(true);
    }
  };
  const Icon = restore ? ArchiveRestore : FolderLock;
  return (
    <div className="work-stack">
      <div className="work-row">
        {[false, true].map((mode) => (
          <Button
            key={String(mode)}
            className="grow"
            aria-pressed={restore === mode}
            variant={restore === mode ? "secondary" : "ghost"}
            onClick={() => {
              setPath("");
              setPassword("");
              setConfirm("");
              setError(false);
              setRestore(mode);
            }}
          >
            {t(mode ? "work.restore" : "work.backup")}
          </Button>
        ))}
      </div>
      <div className="work-intro">
        <Icon size={26} />
        <h3>{t(restore ? "work.newCopy" : "work.protected")}</h3>
        <p>{t(restore ? "work.noOverwrite" : "work.included")}</p>
      </div>
      <label>
        {t("work.archive")}
        <button className="work-path" onClick={() => void choose()}>
          {path || t("work.browse")}
        </button>
      </label>
      {restore && (
        <label>
          {t("work.parent")}
          <button className="work-path" onClick={() => void choose(true)}>
            {parent || t("work.chooseFolder")}
          </button>
        </label>
      )}
      {error && <p role="alert">{t("work.read_file")}</p>}
      <div className={restore ? undefined : "work-grid"}>
        <label>
          {t("work.secret")}
          <Input
            autoComplete="off"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={t("work.password")}
          />
        </label>
        {!restore && (
          <label>
            {t("work.confirmSecret")}
            <Input
              autoComplete="new-password"
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
            />
          </label>
        )}
      </div>
      {confirm && confirm !== password && (
        <p role="alert">{t("work.mismatch")}</p>
      )}
      <p>{t(restore ? "work.restoreWarning" : "work.keepPassword")}</p>
      <Button
        variant="primary"
        disabled={
          !path ||
          Array.from(password).length < 10 ||
          (restore ? !parent : password !== confirm)
        }
        onClick={() => {
          work.submit(
            [
              restore
                ? { kind: "restore", path, parent, password }
                : { kind: "backup", path, password },
            ],
            [restore ? parent : path],
          );
          setPassword("");
          setConfirm("");
          setPath("");
        }}
      >
        {t(restore ? "work.startRestore" : "work.startBackup")}
      </Button>
    </div>
  );
}
