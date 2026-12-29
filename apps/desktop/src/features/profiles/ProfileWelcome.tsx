import type { ReactNode } from "react";
import { Bookmark, Download, FolderPlus, Image, Sparkle } from "lucide-react";
import { useTranslation } from "react-i18next";
import mark from "@/assets/onigiri-mark-layered-light.svg";
import darkMark from "@/assets/onigiri-mark-layered-dark.svg";
import { Button } from "@/components/ui";
import "./ProfileWelcome.css";

interface ProfileWelcomeProps {
  fullPage: boolean;
  actions: ReactNode;
  onSetupKernel?: () => void;
  onAddGroup?: () => void;
}

export function ProfileWelcome({
  fullPage,
  actions,
  onSetupKernel,
  onAddGroup,
}: ProfileWelcomeProps) {
  const { t } = useTranslation();
  const Heading = fullPage ? "h1" : "h2";

  return (
    <div className="flex flex-1 flex-col items-center justify-center px-4 py-5 text-center">
      <div aria-hidden="true" className="profile-welcome-art">
        <div className="profile-window profile-window-left"><Image /></div>
        <div className="profile-window profile-window-right"><Bookmark /></div>
        <div className="profile-window profile-window-front">
          <img src={mark} alt="" className="w-[62px] dark:hidden" />
          <img src={darkMark} alt="" className="hidden w-[62px] dark:block" />
        </div>
        <Sparkle className="absolute top-1 right-12 size-5 fill-current" />
        <Sparkle className="absolute bottom-8 left-1 size-3 fill-current" />
      </div>
      <Heading className="text-[22px] font-semibold leading-snug tracking-[-0.025em] text-text-primary">
        {t("profiles.emptyTitle")}
      </Heading>
      <p className="mt-2 max-w-[390px] text-balance text-[13px] leading-[1.6] text-text-secondary">
        {t(onSetupKernel ? "profiles.emptyNoKernel" : "profiles.emptyDesc")}
      </p>
      <div className="mt-6">{actions}</div>
      {(onSetupKernel || onAddGroup) && (
        <div className="mt-3 flex flex-wrap justify-center gap-1">
          {onSetupKernel && (
            <Button variant="ghost" size="sm" onClick={onSetupKernel}>
              <Download aria-hidden="true" className="size-4" />
              {t("profiles.setupKernel")}
            </Button>
          )}
          {onAddGroup && (
            <Button variant="ghost" size="sm" data-testid="profiles-add-group-btn" onClick={onAddGroup}>
              <FolderPlus aria-hidden="true" className="size-4" />
              {t("nav.newGroup")}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}
