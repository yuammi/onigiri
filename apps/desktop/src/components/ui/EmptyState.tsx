import * as React from "react";
import emptyExtensionsUrl from "@/assets/empty-extensions.png";
import emptyProfilesUrl from "@/assets/empty-profiles.png";
import emptyProxiesUrl from "@/assets/empty-proxies.png";
import emptyTrashUrl from "@/assets/empty-trash.png";
import { cn } from "@/lib/cn";

export type EmptyIllustrationVariant =
  | "profiles"
  | "proxies"
  | "extensions"
  | "trash";

const EMPTY_ILLUSTRATION_SRC: Record<EmptyIllustrationVariant, string> = {
  profiles: emptyProfilesUrl,
  proxies: emptyProxiesUrl,
  extensions: emptyExtensionsUrl,
  trash: emptyTrashUrl,
};

/**
 * Original Onigiri monochrome ink spot illustrations rendered via CSS
 * alpha masking so strokes automatically adapt to Light and Dark themes with
 * crisp transparency and zero background boxes.
 */
export function EmptyIllustration({
  variant,
  className,
}: {
  variant: EmptyIllustrationVariant;
  className?: string;
}) {
  const src = EMPTY_ILLUSTRATION_SRC[variant];
  const maskUrl = `url("${src}")`;

  return (
    <span
      aria-hidden="true"
      data-illustration={variant}
      className={cn(
        "block h-[88px] w-[144px] bg-text-secondary/85 dark:bg-text-secondary/80",
        className
      )}
      style={{
        maskImage: maskUrl,
        WebkitMaskImage: maskUrl,
        maskRepeat: "no-repeat",
        WebkitMaskRepeat: "no-repeat",
        maskPosition: "center",
        WebkitMaskPosition: "center",
        maskSize: "contain",
        WebkitMaskSize: "contain",
      }}
    />
  );
}

export interface EmptyStateProps {
  icon?: React.ReactNode;
  illustration?: EmptyIllustrationVariant;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

export function EmptyState({
  icon,
  illustration,
  title,
  description,
  action,
  className,
}: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-2 px-6 py-8 text-center",
        className
      )}
    >
      {illustration ? (
        <EmptyIllustration variant={illustration} className="mb-1" />
      ) : (
        icon && (
          <div className="mb-1 flex h-10 w-10 items-center justify-center rounded-[var(--radius-lg)] border border-border-hairline bg-bg-surface-subtle text-text-muted">
            {icon}
          </div>
        )
      )}
      <div className="max-w-full text-balance [overflow-wrap:anywhere] text-[15px] font-semibold tracking-[-0.01em] text-text-primary">
        {title}
      </div>
      {description && (
        <p className="max-w-[min(100%,340px)] [overflow-wrap:anywhere] text-pretty text-[12.5px] leading-[1.6] text-text-secondary">
          {description}
        </p>
      )}
      {action && <div className="mt-2.5 flex flex-wrap items-center justify-center gap-2">{action}</div>}
    </div>
  );
}
