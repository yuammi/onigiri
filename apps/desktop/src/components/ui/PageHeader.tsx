import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface PageHeaderProps {
  title: string;
  summary?: ReactNode;
  icon?: ReactNode;
  children?: ReactNode;
  hidden?: boolean;
}

/** Title + optional metrics stay together. Actions can wrap below them at high zoom. */
export function PageHeader({ title, summary, icon, children, hidden }: PageHeaderProps) {
  return (
    <header
      data-page-header=""
      hidden={hidden}
      className="flex min-w-0 flex-wrap items-center gap-3 pb-4 short:pb-3"
    >
      <div className="mr-auto flex min-w-0 items-center gap-2.5">
        {icon}
        <div className="min-w-0 space-y-1">
          <h1 className="text-[length:var(--type-page)] font-semibold leading-tight tracking-[-0.025em] text-text-primary">
            {title}
          </h1>
          {summary && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] leading-[1.6] tabular-nums text-text-secondary">
              {summary}
            </div>
          )}
        </div>
      </div>
      {children}
    </header>
  );
}

interface PageBodyProps {
  children: ReactNode;
  narrow?: boolean;
  className?: string;
}

export function PageBody({ children, narrow = false, className }: PageBodyProps) {
  return (
    <div className={cn(
      "mx-auto flex w-full min-w-0 flex-1 flex-col px-(--page-gutter) pt-5 pb-4 short:py-3",
      narrow ? "max-w-[980px]" : "max-w-[1280px]",
      className
    )}>
      {children}
    </div>
  );
}
