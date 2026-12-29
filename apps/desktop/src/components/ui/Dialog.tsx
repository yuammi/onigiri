import { WorkspaceBoundary } from "./WorkspaceBoundary";
import * as React from "react";
import { X } from "lucide-react";
import { Dialog as RadixDialog } from "radix-ui";
import { cn } from "@/lib/cn";

export const Dialog = RadixDialog.Root;
export const DialogTrigger = RadixDialog.Trigger;
export const DialogPortal = RadixDialog.Portal;
export const DialogClose = RadixDialog.Close;

function computeOriginToward(
  sourceRect: DOMRect | null,
  dialogRect: DOMRect
): string {
  if (
    !sourceRect ||
    (sourceRect.width === 0 && sourceRect.height === 0) ||
    dialogRect.width === 0 ||
    dialogRect.height === 0
  ) {
    return "50% 50%";
  }
  const cx = sourceRect.left + sourceRect.width / 2;
  const cy = sourceRect.top + sourceRect.height / 2;
  const clampedX = Math.min(100, Math.max(0, 100 * (cx - dialogRect.left) / dialogRect.width));
  const clampedY = Math.min(100, Math.max(0, 100 * (cy - dialogRect.top) / dialogRect.height));
  return `${clampedX}% ${clampedY}%`;
}

export const DialogOverlay = React.forwardRef<
  React.ComponentRef<typeof RadixDialog.Overlay>,
  React.ComponentPropsWithoutRef<typeof RadixDialog.Overlay>
>(({ className, ...props }, ref) => (
  <RadixDialog.Overlay
    ref={ref}
    className={cn(
      "cfm-overlay cfm-scrim-blur fixed inset-0 z-50",
      className
    )}
    {...props}
  >
    {/* Keep the 52px Studio window titlebar region draggable even while a modal is open */}
    <div
      data-window-drag-strip="true"
      data-tauri-drag-region
      aria-hidden="true"
      className="absolute inset-x-0 top-0 h-[52px]"
    />
  </RadixDialog.Overlay>
));
DialogOverlay.displayName = "DialogOverlay";

export interface DialogContentProps
  extends React.ComponentPropsWithoutRef<typeof RadixDialog.Content> {
  showCloseButton?: boolean;
  closeLabel?: string;
  /**
   * Anchor the dialog near the top (`10vh`) instead of vertically centered so
   * progressive disclosure sections push downward without shifting the header.
   */
  topAnchored?: boolean;
}

export const DialogContent = React.forwardRef<
  React.ComponentRef<typeof RadixDialog.Content>,
  DialogContentProps
>(
  (
    {
      className,
      children,
      showCloseButton = true,
      closeLabel = "Close",
      topAnchored = false,
      style,
      onPointerDownOutside,
      onCloseAutoFocus,
      ...props
    },
    ref
  ) => {
    // Radix can mount the portal long after DialogContent first renders.
    // The overlay attaches before a child input's native autoFocus runs.
    const opener = React.useRef<HTMLElement | null>(null);
    const rememberOpener = React.useCallback((overlay: HTMLDivElement | null) => {
      if (!overlay) return;
      const source = overlay.ownerDocument.activeElement;
      opener.current = source instanceof HTMLElement && source !== document.body ? source : null;
    }, []);
    const setMergedRef = React.useCallback(
      (node: HTMLDivElement | null) => {
        if (node && !node.style.transformOrigin && opener.current) {
          node.style.transformOrigin = computeOriginToward(
            opener.current.getBoundingClientRect(), node.getBoundingClientRect()
          );
        }
        if (typeof ref === "function") {
          ref(node);
        } else if (ref) {
          (ref as React.MutableRefObject<HTMLDivElement | null>).current = node;
        }
      },
      [ref]
    );

    return (
      <DialogPortal>
        <DialogOverlay ref={rememberOpener} />
        <RadixDialog.Content
          ref={setMergedRef}
          onCloseAutoFocus={(event) => {
            onCloseAutoFocus?.(event);
            if (event.defaultPrevented || !opener.current) return;
            const source = opener.current;
            const target = source.isConnected && !source.matches(":disabled") && source.getClientRects().length
              ? source : document.querySelector<HTMLElement>("main");
            if (target) {
              event.preventDefault();
              target.focus({ preventScroll: true });
            }
          }}
          onPointerDownOutside={(event) => {
            const target = event.target;
            if (
              target instanceof Element &&
              target.closest('[data-window-drag-strip="true"]')
            ) {
              event.preventDefault();
              return;
            }
            onPointerDownOutside?.(event);
          }}
          style={style}
          className={cn(
            // Percentages follow the fixed containing block even when CSS zoom scales the root.
            "cfm-dialog cfm-material fixed left-1/2 z-50 w-[calc(100%-2rem)] max-w-[480px] -translate-x-1/2",
            topAnchored
              ? "top-[max(1.5rem,10vh)] max-h-[calc(100%-max(1.5rem,10vh)-1.5rem)] translate-y-0 overflow-hidden"
              : "top-1/2 max-h-[85%] -translate-y-1/2 overflow-hidden",
            "flex flex-col rounded-[var(--radius-dialog)] border border-border-hairline text-text-primary shadow-popover",
            "focus:outline-none",
            className
          )}
          {...props}
        >
          <WorkspaceBoundary.Provider value={undefined}>{children}</WorkspaceBoundary.Provider>
          {showCloseButton && (
            <RadixDialog.Close
              aria-label={closeLabel}
              className="cfm-press absolute right-3.5 top-3.5 inline-flex size-(--control-xs) items-center justify-center rounded-full bg-[var(--tint-subtle)] text-text-muted transition-colors hover:bg-[var(--tint-hover)] hover:text-text-primary"
            >
              <X className="h-3.5 w-3.5" />
            </RadixDialog.Close>
          )}
        </RadixDialog.Content>
      </DialogPortal>
    );
  }
);
DialogContent.displayName = "DialogContent";

export function DialogHeader({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "flex shrink-0 flex-col gap-1.5 px-5 pt-5 pb-2 pr-12",
        className
      )}
      {...props}
    />
  );
}

export const DialogTitle = React.forwardRef<
  React.ComponentRef<typeof RadixDialog.Title>,
  React.ComponentPropsWithoutRef<typeof RadixDialog.Title>
>(({ className, ...props }, ref) => (
  <RadixDialog.Title
    ref={ref}
    className={cn(
      "text-[14.5px] font-semibold leading-5 tracking-[-0.01em] text-text-primary",
      className
    )}
    {...props}
  />
));
DialogTitle.displayName = "DialogTitle";

export const DialogDescription = React.forwardRef<
  React.ComponentRef<typeof RadixDialog.Description>,
  React.ComponentPropsWithoutRef<typeof RadixDialog.Description>
>(({ className, ...props }, ref) => (
  <RadixDialog.Description
    ref={ref}
    className={cn("text-[12px] leading-[1.6] text-text-secondary", className)}
    {...props}
  />
));
DialogDescription.displayName = "DialogDescription";

export function DialogBody({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("min-h-0 flex-1 overflow-y-auto px-5 py-2.5", className)}
      {...props}
    />
  );
}

export function DialogFooter({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      data-dialog-footer=""
      className={cn(
        "flex shrink-0 items-center justify-end gap-2 px-5 pt-3 pb-5",
        className
      )}
      {...props}
    />
  );
}
