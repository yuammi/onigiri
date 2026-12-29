/** Size to the selected weight, or to a sample value for a changing count. */
export function StableLabel({
  children,
  reserve,
}: {
  children: string;
  reserve?: string;
}) {
  return (
    <span className="relative z-10 inline-grid">
      <span key={reserve ? children : undefined} className={reserve ? "cfm-count" : undefined}>
        {children}
      </span>
      <span
        aria-hidden="true"
        data-label={reserve ?? children}
        className="invisible h-0 overflow-hidden font-semibold after:content-[attr(data-label)]"
      />
    </span>
  );
}
