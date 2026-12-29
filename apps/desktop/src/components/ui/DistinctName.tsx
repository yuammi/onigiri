import { memo } from "react";

const graphemes = typeof Intl.Segmenter === "function"
  ? new Intl.Segmenter(undefined, { granularity: "grapheme" }) : null;

// Keep the version / index visible. CSS handles resize and zoom without
// observers on every row. Leave the original name available to accessibility.
export const DistinctName = memo(function DistinctName({ name }: { name: string }) {
  if (name.length < 10 || !graphemes) return <>{name}</>;
  const parts = Array.from(graphemes.segment(name));
  if (parts.length < 10) return <>{name}</>;
  const split = parts[parts.length - 5].index;
  return (
    <span className="cfm-distinct-name">
      <span className="sr-only">{name}</span>
      <span aria-hidden className="truncate" data-part={name.slice(0, split)} />
      <span aria-hidden className="min-w-0 max-w-[calc(100%-1.5em)] shrink-0 truncate" data-part={name.slice(split)} />
    </span>
  );
});
