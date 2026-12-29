import { Globe } from "lucide-react";
import { cn } from "@/lib/cn";

export interface CountryFlagProps {
  countryCode?: string | null;
  className?: string;
}

const ISO_ALPHA2_RE = /^[a-z]{2}$/;

function normalizeCountryCode(raw?: string | null): string | null {
  if (!raw) return null;
  const code = raw.trim().toLowerCase();
  if (code === "uk") return "gb";
  return ISO_ALPHA2_RE.test(code) ? code : null;
}

/**
 * Crisp offline SVG country flag powered by bundled `flag-icons` (zero external network calls).
 */
export function CountryFlag({ countryCode, className }: CountryFlagProps) {
  const iso = normalizeCountryCode(countryCode);
  if (iso === "tw") return null;
  if (!iso) {
    return (
      <Globe
        aria-hidden="true"
        className={cn("h-3 w-3 shrink-0 text-text-muted opacity-80", className)}
      />
    );
  }
  return (
    <span
      aria-hidden="true"
      data-country-flag={iso}
      className={cn(
        `fi fi-${iso}`,
        "inline-block h-[11px] w-[15px] shrink-0 rounded-[2.5px] bg-cover bg-center shadow-[0_0_0_0.5px_rgba(0,0,0,0.14)]",
        className
      )}
    />
  );
}
