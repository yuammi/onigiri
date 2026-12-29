import type { ProxyProtocol } from "@/lib/api";

export interface ParsedProxyPaste {
  /** Present only when an explicit scheme (`http`, `https`, `socks5`, `socks5h`) was supplied. */
  protocol?: ProxyProtocol;
  /** Canonical lowercase unbracketed host (IPv4, canonical RFC 5952 IPv6, or RFC hostname). */
  host: string;
  /** TCP port strictly in `1..=65535`. */
  port: number;
  /** Present when credentials were supplied in the pasted endpoint. */
  username?: string;
  /** Present when a non-empty password was supplied in the pasted endpoint. */
  password?: string;
}

const UTF8_ENCODER = new TextEncoder();
const MAX_HOST_LEN = 255;
const MAX_LABEL_LEN = 63;
const MAX_SOCKS5_CRED_BYTES = 255;
const DIGITS_ONLY_RE = /^\d+$/;
const HOST_LABEL_RE = /^[a-z0-9_-]+$/;
const HOST_FORBIDDEN_RE = /[\x00-\x1f\x7f\s/\\?#@]/;
const IPV6_FORBIDDEN_RE = /[\x00-\x1f\x7f\s[\]/\\?#@%]/;
const AUTHORITY_FORBIDDEN_RE = /[/\\?#]/;
const CRED_FORBIDDEN_RE = /[\r\n\0]/;

function normalizeScheme(raw: string): ProxyProtocol | null {
  switch (raw.toLowerCase()) {
    case "http":
      return "http";
    case "https":
      return "https";
    case "socks5":
    case "socks5h":
      return "socks5";
    default:
      return null;
  }
}

function parsePort(raw: string): number | null {
  if (!DIGITS_ONLY_RE.test(raw)) {
    return null;
  }
  const port = Number.parseInt(raw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return port;
}

function parseIpv4(raw: string): string | null {
  const octets = raw.split(".");
  if (octets.length !== 4) {
    return null;
  }
  for (const octet of octets) {
    if (octet === "0") {
      continue;
    }
    if (!/^[1-9]\d{0,2}$/.test(octet) || Number(octet) > 255) {
      return null;
    }
  }
  return octets.join(".");
}

function canonicalizeIpv6(raw: string): string | null {
  if (!raw.includes(":") || IPV6_FORBIDDEN_RE.test(raw)) {
    return null;
  }
  try {
    const parsed = new URL(`http://[${raw}]/`);
    if (parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")) {
      return parsed.hostname.slice(1, -1);
    }
    return null;
  } catch {
    return null;
  }
}

function normalizeProxyHost(raw: string): string | null {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_HOST_LEN ||
    HOST_FORBIDDEN_RE.test(trimmed)
  ) {
    return null;
  }

  if (trimmed.startsWith("[") || trimmed.endsWith("]")) {
    if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
      return null;
    }
    return canonicalizeIpv6(trimmed.slice(1, -1));
  }

  if (trimmed.includes("[") || trimmed.includes("]")) {
    return null;
  }

  const ipv4 = parseIpv4(trimmed);
  if (ipv4 !== null) {
    return ipv4;
  }

  const ipv6 = canonicalizeIpv6(trimmed);
  if (ipv6 !== null) {
    return ipv6;
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith(".") || lower.endsWith(".") || lower.includes("..")) {
    return null;
  }

  const labels = lower.split(".");
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > MAX_LABEL_LEN ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      !HOST_LABEL_RE.test(label)
    ) {
      return null;
    }
  }

  // RFC 3696 §2 / WHATWG URL §3.5: final DNS label cannot be all ASCII digits
  // (blocks malformed IPv4 literals like `999.999.999.999` or `01.02.03.04`).
  const lastLabel = labels[labels.length - 1];
  if (lastLabel && DIGITS_ONLY_RE.test(lastLabel)) {
    return null;
  }

  return lower;
}

function percentDecodeUtf8(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function utf8ByteLength(value: string): number {
  return UTF8_ENCODER.encode(value).length;
}

function validateCredentials(
  protocol: ProxyProtocol,
  username: string,
  password?: string
): boolean {
  if (username.length === 0 || CRED_FORBIDDEN_RE.test(username)) {
    return false;
  }
  // RFC 7617 §2 forbids `:` inside HTTP/HTTPS Basic Auth usernames (SOCKS5 RFC 1929 allows it).
  if ((protocol === "http" || protocol === "https") && username.includes(":")) {
    return false;
  }
  if (password !== undefined) {
    if (CRED_FORBIDDEN_RE.test(password)) {
      return false;
    }
    if (
      protocol === "socks5" &&
      utf8ByteLength(password) > MAX_SOCKS5_CRED_BYTES
    ) {
      return false;
    }
  }
  if (
    protocol === "socks5" &&
    utf8ByteLength(username) > MAX_SOCKS5_CRED_BYTES
  ) {
    return false;
  }
  return true;
}

function splitMax(value: string, delimiter: string, maxParts: number): string[] {
  const parts: string[] = [];
  let start = 0;
  for (let i = 1; i < maxParts; i += 1) {
    const idx = value.indexOf(delimiter, start);
    if (idx === -1) {
      break;
    }
    parts.push(value.slice(start, idx));
    start = idx + delimiter.length;
  }
  parts.push(value.slice(start));
  return parts;
}

function parseUriHostPort(
  hostPart: string
): { host: string; port: number } | null {
  if (hostPart.startsWith("[")) {
    const closeIdx = hostPart.indexOf("]");
    if (closeIdx === -1) {
      return null;
    }
    const host = canonicalizeIpv6(hostPart.slice(1, closeIdx));
    if (host === null) {
      return null;
    }
    const rest = hostPart.slice(closeIdx + 1);
    if (!rest.startsWith(":")) {
      return null;
    }
    const port = parsePort(rest.slice(1));
    return port === null ? null : { host, port };
  }

  if (hostPart.includes("[") || hostPart.includes("]")) {
    return null;
  }

  const colonIdx = hostPart.indexOf(":");
  if (colonIdx === -1) {
    return null;
  }
  const hostRaw = hostPart.slice(0, colonIdx);
  const portRaw = hostPart.slice(colonIdx + 1);
  if (portRaw.includes(":")) {
    return null;
  }

  const host = normalizeProxyHost(hostRaw);
  const port = parsePort(portRaw);
  return host !== null && port !== null ? { host, port } : null;
}

function stripSingleTrailingSlash(raw: string): string {
  return raw.endsWith("/") ? raw.slice(0, -1) : raw;
}

function parseAuthority(
  raw: string,
  effectiveProtocol: ProxyProtocol,
  explicitProtocol?: ProxyProtocol
): ParsedProxyPaste | null {
  // Reject path/query/fragment/backslash delimiters BEFORE searching for `@`
  // so strings like `http://1.2.3.4:8080/p@evil.com:9090` cannot hijack authority.
  const authority = stripSingleTrailingSlash(raw);
  if (AUTHORITY_FORBIDDEN_RE.test(authority)) {
    return null;
  }

  const lastAt = authority.lastIndexOf("@");
  const hostPart = lastAt === -1 ? authority : authority.slice(lastAt + 1);
  const endpoint = parseUriHostPort(hostPart);
  if (endpoint === null) {
    return null;
  }

  const result: ParsedProxyPaste = {
    host: endpoint.host,
    port: endpoint.port,
  };
  if (explicitProtocol !== undefined) {
    result.protocol = explicitProtocol;
  }

  if (lastAt === -1) {
    return result;
  }

  const userinfo = authority.slice(0, lastAt);
  if (userinfo.length === 0) {
    return null;
  }

  const colonIdx = userinfo.indexOf(":");
  const userRaw = colonIdx === -1 ? userinfo : userinfo.slice(0, colonIdx);
  const passRaw = colonIdx === -1 ? undefined : userinfo.slice(colonIdx + 1);

  const username = percentDecodeUtf8(userRaw);
  if (username === null) {
    return null;
  }

  let password: string | undefined;
  if (passRaw !== undefined) {
    const decodedPass = percentDecodeUtf8(passRaw);
    if (decodedPass === null) {
      return null;
    }
    if (decodedPass.length > 0) {
      password = decodedPass;
    }
  }

  if (!validateCredentials(effectiveProtocol, username, password)) {
    return null;
  }

  result.username = username;
  if (password !== undefined) {
    result.password = password;
  }
  return result;
}

function parseColonDelimited(
  trimmed: string,
  effectiveProtocol: ProxyProtocol
): ParsedProxyPaste | null {
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) {
      return null;
    }
    const host = canonicalizeIpv6(trimmed.slice(1, closeIdx));
    if (host === null) {
      return null;
    }
    const afterBracket = trimmed.slice(closeIdx + 1);
    if (!afterBracket.startsWith(":")) {
      return null;
    }
    const parts = splitMax(afterBracket.slice(1), ":", 3);
    if (parts.length === 1) {
      const port = parsePort(parts[0]);
      return port === null ? null : { host, port };
    }
    if (parts.length === 3) {
      const [portRaw, username, password] = parts;
      const port = parsePort(portRaw);
      if (port === null || username.length === 0 || password.length === 0) {
        return null;
      }
      if (!validateCredentials(effectiveProtocol, username, password)) {
        return null;
      }
      return { host, port, username, password };
    }
    return null;
  }

  // Never hijack bare IPv6 literals without a port (including ones whose
  // second hextet happens to be numeric, e.g. `fe80:8080:abcd:1234::1`).
  if (canonicalizeIpv6(trimmed) !== null) {
    return null;
  }

  const parts = splitMax(trimmed, ":", 4);
  if (parts.length === 2) {
    const [hostRaw, portRaw] = parts;
    const host = normalizeProxyHost(hostRaw);
    const port = parsePort(portRaw);
    return host !== null && port !== null ? { host, port } : null;
  }
  if (parts.length === 4) {
    const [hostRaw, portRaw, username, password] = parts;
    const host = normalizeProxyHost(hostRaw);
    const port = parsePort(portRaw);
    if (
      host === null ||
      port === null ||
      username.length === 0 ||
      password.length === 0
    ) {
      return null;
    }
    if (!validateCredentials(effectiveProtocol, username, password)) {
      return null;
    }
    return { host, port, username, password };
  }
  return null;
}

function hasColonDelimitedHostPortPrefix(trimmed: string): boolean {
  const parts = splitMax(trimmed, ":", 4);
  if (parts.length !== 4) {
    return false;
  }
  const [hostRaw, portRaw, username] = parts;
  return (
    normalizeProxyHost(hostRaw) !== null &&
    DIGITS_ONLY_RE.test(portRaw) &&
    !username.includes("@")
  );
}

/**
 * Parses a single pasted proxy endpoint string for smart-paste auto-fill.
 *
 * Supported formats:
 * - `http|https|socks5|socks5h://[user[:pass]@]host:port[/]` (percent-decoded credentials; `socks5h` -> `socks5`)
 * - `user[:pass]@host:port[/]` (percent-decoded credentials; preserves `currentProtocol`)
 * - `host:port:user:pass` and `[ipv6]:port:user:pass` (literal credentials, colons allowed inside `pass`)
 * - `host:port` and `[ipv6]:port` (preserves `currentProtocol`)
 *
 * Returns `null` for plain hostnames, bare IPv6 addresses without a port,
 * multi-line text, unsupported schemes, invalid ports, or invalid credentials.
 */
export function parseProxyPaste(
  rawText: string,
  currentProtocol: ProxyProtocol = "http"
): ParsedProxyPaste | null {
  const withoutBom = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  const trimmed = withoutBom.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith("#") ||
    trimmed.includes("\r") ||
    trimmed.includes("\n")
  ) {
    return null;
  }

  const schemeIdx = trimmed.indexOf("://");
  if (schemeIdx !== -1) {
    const explicitProtocol = normalizeScheme(trimmed.slice(0, schemeIdx));
    if (explicitProtocol === null) {
      return null;
    }
    return parseAuthority(
      trimmed.slice(schemeIdx + 3),
      explicitProtocol,
      explicitProtocol
    );
  }

  if (trimmed.startsWith("[")) {
    return parseColonDelimited(trimmed, currentProtocol);
  }

  if (trimmed.includes("@")) {
    if (hasColonDelimitedHostPortPrefix(trimmed)) {
      return parseColonDelimited(trimmed, currentProtocol);
    }

    const authority = stripSingleTrailingSlash(trimmed);
    if (!AUTHORITY_FORBIDDEN_RE.test(authority)) {
      const lastAt = authority.lastIndexOf("@");
      if (parseUriHostPort(authority.slice(lastAt + 1)) !== null) {
        return parseAuthority(trimmed, currentProtocol);
      }
    }
  }

  return parseColonDelimited(trimmed, currentProtocol);
}
