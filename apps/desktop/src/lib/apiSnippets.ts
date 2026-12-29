/**
 * Copy-ready Local REST API (native `/v1/*` routes in `crates/cfm-api/src/server.rs`)
 * and Chromium CDP automation connect snippet generators for Onigiri.
 */
export type ApiSnippetLang = "curl" | "javascript" | "python";
export type CdpTool = "playwright" | "puppeteer";

export interface LocalApiSpec {
  readonly id:
    | "listProfiles"
    | "launchProfile"
    | "getCdpEndpoint"
    | "stopProfile"
    | "blindFill";
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly body?: Record<string, unknown>;
}

export const ONIGIRI_API_EXAMPLES: readonly LocalApiSpec[] = [
  {
    id: "listProfiles",
    method: "GET",
    path: "/v1/profiles",
  },
  {
    id: "launchProfile",
    method: "POST",
    path: "/v1/profiles/PROFILE_ID/launch",
    body: {
      force_ignore_warnings: false,
    },
  },
  {
    id: "getCdpEndpoint",
    method: "GET",
    path: "/v1/profiles/PROFILE_ID/cdp",
  },
  {
    id: "stopProfile",
    method: "POST",
    path: "/v1/profiles/PROFILE_ID/stop",
  },
  {
    id: "blindFill",
    method: "POST",
    path: "/v1/profiles/PROFILE_ID/blind-fill",
    body: {
      account_id: "ACCOUNT_ID",
      fill_username: true,
      fill_password: true,
      fill_totp: true,
    },
  },
];

export function maskApiToken(token: string | null | undefined): string {
  if (!token) {
    return "YOUR_AGENT_KEY";
  }
  if (token.length <= 12) {
    return "••••••••";
  }
  return `${token.slice(0, 6)}…${token.slice(-4)}`;
}

/** POSIX single-quote shell escaping (literalizes `$`, `` ` ``, `"`, `\`, `!`, etc.). */
function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** Recursive Python 3 literal serializer (preserves strings containing true/false/null). */
function toPythonLiteral(value: unknown): string {
  if (value === null || value === undefined) {
    return "None";
  }
  if (typeof value === "boolean") {
    return value ? "True" : "False";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "None";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((entry) => toPythonLiteral(entry));
    return `[${items.join(", ")}]`;
  }
  if (typeof value === "object") {
    const pairs = Object.entries(value)
      .filter(([, entry]) => entry !== undefined)
      .map(([key, entry]) => `${JSON.stringify(key)}: ${toPythonLiteral(entry)}`);
    return `{${pairs.join(", ")}}`;
  }
  return "None";
}

export function buildLocalApiSnippet(
  lang: ApiSnippetLang,
  spec: LocalApiSpec,
  baseUrl: string,
  token: string
): string {
  const url = `${baseUrl.replace(/\/+$/, "")}${spec.path}`;
  const authHeader = `Bearer ${token}`;

  if (lang === "curl") {
    const lines = [
      spec.method === "GET"
        ? `curl ${shellQuote(url)}`
        : `curl -X ${spec.method} ${shellQuote(url)}`,
      `  -H ${shellQuote(`Authorization: ${authHeader}`)}`,
    ];
    if (spec.body) {
      lines.push(`  -H 'Content-Type: application/json'`);
      lines.push(`  -d ${shellQuote(JSON.stringify(spec.body))}`);
    }
    return lines.join(" \\\n");
  }

  if (lang === "javascript") {
    const options: string[] = [];
    if (spec.method !== "GET") {
      options.push(`  method: ${JSON.stringify(spec.method)},`);
    }
    const headers = [`    Authorization: ${JSON.stringify(authHeader)},`];
    if (spec.body) {
      headers.push(`    "Content-Type": "application/json",`);
    }
    options.push(`  headers: {\n${headers.join("\n")}\n  },`);
    if (spec.body) {
      const formattedBody = JSON.stringify(spec.body, null, 2).replaceAll(
        "\n",
        "\n  "
      );
      options.push(`  body: JSON.stringify(${formattedBody}),`);
    }
    return [
      `const res = await fetch(${JSON.stringify(url)}, {`,
      ...options,
      `});`,
      `console.log(await res.json());`,
    ].join("\n");
  }

  const pyArgs = [
    `    ${JSON.stringify(url)},`,
    `    headers={"Authorization": ${JSON.stringify(authHeader)}},`,
  ];
  if (spec.body) {
    pyArgs.push(`    json=${toPythonLiteral(spec.body)},`);
  }
  return [
    "import requests",
    "",
    `res = requests.${spec.method.toLowerCase()}(`,
    ...pyArgs,
    ")",
    "print(res.json())",
  ].join("\n");
}

export function buildCdpConnectSnippet(
  tool: CdpTool,
  port: number | null
): string {
  const endpoint =
    port != null
      ? `http://127.0.0.1:${port}`
      : "http://127.0.0.1:<CDP_PORT>";

  if (tool === "playwright") {
    return [
      'import { chromium } from "playwright";',
      "",
      `const browser = await chromium.connectOverCDP("${endpoint}");`,
      "const [context] = browser.contexts();",
      "const page = context.pages()[0] ?? (await context.newPage());",
    ].join("\n");
  }

  return [
    'import puppeteer from "puppeteer-core";',
    "",
    `const browser = await puppeteer.connect({ browserURL: "${endpoint}" });`,
    "const [page] = await browser.pages();",
  ].join("\n");
}
