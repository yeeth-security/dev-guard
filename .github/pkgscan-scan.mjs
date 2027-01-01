#!/usr/bin/env node
/**
 * Scans built packages (.vsix, .tgz, .whl, ...) with PKGSCAN and fails the build
 * on a bad result. One file, no dependencies. Needs Node.js 20 or later.
 *
 *   PKGSCAN_API_KEY=pkg_... node pkgscan-scan.mjs dist/*.vsix
 *
 * Exit codes: 0 passed, 1 refused by the result, 2 could not be checked.
 */
import { createHash } from "node:crypto";
import { appendFileSync, openAsBlob, writeFileSync } from "node:fs";
import { open, stat } from "node:fs/promises";
import { basename } from "node:path";
import { pathToFileURL } from "node:url";

const HELP = `Usage: pkgscan-scan.mjs [options] <file>...

Options:
  --fail-on <level>    malicious (default) or suspicious
  --allow-partial      pass when an engine could not finish (default: exit 2)
  --timeout <minutes>  how long to wait for each result (default: 20)
  --json <file>        write the results to a file
  --help

Environment:
  PKGSCAN_API_KEY      an API key with the CI/CD scope
  PKGSCAN_URL          default: https://ci.pkgscan.dev
`;

/** For build servers. The bot check of the site refuses them. */
const CI_URL = "https://ci.pkgscan.dev";
const SITE_URL = "https://www.pkgscan.dev";

/** Larger files go straight to storage. The API accepts up to 32 MB. */
const DIRECT_UPLOAD_BYTES = 16 * 1024 * 1024;
const ATTEMPTS = 5;
/** A public report this fresh already answers for the same bytes. */
const REUSE_MS = 24 * 60 * 60 * 1000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The input or the service is at fault, not the package. */
class CheckError extends Error {}

export function parseArgs(argv) {
  const options = { files: [], failOn: "malicious", allowPartial: false, timeoutMs: 20 * 60_000, json: null, help: false };
  const value = (i) => {
    if (argv[i + 1] === undefined) throw new CheckError(`${argv[i]} needs a value`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help") options.help = true;
    else if (arg === "--allow-partial") options.allowPartial = true;
    else if (arg === "--fail-on") {
      options.failOn = value(i++);
      if (!["malicious", "suspicious"].includes(options.failOn)) throw new CheckError("--fail-on is malicious or suspicious");
    } else if (arg === "--timeout") {
      const minutes = Number(value(i++));
      if (!(minutes > 0)) throw new CheckError("--timeout is a number of minutes");
      options.timeoutMs = minutes * 60_000;
    } else if (arg === "--json") options.json = value(i++);
    else if (arg.startsWith("-")) throw new CheckError(`Unknown option ${arg}`);
    else options.files.push(arg);
  }
  return options;
}

/** 0 passed, 1 refused, 2 not fully checked. Anything unknown is not a pass. */
export function exitCodeFor(verdict, { failOn, allowPartial }) {
  if (verdict === "malicious") return 1;
  if (verdict === "suspicious") return failOn === "suspicious" ? 1 : 0;
  if (verdict === "clean") return 0;
  if (verdict === "partial") return allowPartial ? 0 : 2;
  return 2;
}

function baseUrl() {
  const url = new URL(process.env.PKGSCAN_URL || CI_URL);
  const local = ["localhost", "127.0.0.1"].includes(url.hostname);
  if (url.protocol !== "https:" && !local) throw new CheckError("PKGSCAN_URL must start with https://");
  return url.origin;
}

/** Retries what can succeed later: a dropped connection, a rate limit, a restart. */
async function request(url, init = {}, { timeoutMs = 60_000, accept = [] } = {}) {
  for (let attempt = 1; ; attempt++) {
    let res = null;
    let problem;
    try {
      res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (res.ok || accept.includes(res.status)) return res;
      const body = await res.json().catch(() => null);
      // PKGSCAN always answers with JSON. Anything else came from a proxy or firewall.
      problem = body
        ? `${body.message || body.error || res.statusText} (HTTP ${res.status})`
        : `Something between this build and ${new URL(url).host} refused the request (HTTP ${res.status})`;
      if (res.status !== 429 && res.status < 500) throw new CheckError(problem);
    } catch (e) {
      if (e instanceof CheckError) throw e;
      problem ??= e.cause?.message || e.message;
    }
    if (attempt === ATTEMPTS) throw new CheckError(problem);
    const wait = Number(res?.headers.get("retry-after"));
    await sleep(wait > 0 ? Math.min(wait, 60) * 1000 : 2 ** attempt * 1000);
  }
}

async function sha256(path) {
  const hash = createHash("sha256");
  const file = await open(path);
  try {
    for await (const chunk of file.createReadStream({ autoClose: false })) hash.update(chunk);
  } finally {
    await file.close();
  }
  return hash.digest("hex");
}

async function submit(base, key, path, size) {
  const auth = { Authorization: `Bearer ${key}` };
  const post = (route, body) =>
    request(`${base}${route}`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }, { accept: [501] });
  const fileName = basename(path);
  const blob = await openAsBlob(path);
  if (size > DIRECT_UPLOAD_BYTES) {
    const res = await post("/api/scan/presign", { fileName, fileSize: size });
    if (res.status !== 501) {
      const { uploadUrl, key: uploadKey } = await res.json();
      // The signed URL is the permission. The API key is not sent to storage.
      await request(uploadUrl, { method: "PUT", headers: { "Content-Type": "application/octet-stream" }, body: blob }, { timeoutMs: 15 * 60_000 });
      const done = await post("/api/scan/presign/complete", { key: uploadKey, fileName, private: true });
      return done.json();
    }
  }
  const form = new FormData();
  form.set("file", blob, fileName);
  form.set("private", "true");
  const res = await request(`${base}/api/scan`, { method: "POST", headers: auth, body: form }, { timeoutMs: 10 * 60_000 });
  return res.json();
}

async function waitForResult(base, key, jobId, timeoutMs) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const res = await request(`${base}/api/scan/${encodeURIComponent(jobId)}`, { headers: { Authorization: `Bearer ${key}` } });
    const result = await res.json();
    if (result.status === "failed" || result.status === "error") {
      throw new CheckError(result.message || "The scan failed");
    }
    if (result.status === "completed") return result;
    if (Date.now() > until) throw new CheckError(`No result after ${Math.round(timeoutMs / 60_000)} minutes`);
    await sleep(Number(process.env.PKGSCAN_POLL_MS) || 5000);
  }
}

/** The same bytes may already have a public report, for example after a release. */
async function publicReport(base, digest) {
  try {
    const res = await fetch(`${base}/api/file/${digest}`, { signal: AbortSignal.timeout(20_000) });
    const report = res.ok ? await res.json() : null;
    const fresh = Date.now() - Date.parse(report?.analyzedAt ?? "") < REUSE_MS;
    return report?.status === "completed" && fresh && exitCodeFor(report.verdict, { failOn: "malicious" }) !== 2 ? report : null;
  } catch {
    return null;
  }
}

/** What the engines that decided the verdict reported. */
export function reasonsIn(result, limit = 10) {
  const reasons = [];
  for (const provider of result.providers ?? []) {
    const value = provider.verdict?.value;
    if (value !== "block" && value !== "warn") continue;
    for (const finding of provider.findings ?? []) {
      reasons.push(`${provider.id ?? provider.provider?.id ?? "engine"}: ${finding.title || finding.id}`);
    }
  }
  return [...new Set(reasons)].slice(0, limit);
}

async function check(base, key, path, options) {
  const info = await stat(path).catch(() => null);
  if (!info?.isFile()) throw new CheckError("File not found");
  const digest = await sha256(path);
  let result = await publicReport(base, digest);
  const reused = result !== null;
  if (!result) {
    const job = await submit(base, key, path, info.size);
    if (!job.jobId) throw new CheckError("PKGSCAN did not accept the file");
    result = await waitForResult(base, key, job.jobId, options.timeoutMs);
  }
  return {
    file: path,
    sha256: digest,
    verdict: result.verdict ?? "unknown",
    exitCode: exitCodeFor(result.verdict, options),
    reasons: reasonsIn(result),
    report: `${base === CI_URL ? SITE_URL : base}/file/${digest}`,
    private: !reused,
  };
}

// ── Output ───────────────────────────────────────────────────────────────────

const LABEL = { 0: "passed", 1: "FAILED", 2: "NOT CHECKED" };

/** Findings quote the package, so text from them must not read as a command to the CI runner. */
const oneLine = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
const escapeCommand = (text) => oneLine(text).replace(/%/g, "%25");
const escapeMarkdown = (text) => oneLine(text).replace(/[\\`*_[\]<>|#&]/g, (c) => `&#${c.charCodeAt(0)};`);

function print(row) {
  console.log(`${LABEL[row.exitCode]}  ${oneLine(row.file)}  ${oneLine(row.verdict)}`);
  // Indented, so a line can never start with "::", which GitHub runs as a command.
  for (const reason of row.reasons) console.log(`    - ${oneLine(reason)}`);
  if (row.error) console.log(`    ${oneLine(row.error)}`);
  if (row.report) console.log(`    ${row.report}${row.private ? "  (only the key's owner can open it)" : ""}`);
}

function writeGitHubOutput(rows) {
  if (!process.env.GITHUB_ACTIONS) return;
  for (const row of rows.filter((r) => r.exitCode !== 0)) {
    console.log(`::error title=PKGSCAN::${escapeCommand(`${row.file}: ${row.error ?? row.verdict}`)}`);
  }
  if (!process.env.GITHUB_STEP_SUMMARY) return;
  const lines = rows.map((r) => {
    const details = r.error ? [r.error] : r.reasons;
    return `| ${escapeMarkdown(r.file)} | ${LABEL[r.exitCode]} | ${escapeMarkdown(r.verdict)} | ${details.map(escapeMarkdown).join("<br>")} | ${r.report ? `[Report](${r.report})` : ""} |`;
  });
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    ["### PKGSCAN", "", "| File | Result | Verdict | Details | |", "|---|---|---|---|---|", ...lines, ""].join("\n"),
  );
}

export async function main(argv) {
  let options;
  let base;
  try {
    options = parseArgs(argv);
    if (options.help) {
      console.log(HELP);
      return 0;
    }
    base = baseUrl();
    if (options.files.length === 0) throw new CheckError("Name at least one file to scan");
    if (!process.env.PKGSCAN_API_KEY) throw new CheckError("PKGSCAN_API_KEY is not set");
  } catch (e) {
    console.error(`${e.message}\n\n${HELP}`);
    return 2;
  }
  const rows = [];
  // One at a time: a release with many platform builds stays under the rate limit.
  for (const path of options.files) {
    let row;
    try {
      row = await check(base, process.env.PKGSCAN_API_KEY, path, options);
    } catch (e) {
      row = { file: path, verdict: "unknown", exitCode: 2, reasons: [], error: e.message };
    }
    print(row);
    rows.push(row);
  }
  if (options.json) writeFileSync(options.json, `${JSON.stringify(rows, null, 2)}\n`);
  writeGitHubOutput(rows);
  // A bad package outranks one that could not be checked.
  return rows.some((r) => r.exitCode === 1) ? 1 : Math.max(...rows.map((r) => r.exitCode));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
