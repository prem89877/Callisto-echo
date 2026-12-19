import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { CdpConnection, pipeTransport } from "../cdp/connection.ts";
import { NeiaError } from "../errors.ts";

const FORBIDDEN = [
  "--remote-debugging-port",
  "--remote-debugging-address",
  "--remote-allow-origins",
  "--user-data-dir",
  "--disable-web-security",
  "--disable-site-isolation-trials",
  "--ignore-certificate-errors",
  "--no-sandbox",
];

export interface LaunchOptions {
  executablePath?: string;
  headless?: boolean;
  /** Only for containers/CI running as root. Never enable for real user sessions. */
  unsafeNoSandbox?: boolean;
  extraArgs?: string[];
}

export function buildArgs(profileDir: string, options: LaunchOptions = {}): string[] {
  const extra = options.extraArgs ?? [];
  const bad = extra.find((arg) => FORBIDDEN.includes(arg.split("=")[0]));
  if (bad) throw new NeiaError("LAUNCH_FAILED", `Forbidden browser flag: ${bad.split("=")[0]}`);
  return [
    "--remote-debugging-pipe",
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    ...(options.headless ? ["--headless=new"] : []),
    ...(options.unsafeNoSandbox ? ["--no-sandbox"] : []),
    ...extra,
    "about:blank",
  ];
}

export function findChrome(explicit = process.env.NEIA_CHROME_PATH): string {
  const programFiles = [process.env.PROGRAMFILES, process.env["PROGRAMFILES(X86)"], process.env.LOCALAPPDATA];
  const candidates = explicit
    ? [explicit]
    : [
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ...programFiles.flatMap((base) =>
          base ? [join(base, "Google", "Chrome", "Application", "chrome.exe")] : [],
        ),
      ];
  const found = candidates.find((path) => existsSync(path));
  if (!found) throw new NeiaError("LAUNCH_FAILED", "Chrome not found; set NEIA_CHROME_PATH");
  return found;
}

/** CDP command timeout. CI sets NEIA_CDP_TIMEOUT_MS higher for the cold first Chrome start; default unchanged. */
export function cdpTimeoutMs(raw: string | undefined): number {
  const value = Number(raw);
  return Number.isFinite(value) && value >= 1_000 && value <= 300_000 ? value : 15_000;
}

export interface BrowserProcess {
  connection: CdpConnection;
  exited: Promise<void>;
  stop(): Promise<void>;
}

export async function launch(profileDir: string, options: LaunchOptions = {}): Promise<BrowserProcess> {
  const args = buildArgs(profileDir, options);
  const child: ChildProcess = spawn(findChrome(options.executablePath), args, {
    stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
  });
  const exited = new Promise<void>((done) => {
    child.once("exit", () => done());
    child.once("error", () => done());
  });
  const connection = new CdpConnection(
    pipeTransport(child.stdio[3] as Writable, child.stdio[4] as Readable),
    cdpTimeoutMs(process.env.NEIA_CDP_TIMEOUT_MS),
  );
  void exited.then(() => connection.close());

  const stop = async () => {
    // Graceful close lets Chrome flush cookies/storage to the profile.
    await connection.send("Browser.close").catch(() => {});
    const timer = setTimeout(() => child.kill("SIGKILL"), 5_000);
    await exited;
    clearTimeout(timer);
  };
  try {
    await connection.send("Browser.getVersion");
  } catch (error) {
    child.kill("SIGKILL");
    await exited;
    throw new NeiaError("LAUNCH_FAILED", `Browser did not answer CDP: ${(error as Error).message}`);
  }
  return { connection, exited, stop };
}
