/** Loopback-only static server for neia/tests/fixtures. No external hosts, no real accounts. */
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("../fixtures", import.meta.url)));

export interface FixtureServer {
  origin: string;
  /** Same server under another host name, so it is cross-origin. */
  other: string;
  close(): Promise<void>;
}

export async function startFixtureServer(): Promise<FixtureServer> {
  const server = createServer(async (req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    if (path === "/synthetic-download.bin") {
      res.setHeader("content-disposition", "attachment; filename=synthetic.bin");
      return void res.end("synthetic");
    }
    // frames/parent.html asks its child origin for /child.html.
    const file = resolve(ROOT, `.${path === "/child.html" ? "/frames/child.html" : path}`);
    if (!file.startsWith(ROOT + sep) || !file.endsWith(".html")) return void res.writeHead(404).end();
    try {
      const body = await readFile(file);
      res.setHeader("content-type", "text/html; charset=utf-8");
      if (path === "/csp.html") res.setHeader("content-security-policy", "default-src 'none'");
      res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    other: `http://localhost:${port}`,
    close: () => new Promise<void>((done) => {
      server.close(() => done());
      server.closeAllConnections();
    }),
  };
}
