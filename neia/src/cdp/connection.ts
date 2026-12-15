import type { Readable, Writable } from "node:stream";
import { NeiaError } from "../errors.ts";

export interface CdpTransport {
  send(message: string): void;
  onMessage(handler: (message: string) => void): void;
  onClose(handler: () => void): void;
}

/** --remote-debugging-pipe: NUL-delimited JSON on fds 3/4. No TCP port is opened. */
export function pipeTransport(input: Writable, output: Readable): CdpTransport {
  let buffer: Buffer[] = [];
  let onMessage: (message: string) => void = () => {};
  let onClose: () => void = () => {};
  output.on("data", (chunk: Buffer) => {
    let start = 0;
    let end = chunk.indexOf(0);
    while (end !== -1) {
      buffer.push(chunk.subarray(start, end));
      const message = Buffer.concat(buffer).toString("utf8");
      buffer = [];
      onMessage(message);
      start = end + 1;
      end = chunk.indexOf(0, start);
    }
    if (start < chunk.length) buffer.push(chunk.subarray(start));
  });
  output.on("close", () => onClose());
  output.on("error", () => onClose());
  input.on("error", () => onClose());
  return {
    send: (message) => void input.write(`${message}\0`),
    onMessage: (handler) => (onMessage = handler),
    onClose: (handler) => (onClose = handler),
  };
}

/* CDP payloads are dynamic JSON; callers narrow them at the point of use. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type CdpPayload = any;
type Listener = (params: CdpPayload, sessionId?: string) => void;

interface Pending {
  resolve: (value: CdpPayload) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class CdpConnection {
  private nextId = 0;
  private closed = false;
  private readonly pending = new Map<number, Pending>();
  private readonly listeners = new Map<string, Set<Listener>>();
  private readonly transport: CdpTransport;
  private readonly timeoutMs: number;

  constructor(transport: CdpTransport, timeoutMs = 15_000) {
    this.transport = transport;
    this.timeoutMs = timeoutMs;
    transport.onMessage((raw) => this.receive(raw));
    transport.onClose(() => this.close());
  }

  send(method: string, params: object = {}, sessionId?: string): Promise<CdpPayload> {
    if (this.closed) return Promise.reject(new NeiaError("CDP_CLOSED", `${method}: closed`));
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new NeiaError("CDP_TIMEOUT", `${method} timed out`));
      }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.transport.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }

  on(method: string, listener: Listener): () => void {
    const set = this.listeners.get(method) ?? new Set<Listener>();
    this.listeners.set(method, set.add(listener));
    return () => void set.delete(listener);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const { reject, timer } of this.pending.values()) {
      clearTimeout(timer);
      reject(new NeiaError("CDP_CLOSED", "CDP connection closed"));
    }
    this.pending.clear();
  }

  private receive(raw: string): void {
    let message: CdpPayload;
    try {
      message = JSON.parse(raw);
    } catch {
      return;
    }
    if (typeof message.id === "number") {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      clearTimeout(entry.timer);
      if (message.error) entry.reject(new NeiaError("CDP_ERROR", message.error.message));
      else entry.resolve(message.result);
      return;
    }
    for (const listener of this.listeners.get(message.method) ?? []) {
      listener(message.params, message.sessionId);
    }
  }
}
