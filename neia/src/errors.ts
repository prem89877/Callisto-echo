export type NeiaErrorCode =
  | "PROFILE_UNSAFE"
  | "PROFILE_LOCKED"
  | "LAUNCH_FAILED"
  | "CDP_ERROR"
  | "CDP_TIMEOUT"
  | "CDP_CLOSED"
  | "NAVIGATION_FAILED"
  | "TARGET_NOT_FOUND";

export class NeiaError extends Error {
  readonly code: NeiaErrorCode;

  constructor(code: NeiaErrorCode, message: string) {
    super(message);
    this.name = "NeiaError";
    this.code = code;
  }
}

export function redactUrl(value: string): string {
  try {
    const url = new URL(value);
    if (url.protocol === "data:" || url.protocol === "blob:") return `${url.protocol}[redacted]`;
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return url.toString();
  } catch {
    return "";
  }
}

/** redactUrl plus long opaque path segments, which often carry reset or session tokens. */
export function redactPath(value: string): string {
  return redactUrl(value).replace(/\/(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_.~=-]{24,}(?=\/|$)/g, "/[redacted]");
}
