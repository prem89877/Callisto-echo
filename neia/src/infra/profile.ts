import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { rmSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve, sep } from "node:path";
import { NeiaError } from "../errors.ts";

const MARKER = ".neia-profile.json";
const LOCK = "neia.lock";
const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

export function personalProfileDirs(home = homedir()): string[] {
  const local = process.env.LOCALAPPDATA ?? join(home, "AppData", "Local");
  const mac = join(home, "Library", "Application Support");
  return [
    join(home, ".config", "google-chrome"),
    join(home, ".config", "google-chrome-beta"),
    join(home, ".config", "chromium"),
    join(mac, "Google", "Chrome"),
    join(mac, "Chromium"),
    join(local, "Google", "Chrome", "User Data"),
    join(local, "Chromium", "User Data"),
  ];
}

const within = (child: string, parent: string) =>
  child === parent || child.startsWith(parent + sep);

export interface ProfileLease {
  readonly dir: string;
  release(): void;
}

/** One directory per (app user, profile), owner-only, single instance. */
export class ProfileManager {
  readonly root: string;

  constructor(root = join(homedir(), ".callisto-echo", "profiles")) {
    this.root = resolve(root);
  }

  path(userId: string, profileId: string): string {
    if (!ID.test(userId) || !ID.test(profileId)) {
      throw new NeiaError("PROFILE_UNSAFE", "userId/profileId must match [A-Za-z0-9_-]{1,64}");
    }
    return join(this.root, userId, profileId);
  }

  acquire(userId: string, profileId: string): ProfileLease {
    const dir = this.path(userId, profileId);
    this.assertNotPersonal(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.assertPrivate(dir);
    this.assertNotPersonal(realpathSync(dir));
    const marker = join(dir, MARKER);
    if (!existsSync(marker)) {
      if (readdirSync(dir).length > 0) {
        throw new NeiaError("PROFILE_UNSAFE", "Refusing to adopt a non-empty, unmarked directory");
      }
      writeFileSync(marker, JSON.stringify({ userId, profileId }), { mode: 0o600 });
    }
    const lock = join(dir, LOCK);
    this.clearStaleLock(lock);
    try {
      writeFileSync(lock, String(process.pid), { flag: "wx", mode: 0o600 });
    } catch {
      throw new NeiaError("PROFILE_LOCKED", "Profile is already in use");
    }
    return { dir, release: () => rmSync(lock, { force: true }) };
  }

  /** Deletes all local browser state. The browser must be stopped. */
  wipe(userId: string, profileId: string): void {
    const dir = this.path(userId, profileId);
    if (!existsSync(dir)) return;
    this.assertPrivate(dir);
    if (!existsSync(join(dir, MARKER))) {
      throw new NeiaError("PROFILE_UNSAFE", "Not a NEIA profile directory");
    }
    this.clearStaleLock(join(dir, LOCK));
    if (existsSync(join(dir, LOCK))) throw new NeiaError("PROFILE_LOCKED", "Stop the browser first");
    rmSync(dir, { recursive: true, force: true });
  }

  private assertNotPersonal(dir: string): void {
    // Either direction: inside a personal profile, or a parent that contains one.
    if (personalProfileDirs().some((p) => within(dir, p) || within(p, dir))) {
      throw new NeiaError("PROFILE_UNSAFE", "Refusing to use a personal browser profile path");
    }
  }

  private assertPrivate(dir: string): void {
    const stat = lstatSync(dir);
    if (stat.isSymbolicLink()) throw new NeiaError("PROFILE_UNSAFE", "Profile dir is a symlink");
    // Windows has no POSIX mode bits; it relies on the per-user directory ACL.
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
      throw new NeiaError("PROFILE_UNSAFE", "Profile dir is accessible to other users");
    }
  }

  private clearStaleLock(lock: string): void {
    if (!existsSync(lock)) return;
    const pid = Number(readFileSync(lock, "utf8"));
    if (!Number.isInteger(pid) || pid <= 0) return; // unreadable lock: fail closed
    try {
      process.kill(pid, 0);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ESRCH") unlinkSync(lock);
    }
  }
}
