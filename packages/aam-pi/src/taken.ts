// The files a command names, read to see whether a password or key would go with it (docs/aam-plugin.md
// §4.5). pi runs in the person's terminal, as the command itself would; quis does the same for Claude Code
// (apps/aam/quis/src/taken.rs).
//
// "When a command that reaches the network names a file, Archangel Michael opens that file on this computer
// to look for passwords and keys. It keeps nothing of it and sends it nowhere." Only a regular file of at
// most `MAX_FILE`, nothing that waits (a pipe), nothing on another computer and nothing that iCloud would
// have to fetch first. A link counts as what it leads to.

import { constants, type Stats } from 'node:fs';
import { lstat, open, readdir, readlink } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

/** The most that is read of one file, and how many are read for one command. */
export const MAX_FILE = 1024 * 1024;
export const MAX_READ = 8;
/** The most links that are followed, one behind the other, and names of a folder that are looked at. */
const MAX_LINKS = 8;
const MAX_NAMES = 4096;

export interface Place {
  /** Where the command runs, if that is known. */
  cwd: string | undefined;
  /** The home folder (default: this user's). */
  home?: string;
}

/** `path` as a command names it; undefined where a part of it isn't known, or it lies on another computer. */
function whole(path: string, { cwd, home = homedir() }: Place): string | undefined {
  if (path === '' || path.includes('…') || path.includes('\0')) return undefined;
  let full: string;
  if (path === '~' || path.startsWith('~/')) full = join(home, path.slice(1));
  else if (path.startsWith('~') || path.startsWith('//')) return undefined;
  else if (isAbsolute(path)) full = path;
  else if (cwd === undefined) return undefined;
  else full = join(cwd, path);
  return isHere(full) ? full : undefined;
}

/** Whether a path is one of this computer's own disks: to look at another's would already reach it. */
const isHere = (path: string): boolean =>
  isAbsolute(path) && !/^\/(?:net|network|volumes|dev|proc)(?:\/|$)/i.test(resolve(path));

/** Where the links at `path` lead to, and what that is. */
async function followed(
  path: string,
): Promise<{ path: string; stats: Stats; linked: boolean } | undefined> {
  let at = path;
  for (let links = 0; links <= MAX_LINKS; links++) {
    const stats = await lstat(at);
    if (!stats.isSymbolicLink()) return { path: at, stats, linked: links > 0 };
    at = resolve(dirname(at), await readlink(at));
    if (!isHere(at)) return undefined;
  }
  return undefined;
}

/** Whether nothing of it is on this disk: iCloud would fetch it for whoever opens it. */
const isElsewhere = (stats: Stats): boolean =>
  process.platform === 'darwin' && stats.size > 0 && stats.blocks === 0;
const isSmall = (stats: Stats): boolean =>
  stats.isFile() && stats.size <= MAX_FILE && !isElsewhere(stats);

/**
 * What the file at `path` holds, as far as it may be opened. `secret`: it leads to a file that holds
 * secrets by its name or place (`isSecret`), which stays unread.
 */
export async function readTaken(
  path: string,
  place: Place & { isSecret: (path: string) => boolean },
): Promise<{ text: string } | { secret: true } | undefined> {
  const from = whole(path, place);
  if (from === undefined) return undefined;
  try {
    const found = await followed(from);
    if (found === undefined) return undefined;
    if (found.linked && place.isSecret(found.path)) return { secret: true };
    if (!isSmall(found.stats)) return undefined;
    // Opened without waiting, and looked at once more: it may be another one by now.
    const flags = constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW;
    const file = await open(found.path, flags);
    try {
      const now = await file.stat();
      if (!isSmall(now) || now.ino !== found.stats.ino || now.dev !== found.stats.dev)
        return undefined;
      const bytes = Buffer.alloc(MAX_FILE + 1);
      let size = 0;
      while (size < bytes.length) {
        const { bytesRead } = await file.read(bytes, size, bytes.length - size, size);
        if (bytesRead === 0) break;
        size += bytesRead;
      }
      const read = bytes.subarray(0, size);
      // Not a text, or one that has grown.
      return size > MAX_FILE || read.includes(0) ? undefined : { text: read.toString('utf8') };
    } finally {
      await file.close();
    }
  } catch {
    return undefined;
  }
}

/** The names of what lies directly in the folder at `path`, in order; none for what is no folder. */
export async function filesIn(path: string, place: Place): Promise<string[]> {
  const from = whole(path, place);
  if (from === undefined) return [];
  try {
    const found = await followed(from);
    if (found === undefined || !found.stats.isDirectory()) return [];
    return (await readdir(found.path)).sort().slice(0, MAX_NAMES);
  } catch {
    return [];
  }
}
