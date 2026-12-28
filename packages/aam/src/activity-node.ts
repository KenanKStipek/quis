// The recorder of what AAM did on this machine (`activity.ts`), for Node: one live file per process
// and lines per UTC day, in quis's own folder, which `quis activity` and the desktop app read.
//
// Recording never slows, blocks or fails a judgment: a note changes memory only, the disk work is
// asynchronous, and every failure is silent; what can't be written is dropped. Folders are 0700 and
// files 0600, this user's own: a link in the place of one, another owner or wider rights, and
// nothing is written there.
//
// One recorder a process, whoever asks (`activityRecorder`): pi loads an extension anew for each
// subagent in its own process, and one process has one live file.

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import type { Stats } from 'node:fs';
import * as fsp from 'node:fs/promises';
import { userInfo } from 'node:os';
import { basename, dirname, isAbsolute, join } from 'node:path';

import {
  Book,
  dayGoes,
  dayStart,
  timeText,
  type ActivityTool,
  type Line,
  type Note,
} from './activity.js';

/** The variable that moves the folder (tests always set it), and the one that turns recording off. */
export const ACTIVITY_DIR_ENV = 'QUIS_ACTIVITY_DIR';
export const ACTIVITY_ENV = 'QUIS_ACTIVITY';

/** The live file is replaced at most this often. */
const LIVE_EVERY_MS = 1_000;
/** One that can't be replaced is tried again after twice as long each time, up to this. */
const LIVE_RETRY_MS = 60_000;
/** The disk is touched at most this often. */
const REST_MS = 100;
/** The longest sleep, to notice midnight. */
const LONGEST_MS = 3_600_000;

/** Whether `QUIS_ACTIVITY` turns counting off: set to anything but `1`, `true`, `on` or `yes`. */
export function activitySwitchedOff(env: NodeJS.ProcessEnv = process.env): boolean {
  return !['', '1', 'true', 'on', 'yes'].includes(env[ACTIVITY_ENV]?.trim().toLowerCase() ?? '');
}

/** Where to count, or undefined when `QUIS_ACTIVITY` turns it off or there is no place. */
export function activityDir(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return activitySwitchedOff(env) ? undefined : activityPlace(env);
}

/**
 * Where this machine's counts are, on or off; undefined without a place: `QUIS_ACTIVITY_DIR` (an
 * absolute path, else none), else quis's folder under `HOME`. Under vitest never the real home's.
 */
export function activityPlace(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const set = env[ACTIVITY_DIR_ENV];
  if (set !== undefined && set !== '') return isAbsolute(set) ? set : undefined;
  const home = env.HOME;
  if (home === undefined || !isAbsolute(home)) return undefined;
  if (process.env.VITEST !== undefined && systemHome() === home) return undefined;
  if (process.platform === 'darwin')
    return join(home, 'Library/Application Support/app.archangelmichael/activity');
  if (process.platform === 'win32') return undefined; // its folders' rights aren't checked yet
  const state = env.XDG_STATE_HOME;
  return state !== undefined && isAbsolute(state)
    ? join(state, 'quis/activity')
    : join(home, '.local/state/quis/activity');
}

function systemHome(): string | undefined {
  try {
    return userInfo().homedir;
  } catch {
    return undefined;
  }
}

/**
 * Whether the config file that can't be used (`loadConfig` threw) turns counting off all the same:
 * its text says `local: false` somewhere, or can't be read.
 */
export async function brokenConfigTurnsOff(path: string | undefined): Promise<boolean> {
  if (path === undefined) return false;
  try {
    return /local["']?[ \t]*:\s*false/i.test(await fsp.readFile(path, 'utf8'));
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== 'ENOENT';
  }
}

/** This user's own, and closed to everyone else. */
const isPrivate = (s: Stats): boolean => s.uid === process.geteuid?.() && (s.mode & 0o077) === 0;

/**
 * This user's own folder, which nobody else can change (others may read it): what is over is deleted there
 * too, though nothing is written there any more.
 */
const isOurs = (s: Stats): boolean =>
  s.isDirectory() && s.uid === process.geteuid?.() && (s.mode & 0o022) === 0;

/** The folder `path` is there (made now, if it wasn't) and may be written to; whether it was made. */
async function folder(path: string, recursive = false): Promise<{ made: boolean } | undefined> {
  let made = false;
  try {
    made = (await fsp.mkdir(path, { mode: 0o700, recursive })) !== undefined;
    if (!recursive) made = true;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') return undefined;
  }
  const s = await fsp.lstat(path);
  return s.isDirectory() && isPrivate(s) ? { made } : undefined;
}

const APPEND =
  constants.O_RDWR |
  constants.O_APPEND |
  constants.O_CREAT |
  constants.O_NOFOLLOW |
  constants.O_NONBLOCK;
const CREATE = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;

const mayWrite = (s: Stats): boolean => s.isFile() && s.nlink === 1 && isPrivate(s);

/** The names of quis's own folder, which holds this one (`activityPlace`). */
const OWN: readonly string[] = ['app.archangelmichael', 'quis'];

/** The folder as the recorder writes it. */
class Files {
  constructor(
    readonly dir: string,
    readonly stem: string,
  ) {}

  /**
   * Whether quis's own folder, if this one is in it, may be gone through: it is one of this user's
   * that nobody else writes to (no link), or isn't there yet.
   */
  #mayEnter(): boolean {
    const own = dirname(this.dir);
    if (!OWN.includes(basename(own))) return true;
    const s = lstatSync(own, { throwIfNoEntry: false });
    if (s === undefined) return true;
    return isOurs(s);
  }

  /** Append each line to the process's file of its day, in one write. */
  async append(lines: readonly Line[]): Promise<void> {
    if (!this.#mayEnter() || !(await folder(this.dir, true))) return;
    if (!(await folder(join(this.dir, 'days')))) return;
    for (let i = 0; i < lines.length;) {
      const { day } = lines[i];
      const until = lines.findIndex((l, n) => n > i && l.day !== day);
      const ofDay = lines.slice(i, until < 0 ? undefined : until);
      i += ofDay.length;
      if (!(await folder(join(this.dir, 'days', day)))) continue;
      const file = await fsp.open(join(this.dir, 'days', day, `${this.stem}.jsonl`), APPEND, 0o600);
      try {
        const s = await file.stat();
        if (!mayWrite(s)) continue;
        // A line cut short by a full disk or a crash: the next one begins on a line of its own.
        const last = Buffer.alloc(1, '\n');
        if (s.size > 0) await file.read(last, 0, 1, s.size - 1);
        if (last[0] !== 0x0a) await file.write('\n');
        for (const { text } of ofDay) {
          const { bytesWritten } = await file.write(text);
          if (bytesWritten !== text.length) return; // the disk is full (a line is ASCII)
        }
      } finally {
        await file.close();
      }
    }
  }

  /** Replace the live file, whole or not at all; whether it was. */
  async show(content: string): Promise<boolean> {
    const live = join(this.dir, 'live');
    if (!this.#mayEnter() || !(await folder(this.dir, true))) return false;
    if (!(await folder(live))) return false;
    const made = join(live, `${this.stem}.tmp`);
    await fsp.rm(made, { force: true });
    const file = await fsp.open(made, CREATE, 0o600);
    try {
      await file.writeFile(content);
    } finally {
      await file.close();
    }
    await fsp.rename(made, join(live, `${this.stem}.json`));
    return true;
  }

  /** Remove the live file, even from a folder that has been opened to others since. */
  async hide(): Promise<void> {
    if (!this.#mayEnter()) return;
    for (const path of [this.dir, join(this.dir, 'live')]) {
      const s = await fsp.lstat(path);
      if (!s.isDirectory() || s.uid !== process.geteuid?.()) return;
    }
    await fsp.rm(join(this.dir, 'live', `${this.stem}.json`), { force: true });
  }

  /**
   * Delete the days that are over on `today` (null: every day), and the live files of processes that
   * are gone.
   */
  async sweep(today: string | null): Promise<void> {
    const mine = async (path: string) => isOurs(await fsp.lstat(path));
    if (!this.#mayEnter() || !(await mine(this.dir))) return;
    const days = join(this.dir, 'days');
    if (await mine(days).catch(() => false))
      for (const name of await fsp.readdir(days))
        if (today === null ? dayStart(name) !== undefined : dayGoes(name, today)) {
          // A link in a day's place goes itself, never what it points to.
          await fsp.rm(join(days, name), { recursive: true, force: true }).catch(() => {});
        }
    const live = join(this.dir, 'live');
    if (await mine(live).catch(() => false))
      for (const name of await fsp.readdir(live)) {
        // Whether another process that runs took the pid since is quis's to tell (it can read a start).
        const pid = /^([1-9][0-9]*)-[0-9]+\.(json|tmp)$/.exec(name)?.[1];
        if (pid !== undefined && !runs(Number(pid)))
          await fsp.rm(join(live, name), { force: true }).catch(() => {});
      }
  }

  /** Counting is turned off: every day goes, and the folders when nothing else is in them. */
  async forget(): Promise<void> {
    if (!this.#mayEnter()) return;
    await this.sweep(null);
    for (const dir of [join(this.dir, 'days'), join(this.dir, 'live'), this.dir])
      await fsp.rmdir(dir).catch(() => {}); // only an empty one goes
  }

  /** The last lines and the end of the live file, at the process's end, which waits for no promise. */
  finish(lines: readonly Line[]): void {
    if (!this.#mayEnter()) return;
    const mine = (path: string) => {
      const s = lstatSync(path);
      return s.isDirectory() && isPrivate(s);
    };
    try {
      if (mine(this.dir) && mine(join(this.dir, 'live')))
        unlinkSync(join(this.dir, 'live', `${this.stem}.json`));
    } catch {
      // There was none.
    }
    for (const { day, text } of lines) {
      const dir = join(this.dir, 'days', day);
      for (const path of [this.dir, join(this.dir, 'days'), dir]) {
        mkdirSync(path, { mode: 0o700, recursive: true });
        if (!mine(path)) return;
      }
      const fd = openSync(join(dir, `${this.stem}.jsonl`), APPEND, 0o600);
      try {
        if (mayWrite(fstatSync(fd))) writeSync(fd, text);
      } finally {
        closeSync(fd);
      }
    }
  }
}

/** Whether a process with this id runs. */
function runs(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

const now = (): number => Math.floor(Date.now() / 1000);

/** One process's recorder. */
export class ActivityRecorder {
  readonly dir: string;
  readonly #files: Files;
  readonly #book: Book;
  #conversations = 0;
  #timer: NodeJS.Timeout | undefined;
  #working: Promise<void> | undefined;
  #today = '';
  #shown: string | null = null;
  #shownAt = -Infinity;
  #every = LIVE_EVERY_MS;
  #news = true;
  #ended = false;

  constructor(dir: string, tool: ActivityTool) {
    this.dir = dir;
    // When the process began: as close as Node can say.
    const start = Math.floor(performance.timeOrigin / 1000);
    this.#files = new Files(dir, `${process.pid}-${start}`);
    this.#book = new Book(tool, process.pid, start, now());
    process.once('exit', () => this.#exit());
    this.#wake(0);
  }

  /** A number for a new conversation, to tell this process's apart (in memory only). */
  conversation(): number {
    this.#conversations += 1;
    return this.#conversations;
  }

  /** Note what happened now in `conversation` of `tool`. Never throws, never touches the disk. */
  note(conversation: number, tool: ActivityTool, notes: readonly Note[]): void {
    if (this.#ended) return;
    const at = now();
    for (const note of notes) this.#book.note(at, conversation, tool, note);
    if (this.#news || notes.length === 0) return;
    this.#news = true;
    if (this.#working === undefined) this.#wake(0);
  }

  /** What was noted is written now: the lines as they are, and the live file, however recent. */
  async flush(): Promise<void> {
    await this.#working;
    this.#shownAt = -Infinity;
    this.#work();
    await this.#working;
  }

  #wake(ms: number): void {
    clearTimeout(this.#timer);
    this.#timer = setTimeout(() => this.#work(), ms);
    this.#timer.unref();
  }

  /** Write what is there, then sleep until there is news, a minute is over or a day begins. */
  #work(): void {
    if (this.#ended || this.#working !== undefined) return;
    this.#news = false;
    this.#working = this.#write()
      .catch(() => {})
      .then(() => {
        this.#working = undefined;
        const t = Date.now();
        const left = (of: number) => of - (t % of);
        let sleep = Math.min(LONGEST_MS, left(86_400_000));
        if (this.#book.isAdding) sleep = Math.min(sleep, left(60_000));
        if (this.#book.live() !== this.#shown)
          sleep = Math.min(sleep, this.#shownAt + this.#every - performance.now());
        if (this.#news) sleep = 0;
        if (!this.#ended) this.#wake(Math.max(sleep, REST_MS));
      });
  }

  async #write(): Promise<void> {
    const at = now();
    this.#book.tick(at);
    const lines = this.#book.takeLines();
    if (lines.length > 0) await this.#files.append(lines).catch(() => {});
    const live = this.#book.live();
    if (live !== null && live !== this.#shown && performance.now() - this.#shownAt >= this.#every) {
      const written = await this.#files.show(live).catch(() => false);
      // No file says less than one that is out of date.
      if (!written) await this.#files.hide().catch(() => {});
      this.#every = written ? LIVE_EVERY_MS : Math.min(this.#every * 2, LIVE_RETRY_MS);
      this.#shown = written ? live : null;
      this.#shownAt = performance.now();
    }
    const today = timeText(at).slice(0, 10);
    if (today !== this.#today) {
      this.#today = today;
      await this.#files.sweep(today).catch(() => {});
    }
  }

  #exit(): void {
    this.#ended = true;
    clearTimeout(this.#timer);
    this.#book.end(now());
    try {
      this.#files.finish(this.#book.takeLines());
    } catch {
      // Silent, as everything here.
    }
  }
}

/**
 * Delete what is over in `dir`: the days past their 30, or with `forget` (the config turns counting off) all
 * of it. For a start that doesn't record; a recorder does it itself. Never throws.
 */
export async function tidyActivity(dir: string, forget = false): Promise<void> {
  const files = new Files(dir, '');
  await (forget ? files.forget() : files.sweep(timeText(now()).slice(0, 10))).catch(() => {});
}

const SHARED = Symbol.for('app.archangelmichael.activity/1');

/** This process's recorder in `dir`, made the first time it is asked for. */
export function activityRecorder(dir: string, tool: ActivityTool): ActivityRecorder {
  const shared = globalThis as { [SHARED]?: Map<string, ActivityRecorder> };
  const all = (shared[SHARED] ??= new Map<string, ActivityRecorder>());
  let recorder = all.get(dir);
  if (recorder === undefined) {
    recorder = new ActivityRecorder(dir, tool);
    all.set(dir, recorder);
  }
  return recorder;
}
