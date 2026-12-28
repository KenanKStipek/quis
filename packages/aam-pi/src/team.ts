// The team this computer follows, for the pi sessions of this process. The local quis knows it (`quis
// team engine`, packages/aam's team-node.ts): it is asked at each session's start and every five minutes
// while one runs. One look serves the whole process, foreground subagents included; a background child is a
// process of its own and asks the same quis, which asks the gate for all of them together.
//
// - No quis that knows teams, or one that says "no team": pi goes on by the person's own settings.
// - A quis that falls silent, or is gone, after it answered in this process: its last answer stays.
// - A quis that knows teams and has given no answer yet. Where its place for a team has no `joined.json`, this
//   computer is in none, and nobody waits for it. Where it has, nobody knows what holds here: that is a
//   check that can't be made, so `fail_mode` decides (closed: nothing is sent), and quis is asked again
//   before a send.
//
// RADIOACTIVE: the answer holds the team's own words. They stay in private fields of this one object.

import type { FailMode } from '@archangelmichael/aam';
import type { TeamAnswer, TeamOptions, TeamSay } from '@archangelmichael/aam/node';

/** How often quis is asked while a session runs (`sync_seconds` of conformance/aam/team.json). */
export const TEAM_EVERY_MS = 300_000;
/** How long a session's start waits for the answer; without one the first send waits. */
export const TEAM_START_WAIT_MS = 2_000;
/** How soon quis is asked again when it never answered, or lets nothing be sent: for a send that is refused until then… */
const AGAIN_CLOSED_MS = 3_000;
/** …and for one that goes out anyway (`fail_mode: open`). */
const AGAIN_OPEN_MS = 60_000;

export interface PiTeamOptions {
  /** The quis to ask: a path; null asks none. Default: the first in its install places that knows teams. */
  quis?: string | null;
  /** How often it is asked while a session runs (tests; default five minutes). */
  everyMs?: number;
  /** How long it may take (tests; default 5 s). */
  timeoutMs?: number;
  /** Where quis keeps what a team asks (tests; default `~/.config/quis/team`): looked at, never read. */
  folder?: string;
}

/** What holds in this process. */
export type Standing =
  { readonly is: 'alone' } | Exclude<TeamAnswer, { is: 'no_team' }> | { readonly is: 'unknown' };

/** Why nothing is sent while nobody knows what holds. */
export const UNKNOWN_REASON =
  'quis didn’t say whether this computer follows a team. Run quis team in a terminal, then try again.';

export class Team {
  /** What quis said last. */
  #said: TeamAnswer | undefined;
  /** How the last look came out. */
  #look: 'none' | 'answered' | 'no_quis' | 'silent' = 'none';
  #asking: Promise<void> | undefined;
  #askedAt = 0;
  #timer: ReturnType<typeof setInterval> | undefined;
  readonly #followers = new Set<() => void>();
  /** The ids of what this process has shown. */
  readonly #shown = new Set<string>();
  /** quis's place for a team said that this computer may be in one, at the last look. */
  #maybe = false;
  readonly #folder: string | undefined;
  readonly #options: TeamOptions;
  readonly #everyMs: number;

  constructor(options: PiTeamOptions) {
    this.#options = { quis: options.quis, timeoutMs: options.timeoutMs };
    this.#folder = options.folder;
    this.#everyMs = options.everyMs ?? TEAM_EVERY_MS;
  }

  /** Call `changed` after each answer, until the function it returns is called. */
  follow(changed: () => void): () => void {
    this.#followers.add(changed);
    if (this.#timer === undefined) {
      this.#timer = setInterval(() => void this.ask(), this.#everyMs);
      this.#timer.unref?.();
    }
    return () => {
      this.#followers.delete(changed);
      if (this.#followers.size > 0) return;
      clearInterval(this.#timer);
      this.#timer = undefined;
    };
  }

  /** Ask quis now, or wait for the answer that is on its way. Never rejects. */
  ask(): Promise<void> {
    this.#asking ??= this.#ask().finally(() => {
      this.#asking = undefined;
      this.#askedAt = Date.now();
      for (const changed of this.#followers) changed();
    });
    return this.#asking;
  }

  async #ask(): Promise<void> {
    try {
      const { askTeam } = await import('@archangelmichael/aam/node');
      const look = await askTeam(this.#options);
      this.#look = look.is === 'no_quis' || look.is === 'silent' ? look.is : 'answered';
      if (look.is !== 'no_quis' && look.is !== 'silent') this.#said = look;
    } catch {
      this.#look = 'silent';
    }
  }

  /**
   * Before a send: until quis has answered once, wait for it, and ask again when the last time is a while
   * ago. Only where this computer may be in a team: a slow quis costs nobody else anything. The same while
   * quis says that nothing may be sent: its person may have mended that since.
   */
  async settled(failMode: FailMode): Promise<void> {
    if (this.#said?.is === 'refused') {
      if (this.#asking !== undefined || Date.now() - this.#askedAt >= AGAIN_CLOSED_MS)
        await this.ask();
      return;
    }
    if (this.#said !== undefined || (this.#look === 'no_quis' && this.#asking === undefined))
      return;
    if (!(await this.mayBeInOne())) return;
    const again = failMode === 'open' ? AGAIN_OPEN_MS : AGAIN_CLOSED_MS;
    if (this.#asking !== undefined || Date.now() - this.#askedAt >= again) await this.ask();
  }

  /** Whether this computer may be in a team, for when quis hasn't said. */
  async mayBeInOne(): Promise<boolean> {
    const { isInTeamMaybe, teamFolder } = await import('@archangelmichael/aam/node');
    this.#maybe = isInTeamMaybe(this.#folder ?? teamFolder());
    return this.#maybe;
  }

  standing(): Standing {
    if (this.#said !== undefined) return this.#said.is === 'no_team' ? { is: 'alone' } : this.#said;
    return this.#look !== 'no_quis' && this.#maybe ? { is: 'unknown' } : { is: 'alone' };
  }

  /** What the person hasn't been shown yet: each is handed out once. */
  toSay(): TeamSay[] {
    const say = (this.#said?.say ?? []).filter((s) => !this.#shown.has(s.id));
    for (const s of say) this.#shown.add(s.id);
    return say;
  }

  /** They have read it. Where quis can't note that, the next pi shows it once more. */
  async told(id: string): Promise<void> {
    const { toldTeam } = await import('@archangelmichael/aam/node');
    await toldTeam(id, this.#options);
  }

  /** `/aam`'s line. */
  line(): string {
    const quiet =
      this.#look === 'answered' ? '' : '; quis didn’t answer the last time, so the last ones stay';
    const now = this.standing();
    switch (now.is) {
      case 'followed':
        return `Team: this session keeps your team’s guardrails (quis team shows them)${quiet}`;
      case 'refused':
        return `Team: ${now.reason}`;
      case 'unknown':
        return `Team: ${UNKNOWN_REASON}`;
      default:
        return this.#look === 'no_quis'
          ? 'Team: none; there is no quis here that knows teams'
          : 'Team: none';
    }
  }
}

/** One for each quis that is named (tests), else one for the process, whichever copy of aam-pi asks. */
const TEAMS = Symbol.for('archangel-michael.aam-pi.team.v1');
export function teamOfThisProcess(options: PiTeamOptions): Team {
  const root = globalThis as Record<symbol, unknown>;
  const teams = (root[TEAMS] ??= new Map<string, Team>()) as Map<string, Team>;
  const key = options.quis === undefined ? '' : String(options.quis);
  let team = teams.get(key);
  if (team === undefined) {
    team = new Team(options);
    teams.set(key, team);
  }
  return team;
}
