// The quis plugin's contract: the values its mod keeps in the session's
// $.state. The highest placeholder number of each category a quis sidecar
// issued (SECRET: 3), names and counts only, never a value or a literal's
// number. (`highest`, which an older mod wrote from every text it passed on,
// is read once, at the upgrade, as a floor.)
export type QuisMarks = { [category: string]: number };
// The placeholder names in texts the mod passed on outside the transcript
// (tool descriptions, context blocks, attachments), in categories the engine
// can emit only, as category and numbers (SECRET: [2, 5]): never a word of text.
export type QuisNames = { [category: string]: number[] };
// What quis said when the session started: the reason it stands aside
// (protected_host, excluded_dir, paused), or null when it protects.
export type QuisStart = { aside: string | null };

declare module 'claude-code' {
  interface PluginState {
    quis: { issued: QuisMarks; names: QuisNames; highest?: QuisMarks; start: QuisStart };
  }
}
