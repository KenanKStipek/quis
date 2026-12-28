// gate-core's removable invisibles, shared by the term check (members.ts) and the placeholder scan
// (session.ts).

/**
 * gate-core's `normalize::is_invisible` (Unicode 16), the characters the engine removes before it
 * matches terms: every Default_Ignorable_Code_Point and every format character (Cf) other than the
 * visible prepended concatenation marks.
 */
export const REMOVED_BEFORE_MATCHING =
  // A set of single code points by design: the variation selectors and other combining marks in it
  // are matched one by one, never as part of a sequence.
  // oxlint-disable-next-line no-misleading-character-class
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFFB\u{13430}-\u{1343F}\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;
