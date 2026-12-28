// The extension pi-subagents loads in every child of a protected pi session (src/subagents.ts): the
// default extension — the user's configuration, the bundled engine, judgment memory — in its
// subagent role. It judges and restores exactly as in the parent; it registers nothing (a nested
// child inherits its parent's requirement from pi-subagents) and blocks no launch; and when it can't
// protect the child (an invalid configuration, a hosted key missing) its `session_start` throws, so
// pi-subagents refuses the launch before the child's first prompt.

import { createAamExtension } from './extension.js';

export default createAamExtension({ role: 'subagent' });
