Hook inputs as Claude Code sends them on stdin, copied from the hooks reference
(https://code.claude.com/docs/en/hooks, read 2026-10-07) and, for tool output shapes, from
`sdk-tools.d.ts` in `@anthropic-ai/claude-code` 2.1.292. Tests replace the prompt, tool input
or tool response with their own fake values; paths are illustrative.
