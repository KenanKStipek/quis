// Incoming side: restore placeholders in replies — prose and tool-call arguments. Reasoning is
// never touched. Streaming holds text back only while a placeholder could still be forming
// (StreamRestorer); tool-call arguments are buffered whole, parsed, restored and re-serialized
// (JsonArgsRestorer) because textual replacement inside JSON text defeats the boundary rule.
// Both come from the call's `ReplyRestore`: only the placeholders this call emitted, with taint
// applied to tool-call arguments (§4.5).

import type { JsonArgsRestorer, ReplyRestore, StreamRestorer } from '@archangelmichael/aam';

import type { Content, GenerateResult, StreamPart } from './types.js';

/** Restores a call's arguments; the session remembers what the model wrote, for when the call comes back. */
function restoreCall(restore: ReplyRestore, call: { toolCallId: string; input: string }): string {
  const json = restore.toolArgs(call.toolCallId);
  json.push(call.input);
  return json.finish();
}

export function restoreGenerateResult(
  restore: ReplyRestore,
  result: GenerateResult,
): GenerateResult {
  if (restore.size === 0) {
    for (const part of result.content) if (part.type === 'tool-call') restoreCall(restore, part);
    return result; // nothing to restore, only to remember
  }
  const content = result.content.map((part): Content => {
    if (part.type === 'text') return { ...part, text: restore.text(part.text) };
    if (part.type === 'tool-call') return { ...part, input: restoreCall(restore, part) };
    return part;
  });
  return { ...result, content };
}

export function restoreStream(
  restore: ReplyRestore,
  source: ReadableStream<StreamPart>,
): ReadableStream<StreamPart> {
  if (restore.size === 0)
    return source.pipeThrough(
      new TransformStream<StreamPart, StreamPart>({
        transform(part, controller) {
          if (part.type === 'tool-call') restoreCall(restore, part);
          controller.enqueue(part);
        },
      }),
    );
  const text = new Map<string, StreamRestorer>();
  const tools = new Map<string, JsonArgsRestorer>();
  const open = (id: string) => {
    let r = text.get(id);
    if (!r) text.set(id, (r = restore.stream()));
    return r;
  };

  return source.pipeThrough(
    new TransformStream<StreamPart, StreamPart>({
      transform(part, controller) {
        switch (part.type) {
          case 'text-start':
            open(part.id);
            controller.enqueue(part);
            return;
          case 'text-delta': {
            const delta = open(part.id).push(part.delta);
            if (delta !== '') controller.enqueue({ ...part, delta });
            return;
          }
          case 'text-end': {
            const rest = open(part.id).finish();
            text.delete(part.id);
            if (rest !== '') controller.enqueue({ type: 'text-delta', id: part.id, delta: rest });
            controller.enqueue(part);
            return;
          }
          case 'tool-input-start':
            tools.set(part.id, restore.toolArgs(part.id));
            controller.enqueue(part);
            return;
          case 'tool-input-delta':
            if (tools.has(part.id)) tools.get(part.id)!.push(part.delta);
            else controller.enqueue(part);
            return;
          case 'tool-input-end': {
            const json = tools.get(part.id);
            tools.delete(part.id);
            if (json) {
              const input = json.finish();
              if (input !== '')
                controller.enqueue({ type: 'tool-input-delta', id: part.id, delta: input });
            }
            controller.enqueue(part);
            return;
          }
          case 'tool-call':
            controller.enqueue({ ...part, input: restoreCall(restore, part) });
            return;
          default:
            controller.enqueue(part); // reasoning-*, sources, files, metadata, finish, raw, error
        }
      },
      flush(controller) {
        // The stream ended without closing every block: release what was held back.
        for (const [id, r] of text) {
          const rest = r.finish();
          if (rest !== '') controller.enqueue({ type: 'text-delta', id, delta: rest });
        }
        for (const [id, json] of tools) {
          const input = json.finish();
          if (input !== '') controller.enqueue({ type: 'tool-input-delta', id, delta: input });
        }
      },
    }),
  );
}
