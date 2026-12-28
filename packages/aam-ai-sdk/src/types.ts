// Types derived from the installed `ai` major (v7, language model spec v4), so this package
// needs no direct dependency on @ai-sdk/provider.

import type { LanguageModelMiddleware } from 'ai';

export type Middleware = LanguageModelMiddleware;
export type CallOptions = Parameters<NonNullable<Middleware['transformParams']>>[0]['params'];
export type Prompt = CallOptions['prompt'];
export type Message = Prompt[number];
export type GenerateResult = Awaited<ReturnType<NonNullable<Middleware['wrapGenerate']>>>;
export type StreamResult = Awaited<ReturnType<NonNullable<Middleware['wrapStream']>>>;
export type StreamPart = StreamResult['stream'] extends ReadableStream<infer P> ? P : never;
export type Content = GenerateResult['content'][number];
