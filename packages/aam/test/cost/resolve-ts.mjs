// Lets plain node run the TypeScript sources for the cost cases: a relative `./x.js` import resolves
// to `./x.ts` when that is the file there, and `.ts` files load through the workspace's own
// TypeScript 6 (`transpileModule`: types dropped, parameter properties kept). TypeScript 7 has no
// compiler API for JavaScript to call yet, so TypeScript 6 is installed beside it until 7.1.
import { existsSync, readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';
import ts from '@typescript/typescript6';

registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith('.') && specifier.endsWith('.js') && context.parentURL) {
      const file = new URL(`${specifier.slice(0, -3)}.ts`, context.parentURL);
      if (existsSync(fileURLToPath(file))) return next(file.href, context);
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (!url.startsWith('file:') || !url.endsWith('.ts')) return next(url, context);
    const source = readFileSync(fileURLToPath(url), 'utf8');
    const { outputText } = ts.transpileModule(source, {
      fileName: fileURLToPath(url),
      compilerOptions: {
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
        verbatimModuleSyntax: false,
      },
    });
    return { format: 'module', source: outputText, shortCircuit: true };
  },
});
