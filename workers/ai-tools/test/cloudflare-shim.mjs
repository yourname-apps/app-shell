// Test-only: lets Node load code that imports "cloudflare:workers" (the OAuth library does).
// Used with: node --import ./workers/ai-tools/test/cloudflare-shim.mjs --test ...
import { register } from 'node:module';
register('data:text/javascript,' + encodeURIComponent(`
export async function resolve(specifier, context, next) {
  if (specifier === 'cloudflare:workers') {
    return { url: 'data:text/javascript,export class WorkerEntrypoint { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }', shortCircuit: true };
  }
  return next(specifier, context);
}`));
