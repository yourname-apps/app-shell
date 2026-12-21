// Test-only: an in-memory stand-in for a Cloudflare KV namespace.
export class FakeKV {
  constructor() { this.m = new Map(); }
  #live(k) { const e = this.m.get(k); if (e && e.exp && Date.now() > e.exp) { this.m.delete(k); return null; } return e || null; }
  async get(k, opt) {
    const e = this.#live(k); if (!e) return null;
    const type = typeof opt === 'string' ? opt : opt && opt.type;
    if (type === 'json') return JSON.parse(e.v);
    if (type === 'arrayBuffer') return new TextEncoder().encode(e.v).buffer;
    return e.v;
  }
  async getWithMetadata(k, opt) { const value = await this.get(k, opt); const e = this.#live(k); return { value, metadata: e ? e.md ?? null : null }; }
  async put(k, v, opt = {}) {
    if (typeof v !== 'string') v = new TextDecoder().decode(v);
    const exp = opt.expirationTtl ? Date.now() + opt.expirationTtl * 1000 : opt.expiration ? opt.expiration * 1000 : null;
    this.m.set(k, { v, md: opt.metadata, exp });
  }
  async delete(k) { this.m.delete(k); }
  async list(opt = {}) {
    const p = opt.prefix || '';
    const keys = [...this.m.keys()].filter((k) => k.startsWith(p) && this.#live(k)).sort()
      .map((name) => ({ name, metadata: this.m.get(name).md }));
    return { keys, list_complete: true, cursor: '' };
  }
}
