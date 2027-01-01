// The small rules behind `npm run door-key`, kept apart so they can be tested.

/** The Workers that talk to the database. The test finds them again in the code, so none can be forgotten. */
export const DOOR_WORKERS = ['api', 'ai-tools', 'admin', 'jobs'];

/** A Worker's own name from its wrangler.jsonc (it changes when an app is named). */
export function workerName(text) {
  const m = /^\s*"name":\s*"([a-z0-9-]{1,63})"/m.exec(text);
  if (!m) throw new Error('no Worker name found');
  return m[1];
}

const check = (hash, tag) => {
  if (!/^[0-9a-f]{64}$/.test(hash) || !/^app-shell\/[0-9a-f]{32}$/.test(tag)) throw new Error('unexpected value');
};
/** Accept only this key. */
export function sqlOn(hash, tag) { check(hash, tag); return `select app_private.guard_door('{${hash}}', '{${tag}}');`; }
/** Accept this key beside the ones already accepted. */
export function sqlAdd(hash, tag) {
  check(hash, tag);
  return `select app_private.guard_door(door_hashes || '${hash}'::text, worker_tags || '${tag}'::text) from app_private.guard_state;`;
}
