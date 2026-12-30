// The door key (Phase 10, checklist rows D1 and D7). Used by every Worker that talks to the database.
//
// Only our Workers hold DOOR_KEY, a long random secret. The database refuses every Data API request
// that doesn't show it (gate.check in the guard migration), so a stolen password or a forged sign-in
// token is useless from anywhere else. It is not an elliptic-curve or RSA key, so a weakness found in
// those doesn't touch it.
//   - doorHeaders:   goes ONLY to the Data API (/rest/v1/...). Never to another address, never in a log.
//   - signInHeaders: when a Worker signs in with its service account, it says who it is with a label
//                    made FROM the key (not the key itself). A sign-in without the label is someone else
//                    using a stolen password, and the guard raises the alarm.
// Without DOOR_KEY both are empty and everything works as before (local tests, a new app before setup).
// Create or change the key with `npm run door-key`.

const hex = async (text) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))]
  .map((b) => b.toString(16).padStart(2, '0')).join('');

/** What the database keeps to recognise the key. */
export const doorHash = (key) => hex(key);
/** The sign-in label. Knowing it doesn't reveal the key, and it opens nothing. */
export const doorTag = async (key) => `app-shell/${(await hex(`sign-in:${key}`)).slice(0, 32)}`;

export const doorHeaders = (env) => (env.DOOR_KEY ? { 'x-door-key': env.DOOR_KEY } : {});
export const signInHeaders = async (env) => (env.DOOR_KEY ? { 'user-agent': await doorTag(env.DOOR_KEY) } : {});
