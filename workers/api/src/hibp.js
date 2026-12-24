// Leaked-password check (S9) with the free Pwned Passwords range API (k-anonymity):
// only the first 5 characters of the password's SHA-1 hash leave the Worker, never the password,
// and "Add-Padding" hides how many matches came back. Supabase's own check needs the Pro plan.

export class CheckUnavailable extends Error {}

/** true if the password appears in known data breaches. Throws CheckUnavailable if the list can't be reached. */
export async function isLeaked(password) {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hex.slice(0, 5);
  const suffix = hex.slice(5);
  let r;
  try {
    r = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'add-padding': 'true' } });
  } catch { throw new CheckUnavailable(); }
  if (!r.ok) throw new CheckUnavailable();
  const body = await r.text();
  for (const line of body.split('\n')) {
    const [s, count] = line.trim().split(':');
    if (s === suffix && Number(count) > 0) return true;     // padding lines have count 0
  }
  return false;
}
