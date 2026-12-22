// Prints an ALTER ROLE statement that sets a Postgres login password as a SCRAM-SHA-256 hash,
// so the password itself never appears in the SQL Editor, its history, or a migration.
// Usage (PowerShell): the password comes from a hidden prompt via an environment variable:
//   $s = Read-Host 'Password' -AsSecureString; $env:ROLE_PASSWORD = [Net.NetworkCredential]::new('', $s).Password
//   node scripts/role-password-hash.mjs backup_reader | Set-Clipboard; Remove-Item Env:ROLE_PASSWORD
// Then paste into the Supabase SQL Editor and run. Postgres stores the hash as given.
import { randomBytes, pbkdf2Sync, createHmac, createHash } from 'node:crypto';

const role = process.argv[2];
const password = process.env.ROLE_PASSWORD;
if (!/^[a-z_][a-z0-9_]{0,62}$/.test(role || '')) { console.error('Give the role name, e.g. backup_reader'); process.exit(1); }
if (!password || password.length < 24) { console.error('Set ROLE_PASSWORD to a generated password of at least 24 characters.'); process.exit(1); }

const iterations = 4096;                       // Postgres' default for SCRAM-SHA-256
const salt = randomBytes(16);
const salted = pbkdf2Sync(password.normalize('NFKC'), salt, iterations, 32, 'sha256');
const hmac = (key, text) => createHmac('sha256', key).update(text).digest();
const storedKey = createHash('sha256').update(hmac(salted, 'Client Key')).digest();
const serverKey = hmac(salted, 'Server Key');
const verifier = `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${storedKey.toString('base64')}:${serverKey.toString('base64')}`;
console.log(`alter role ${role} with password '${verifier}';`);
