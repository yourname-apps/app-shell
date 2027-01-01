# Shared

`door.js`: the door key, used by the API, AI tools, admin kit and jobs Workers. It is here, once, because all
four must send exactly the same thing. Its tests are in `scripts/test/door.test.mjs`.

Otherwise each Worker holds its own copy of the little it needs, so each can be read, tested and
deployed alone. Code moves here only when several Workers need the same piece.

No secrets and no app-specific code here.
