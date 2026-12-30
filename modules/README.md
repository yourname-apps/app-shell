# Optional modules

Each module is off by default. Payments is built, and each app turns it on in its own
`shell.local.json`. The home server isn't built yet.
A module that is off deploys nothing and holds no keys, so it adds no attack surface.
Each module mirrors the main layout: its own workers, database files, tests and README.
