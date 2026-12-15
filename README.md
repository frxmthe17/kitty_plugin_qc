# kitty_plugin_qc — qc

SSH connections, tunnels (daemon), quick commands and passwords — without leaving the terminal.
Menu: kitty — `Ctrl+Shift+M`, bash in any terminal (Konsole) — `Ctrl+G`.
The menu opens as a window centered on screen, on top of everything (a kitty panel; needs kitty and a graphical session,
otherwise it opens below the prompt). `qc config menu.window popup|inline|full`, `qc config menu.size 110x32`
(for kitty, after changing it run `qc setup` or reload the block in kitty.conf).

Connections, tunnels and commands look like folders and files: Enter / → — open a folder, ← / Backspace — back,
search looks in the current folder and below.
- `Ctrl+E` — edit in vim (an entry — cursor on its line; a folder — its files), `Ctrl+N` — new entry in the folder.
- Connections show who you log in as: Login — the login of the server and where it comes from
  (`alice · mine`, `alice · system`; dim — no login written: ssh's default), Via — the jump host or
  hop with its login (`me@bastion (hop)`). `Ctrl+E` on an entry opens only its own file.
  `qc ssh` prints the chain of logins before connecting.
  After you exit, the file is checked: on an error it offers to reopen the file at that line; if all is well —
  a commit in `~/qc`. Editor: `qc config edit.editor <command>`, otherwise `$VISUAL`/`$EDITOR`/vim.
- Commands: one file = one command — `commands/<folder>/<name>.toml` (`title`, `run`, `tags`, `description`).
  `Ctrl+N` asks for the name and creates the file in the current folder.
- Tunnels: `Ctrl+U` — start, `Ctrl+D` — stop (the tunnel under the cursor or the whole folder), Enter — toggle.
  A tunnel with only `via` (no `local`/`remote`) keeps that server's connection open in the background:
  `ssh`, `scp` and jumps through it reuse it (an ssh master socket), so there is no new login or password prompt.
- A bastion that forbids port forwarding breaks `jump` (ProxyJump). Give the server `hop = "<bastion>"` instead:
  qc logs in to the bastion and runs `ssh -t <login>@<host>` there (login and port of the server).
  It is an interactive login only — no tunnels, `scp` or jumps through such a server; the password of the second
  hop is typed by hand. A hop may itself be reached by hop (`db` hop `app`, `app` hop `bastion`): qc nests the
  commands — `ssh -t app 'ssh -t db'` on the bastion.

## Keys
The footer shows only the main keys: Enter open, Ctrl+E edit, Esc quit; Tunnels also Ctrl+U start / Ctrl+D stop;
Passwords also Ctrl+P set password; in a password view `1` login, `2` password, `3` address, Esc close (Ctrl+S
confirm appears when an address changed). The others work but are not in the footer; each tab's header lists them:
Tab / F1–F6 switch tabs, Ctrl+N new entry, Ctrl+S sync, Ctrl+R restart a tunnel (show a password in the view),
Ctrl+L tunnel log (lock the vault in Passwords), Ctrl+T type the password into the kitty window,
Ctrl+K make a server's login mine, Ctrl+O make it shared.

## Deploy
The Deploy tab runs scripts you used to type by hand: `deploy/<folder>/<name>.toml`, one file = one deploy.
Steps run one after another — on this computer (`local = "…"`) or on a server from `ssh/` (`on = "server"`,
`run = "…"`); the first failing step stops the deploy, `confirm = "…"` asks before a step. Every step gets a real
terminal (progress bars, questions, Ctrl+C work), and the whole output goes to `~/.local/state/qc/deploy/<name>-<time>.log`.
`{{var}}` comes from `[vars]` (built in: `{{tmp}}` — a temp folder here, `{{stamp}}`, `{{name}}`); a file whose name
starts with `_` is a template: `template = "_common"` takes its vars and steps, so several deploys share one script.

sudo: the server's `sudo_password` — qc types it at the first sudo prompt of each step
(after a short pause, so the prompt has switched echo off; it never appears in the log). If sudo rejects it,
it is not sent again — you type it. Without a `sudo_password` you just type it yourself.
In kitty Enter opens the deploy in a new tab; in bash the menu puts `qc deploy <name>` on the command line.

## Installation
```
pipx install git+https://github.com/frxmthe17/kitty_plugin_qc.git
qc setup [data-repo-url]
```
`qc setup` installs systemd services (`qcd` — tunnels, `qc-sync.timer` — data sync),
an `Include` in `~/.ssh/config`, hotkeys in `~/.bashrc` and `kitty.conf` (inside `# >>> qc >>>` blocks).
`qc uninstall` removes all of that and leaves the data alone. Upgrade: `pipx upgrade qc`.

## Data
`~/qc` is a separate private git repo: shared `ssh/ tunnels/ commands/ deploy/` and accounts `users/<login>/` (and `users/system/`, the team's key)
(format — see `~/qc/README.md`).
The URL is set in the Settings menu or with `qc config sync.remote <url>`; sync runs automatically once a day,
`qc sync` — right now.

## Connections: logins and passwords
The login and the password are right in the server's entry. What is shared and what is personal:

```toml
# ssh/lab.toml — the team's default for everybody
[hosts.db]
host = "10.0.0.20"
port = 22
user = "deploy"
password = "abc"            # plain text in the file on your disk; in git — encrypted (see below)
sudo_password = "abc"       # typed at a sudo prompt by `qc deploy`
# identity = "~/.ssh/id_ed25519"

# users/alice/hosts.toml — Alice's own values, field by field over the team's (only user, password,
# sudo_password, identity); the password is encrypted in git with Alice's own key
[hosts.db]
user = "alice"
sudo_password = "xyz"
```
A server gets the team's fields, over them — yours. `Host.cred_source` / the Source column: `mine` if any of the four
fields comes from your file, otherwise `system`. Tunnels, deploys, `qc ssh` and the menu take them from there.

**Plain on disk, encrypted in git** — like git-crypt. `.gitattributes` puts the git filter `qc` on `ssh/**/*.toml`
and `users/*/hosts.toml` (`qc setup`, `qc login` and `qc migrate` install it in `.git/config`; `qc check` reports an
error without it). On `git add` the filter (`qc-git-filter clean`) replaces the value of every `password` and
`sudo_password` with an armored [age](https://age-encryption.org) cipher (`ssh/…` — to the system key,
`users/<x>/hosts.toml` — to the key of the account x); inside the cipher are also the server name, host, port and
user. The filter is deterministic (a cache in `.git/qc-filter/cache`: an unchanged password gives the same cipher,
so `git status` of untouched files is clean). If it cannot encrypt (no key), the commit fails — a plain password
never reaches git. On `git pull` / checkout (`qc-git-filter smudge`) a cipher is decrypted by the daemon, which holds
your unlocked keys; locked, or somebody else's file — the cipher stays and the menu shows `⚠ encrypted`. If host,
port or user inside the cipher differ from the file's (somebody moved the server), the cipher stays too: `⚠ address
changed`, `Ctrl+S` in the view confirms it and the password is encrypted again for the new address. After
`qc unlock` and `qc sync` the files that still hold ciphers are rewritten as plain text. Comments and layout of the
files are kept.

**Accounts.** `qc login <login>` (or Enter in the Passwords tab): the first time it creates the account
(`users/<login>/secure/`: a private age key locked with a master password) and asks for a new master password; on
another computer, once the repo is synced, the same login and master password bring everything back. Lose the master
password — lose your own passwords (the logins stay readable). `qc whoami` — the account, access to the team's key,
the filter. qc does not commit changes to other people's `users/<login>/` (it puts their files back and keeps your
copy in `~/.local/state/qc/foreign/`).

**The system account** (`users/system/secure/`, the login `system` cannot be taken) holds the team's key:
`recipient.txt` is its public key, `identity.<login>.age` — its private key, one copy per member, encrypted to that
member's own key. Unlock your account and you read the team's passwords too. `qc system init` (the first member
creates the key), `qc system add <login>` (give a member a copy; he needs an account and the repo synced),
`qc system rm <login>` (delete his copy — to really lock him out change the key and the passwords), `qc system ls`;
`qc shared` is the same. Anyone can edit `ssh/`; when `qc sync` finds a conflict in `ssh/*.toml` it merges by
`[hosts.<name>]` tables: a table changed by one side only — that change; by both — yours (the local one) wins and the
other table goes to `~/.local/state/qc/shared-lost/<time>/` and `sync.log`; in `users/system/` — yours too.

**Menu, Passwords tab.** Server | Login | Source (system / mine) | Password ✓ / — | Sudo ✓ / — | ⚠ (encrypted — no
access, address changed, no password, rejected by the server). Enter opens a read-only view: Login, Password hidden
(`Ctrl+R` shows it), Address, Source; `1` / `2` / `3` copy the login / the password / the address (the password is
cleared from the clipboard after `vault.clipboard_seconds`); `Ctrl+S` confirms `address changed`. `Ctrl+P` — set the
password (the team's or your own), `Ctrl+E` — the server's file in vim, `Ctrl+T` (kitty) — type the password into the
window. A password that ssh rejected is marked in the tab and the status line; Enter asks for a new one.
Command line: `qc pass ls | get | copy | set <server> [--sudo] [--system]`, `qc passwd` (master password).

The daemon keeps the keys unlocked in memory for `vault.timeout_hours` (8 by default) — only to decrypt what git
brings in. ssh gets the password through `qc-askpass` (`SSH_ASKPASS`): it never appears in the command line or the
shell history. A saved password that the server rejects is not sent again (fail2ban).

Tunnels ask like a browser: if ssh needs a password that is not saved (or the saved one is rejected),
the tunnel waits and the menu (or `qc t up`) shows a password field — one per server on the way, jump hosts
included, up to 3 tries. When the tunnel is up, qc asks whether to save each typed password: into the file the
current password comes from, otherwise into yours. Typed passwords that are not saved live only in the daemon's memory
until the tunnel is stopped.

**Moving from Creds v2** (`users/<login>/creds/*.toml`, `shared/creds/`, `shared/secure/`): `qc migrate
[--mine name1,name2]` asks the master password, takes for every server the v2 cred that fits it (yours first, then a
shared one), shows a table (server → login, password, sudo, where it goes) and asks `y/N`. Everything goes to the
team's `ssh/*.toml` except the creds named in `--mine` — those go to your `users/<login>/hosts.toml`. The files are
edited as text (comments stay), `shared/secure` becomes `users/system/secure` (`git mv`), the filter is installed
and the result committed (in git — ciphers). Running it again changes nothing; `--cleanup` removes the v2 creds.

Note: the KDE clipboard history (Klipper) may still remember a copied password; Ctrl+T in kitty does not touch the clipboard.

## Commands
```
qc                       menu
qc ssh <server>          connect
qc t                     tunnels and their state
qc t up|down|restart <tunnel|folder|all>   (a folder includes its subfolders)
qc t logs <tunnel>
qc deploy [name]         run a deploy (no name — list them)
qc edit [name|folder|file] edit in vim (no name — the ~/qc folder)
qc login [login] | qc logout | qc whoami   your account (whoami: access to the team's key, the git filter)
qc pass ls|get|copy|set <server>   logins and passwords of servers (--sudo, --system); qc passwd — master password
qc system init | add <login> | rm <login> | ls   the team's key (`qc shared` is the same)
qc migrate [--mine a,b] [--cleanup]   Creds v2 → logins and passwords in the servers' files
qc unlock | qc lock      unlock / lock the vault in the daemon (unlock also decrypts files that came as ciphers)
qc check                 port conflicts, broken references
qc status | qc sync | qc config
```

## Development
`pipx install -e .` — changes in `src/qc` take effect immediately (daemon: `systemctl --user restart qcd`).
Sandbox: `QC_HOME`, `QC_SOCKET`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `QC_USER_SSH_CONFIG`,
`QC_SSH` (substitute ssh), `KITTY_CONFIG_DIRECTORY`.
