# kitty_plugin_qc — qc

SSH connections, tunnels (daemon), quick commands and passwords — without leaving the terminal.
Menu: kitty — `Ctrl+Shift+M`, bash in any terminal (Konsole) — `Ctrl+G`.
The menu opens as a window centered on screen, on top of everything (a kitty panel; needs kitty and a graphical session,
otherwise it opens below the prompt). `qc config menu.window popup|inline|full`, `qc config menu.size 110x32`
(for kitty, after changing it run `qc setup` or reload the block in kitty.conf).

Connections, tunnels and commands look like folders and files: Enter / → — open a folder, ← / Backspace — back,
search looks in the current folder and below.
- `Ctrl+E` — edit in vim (an entry — cursor on its line; a folder — its files), `Ctrl+N` — new entry in the folder.
- Connections show who you log in as: Login — the login of the cred that fits the server and where it comes from
  (`alice · mine`, `alice · shared`; dim — no cred fits: `Ctrl+N` in the Creds tab adds one), Via — the jump host or
  hop with its login (`me@bastion (hop)`). `Ctrl+E` on a server opens the cred that fits it as a second vim tab
  (none fits — nothing is added). `qc ssh` prints the chain of logins before connecting.
  After you exit, the file is checked: on an error it offers to reopen the file at that line; if all is well —
  a commit in `~/qc`. Editor: `qc config edit.editor <command>`, otherwise `$VISUAL`/`$EDITOR`/vim.
- Commands: one file = one command — `commands/<folder>/<name>.toml` (`title`, `run`, `tags`, `description`).
  `Ctrl+N` asks for the name and creates the file in the current folder.
- Tunnels: `Ctrl+U` — start, `Ctrl+D` — stop (the tunnel under the cursor or the whole folder), Enter — toggle.
  A tunnel with only `via` (no `local`/`remote`) keeps that server's connection open in the background:
  `ssh`, `scp` and jumps through it reuse it (an ssh master socket), so there is no new login or password prompt.
- A bastion that forbids port forwarding breaks `jump` (ProxyJump). Give the server `hop = "<bastion>"` instead:
  qc logs in to the bastion and runs `ssh -t <login>@<host>` there (login and port of the server, from its cred).
  It is an interactive login only — no tunnels, `scp` or jumps through such a server; the password of the second
  hop is typed by hand. A hop may itself be reached by hop (`db` hop `app`, `app` hop `bastion`): qc nests the
  commands — `ssh -t app 'ssh -t db'` on the bastion.

## Deploy
The Deploy tab runs scripts you used to type by hand: `deploy/<folder>/<name>.toml`, one file = one deploy.
Steps run one after another — on this computer (`local = "…"`) or on a server from `ssh/` (`on = "server"`,
`run = "…"`); the first failing step stops the deploy, `confirm = "…"` asks before a step. Every step gets a real
terminal (progress bars, questions, Ctrl+C work), and the whole output goes to `~/.local/state/qc/deploy/<name>-<time>.log`.
`{{var}}` comes from `[vars]` (built in: `{{tmp}}` — a temp folder here, `{{stamp}}`, `{{name}}`); a file whose name
starts with `_` is a template: `template = "_common"` takes its vars and steps, so several deploys share one script.

sudo: a cred with `use = "sudo"` (or `"both"`) that fits the server — qc types its password at the first sudo prompt of each step
(after a short pause, so the prompt has switched echo off; it never appears in the log). If sudo rejects it,
it is not sent again — you type it. Without such a cred you just type it yourself.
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
`~/qc` is a separate private git repo: shared `ssh/ tunnels/ commands/ deploy/ shared/` and accounts `users/<login>/`
(format — see `~/qc/README.md`).
The URL is set in the Settings menu or with `qc config sync.remote <url>`; sync runs automatically once a day,
`qc sync` — right now.

## Creds: logins and passwords
Like the saved logins of a browser: a **cred** is a login (and a password) and the addresses it fits. Connections
(`ssh/*.toml`) hold only where a server is — `host` and `port` (always written; qc adds `port = 22` when saving a
file that has none) — no logins, no passwords. What is shared and what is personal:

- shared — `ssh/ tunnels/ commands/ deploy/`: addresses, ports, jumps, steps, and `shared/` (the team's creds).
- yours — `users/<login>/creds/<name>.toml`, one file per cred:
  ```toml
  user = "me"
  where = ["10.0.0.1:22"]          # host:port of the servers it fits
  # servers = ["db"]               # optional: only these servers (one address, different logins)
  use = "login"                    # login | sudo | both
  updated = 2026-12-15T14:03:00Z   # when it changed (qc sets it)
  # from = "shared/bastion@2026-12-10T09:00:00Z"   # a copy: which shared version it was taken from
  # identity = "~/.ssh/id_ed25519"
  password = """
  -----BEGIN AGE ENCRYPTED FILE-----
  …
  -----END AGE ENCRYPTED FILE-----
  """
  ```
  Everything except the password is plain text: what lies where is visible in the file and in the menu without a master
  password. The password is encrypted with [age](https://age-encryption.org) to the account's public key (adding one
  needs no master password, reading one does), together with a copy of user / where / servers / use. When the password
  is read the two are compared: if they differ (the file was edited by hand) it is not given out until you confirm the
  change in the menu (Ctrl+S in the view) — nobody can quietly re-point a password to another address.
  A password typed into the file by hand (`password = "abc"`) is encrypted the next time qc saves.
- `users/<login>/secure/` — the account's private key, locked with the account's master password
  (`identity.age`) and its public key (`recipient.txt`).

**Which cred a server gets.** By the server's address `host:port`: your own cred first, otherwise a shared one;
separately for logging in (`use` login/both) and for sudo (sudo/both). Two of your own (or two shared) creds that fit
one server is an error in `qc check` (narrow one with `servers`); a cred that fits no server is a warning.

`qc login <login>` (or Enter in the Creds tab): the first time it creates the account and asks for a new master
password; on another computer, once the repo is synced, the same login and master password bring everything back.
Lose the master password — lose the passwords (the logins stay readable). A `user = …` typed into a shared
`ssh/*.toml` is not used: when the file is saved, qc moves it into a cred of yours (a `password` there is dropped).
qc does not commit changes to other people's `users/<login>/` (it puts their files back and keeps your copy in
`~/.local/state/qc/foreign/`).

**Shared creds** belong to a system account, `shared`: `shared/creds/<name>.toml` are encrypted with its key.
`shared/secure/recipient.txt` is its public key and `shared/secure/identity.<login>.age` — its private key, one copy per
member, encrypted to that member's own key. Unlock your account and you read the shared creds too.
`qc shared init` (the first member creates the key), `qc shared add <login>` (give a member a copy; he needs an account
and the repo synced), `qc shared rm <login>` (delete his copy — to really lock him out change the shared key and the
passwords). Anyone can edit a shared cred, the last write wins: when `qc sync` finds a conflict in `shared/creds/` it
keeps the version with the later `updated` and puts the other one in `~/.local/state/qc/shared-lost/<time>/` (and into
`sync.log`) — no stopped sync, nothing lost. In the menu: `Ctrl+K` takes a shared cred as your own copy (`from = …`),
`Ctrl+O` sends yours to the shared ones, `Ctrl+U` refreshes a copy; a copy whose shared original is newer is marked
`⚠ newer in shared`.

**Menu, Creds tab.** Name | Login | Where (address → the servers that fit) | Source (mine / shared / copy of shared)
| Updated | ⚠ (fits no server, newer in shared, no password, changed outside qc, rejected by the server).
Enter opens a read-only view: the password is hidden (`Ctrl+R` shows it), `1` / `2` / `3` copy the login / the
password / the address (the password is cleared from the clipboard after `vault.clipboard_seconds`). `Ctrl+N` — new
cred (name, login, address — filled with the server you came from, password, mine/shared), `Ctrl+E` — edit the file in
vim (afterwards qc encrypts the password again to match the edited login and addresses), `Ctrl+P` — a new password,
`Ctrl+D` — delete, `Ctrl+T` (kitty) — type the password into the window. A password that ssh rejected is marked
in the tab and the status line; Enter asks for a new one and updates that cred (a shared one — for everybody).

The daemon keeps the keys unlocked in memory for `vault.timeout_hours` (8 by default), so `qc ssh`, tunnels
and the menu do not ask again. ssh gets the password through `qc-askpass` (`SSH_ASKPASS`): it never appears
in the command line or the shell history. A saved password that the server rejects is not sent again
(fail2ban).

Tunnels ask like a browser: if ssh needs a password that is not saved (or the saved one is rejected),
the tunnel waits and the menu (or `qc t up`) shows a password field — one per server on the way, jump hosts
included, up to 3 tries. When the tunnel is up, qc asks whether to save each typed password: into the cred that fits
the server, or a new cred of yours. Typed passwords that are not saved live only in the daemon's memory until the
tunnel is stopped (so it can reconnect). One-time codes are asked the same way and never kept.

**Moving from the old format** (`users/<login>/hosts.toml` + `secure/<entry>.age`): `qc migrate` asks the master
password and writes `users/<login>/creds/*.toml`: servers with the same login, password and address become one cred
(an address that serves several logins gets creds narrowed with `servers`), a `sudo_password` of the same entry makes
`use = "both"`, a missing password makes a cred without one (reported). It prints what it made and which servers each
cred fits, adds `port = 22` where it was missing and can be run again safely. The old files stay until
`qc migrate --cleanup`. `qc login --import-legacy` (the very old shared `~/qc/secure`) creates creds the same way.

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
qc login [login] | qc logout | qc whoami   your account (whoami: and whether you can read the shared creds)
qc cred [ls|add|set|rm|get|copy|take|push|refresh|passwd] [name]   creds (`qc pass` is the same)
qc shared init | add <login> | rm <login> | ls   the team's shared creds
qc migrate [--cleanup]   old hosts.toml + secure/*.age → creds
qc unlock | qc lock      unlock / lock the vault in the daemon
qc check                 port conflicts, broken references
qc status | qc sync | qc config
```

## Development
`pipx install -e .` — changes in `src/qc` take effect immediately (daemon: `systemctl --user restart qcd`).
Sandbox: `QC_HOME`, `QC_SOCKET`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `QC_USER_SSH_CONFIG`,
`QC_SSH` (substitute ssh), `KITTY_CONFIG_DIRECTORY`.
