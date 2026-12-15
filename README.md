# kitty_plugin_qc — qc

SSH connections, tunnels (daemon), quick commands and passwords — without leaving the terminal.
Menu: kitty — `Ctrl+Shift+M`, bash in any terminal (Konsole) — `Ctrl+G`.
The menu opens as a window centered on screen, on top of everything (a kitty panel; needs kitty and a graphical session,
otherwise it opens below the prompt). `qc config menu.window popup|inline|full`, `qc config menu.size 110x32`
(for kitty, after changing it run `qc setup` or reload the block in kitty.conf).

Connections, tunnels and commands look like folders and files: Enter / → — open a folder, ← / Backspace — back,
search looks in the current folder and below.
- `Ctrl+E` — edit in vim (an entry — cursor on its line; a folder — its files), `Ctrl+N` — new entry in the folder.
- Connections show who you log in as: Login — your account's login on the server (dim — none in your account,
  ssh takes your local user name), Via — the jump host or hop with its login (`me@bastion (hop)`). `Ctrl+E` on a
  server opens your `users/<login>/hosts.toml` as a second vim tab, at that server. `qc ssh` prints the chain of
  logins before connecting.
  After you exit, the file is checked: on an error it offers to reopen the file at that line; if all is well —
  a commit in `~/qc`. Editor: `qc config edit.editor <command>`, otherwise `$VISUAL`/`$EDITOR`/vim.
- Commands: one file = one command — `commands/<folder>/<name>.toml` (`title`, `run`, `tags`, `description`).
  `Ctrl+N` asks for the name and creates the file in the current folder.
- Tunnels: `Ctrl+U` — start, `Ctrl+D` — stop (the tunnel under the cursor or the whole folder), Enter — toggle.
  A tunnel with only `via` (no `local`/`remote`) keeps that server's connection open in the background:
  `ssh`, `scp` and jumps through it reuse it (an ssh master socket), so there is no new login or password prompt.
- A bastion that forbids port forwarding breaks `jump` (ProxyJump). Give the server `hop = "<bastion>"` instead:
  qc logs in to the bastion and runs `ssh -t <login>@<host>` there (login and port of the server, from your account).
  It is an interactive login only — no tunnels, `scp` or jumps through such a server; the password of the second
  hop is typed by hand.

## Deploy
The Deploy tab runs scripts you used to type by hand: `deploy/<folder>/<name>.toml`, one file = one deploy.
Steps run one after another — on this computer (`local = "…"`) or on a server from `ssh/` (`on = "server"`,
`run = "…"`); the first failing step stops the deploy, `confirm = "…"` asks before a step. Every step gets a real
terminal (progress bars, questions, Ctrl+C work), and the whole output goes to `~/.local/state/qc/deploy/<name>-<time>.log`.
`{{var}}` comes from `[vars]` (built in: `{{tmp}}` — a temp folder here, `{{stamp}}`, `{{name}}`); a file whose name
starts with `_` is a template: `template = "_common"` takes its vars and steps, so several deploys share one script.

sudo: give the server `sudo_password = "<vault entry>"` and qc types it at the first sudo prompt of each step
(after a short pause, so the prompt has switched echo off; it never appears in the log). If sudo rejects it,
it is not sent again — you type it. Without `sudo_password` you just type it yourself.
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
`~/qc` is a separate private git repo: shared `ssh/ tunnels/ commands/ deploy/` and accounts `users/<login>/`
(format — see `~/qc/README.md`).
The URL is set in the Settings menu or with `qc config sync.remote <url>`; sync runs automatically once a day,
`qc sync` — right now.

## Accounts and passwords
One repo can serve a whole team. What is shared and what is personal:

- shared — `ssh/ tunnels/ commands/ deploy/`: addresses, ports, jumps, steps. A new server or tunnel reaches
  everybody with the next sync, without anybody's login or password.
- personal — logins and passwords, in an account folder `users/<login>/`:
  - `hosts.toml` — your `user`, `password`, `sudo_password`, `identity` per server name;
  - `secure/<name>.age` — your passwords, one file each, encrypted with [age](https://age-encryption.org) to the
    account's public key (`secure/recipient.txt`): adding one needs no master password, reading one does;
  - `secure/identity.age` — the account's private key, itself encrypted with the account's master password.

`qc login <login>` (or Enter in the Passwords tab): the first time it creates the account and asks for a new master
password; on another computer, once the repo is synced, the same login and master password bring back all saved
logins and passwords. Lose the master password — lose the passwords (the logins in `hosts.toml` stay).

A `user = …` or `password = …` typed into a shared `ssh/*.toml` is not used: when the file is saved, qc moves it
into the account of whoever saved it, so one person's login never overwrites the others'. qc does not commit changes
to other people's `users/<login>/` (it puts their files back and keeps your copy in `~/.local/state/qc/foreign/`).
An old shared vault (`~/qc/secure`, one master password for everybody) — `qc login` offers to copy your passwords
from it.

The daemon keeps the vault unlocked in memory for `vault.timeout_hours` (8 by default), so `qc ssh`, tunnels
and the menu do not ask again. ssh gets the password through `qc-askpass` (`SSH_ASKPASS`): it never appears
in the command line or the shell history. A saved password that the server rejects is not sent again
(fail2ban). Menu: the Passwords tab — Enter copies (the clipboard is cleared after 30 s), Ctrl+T types it
into the kitty window, Ctrl+N / Ctrl+E / Ctrl+D — new / change / delete, Ctrl+L — lock.

Tunnels ask like a browser: if ssh needs a password that is not saved (or the saved one is rejected),
the tunnel waits and the menu (or `qc t up`) shows a password field — one per server on the way, jump hosts
included, up to 3 tries. When the tunnel is up, qc asks whether to save each typed password; for a server
without `password = …` it adds that line to its `ssh/*.toml`. Typed passwords that are not saved live only
in the daemon's memory until the tunnel is stopped (so it can reconnect). One-time codes are asked the same
way and never kept.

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
qc login [login] | qc logout | qc whoami   your account: logins and passwords
qc pass [ls|add|set|rm|get|copy|passwd] [name]   the account's passwords
qc unlock | qc lock      unlock / lock the vault in the daemon
qc check                 port conflicts, broken references
qc status | qc sync | qc config
```

## Development
`pipx install -e .` — changes in `src/qc` take effect immediately (daemon: `systemctl --user restart qcd`).
Sandbox: `QC_HOME`, `QC_SOCKET`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `QC_USER_SSH_CONFIG`,
`QC_SSH` (substitute ssh), `KITTY_CONFIG_DIRECTORY`.
