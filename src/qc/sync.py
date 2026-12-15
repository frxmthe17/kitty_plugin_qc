"""The ~/qc data repo: initial layout, attaching a git remote, sync and its status."""
from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import socket
import subprocess
import time
from contextlib import contextmanager

from qc import paths, settings

SKELETON_MSG = "qc: initial layout"
SUBDIRS = ("ssh", "tunnels", "commands", "users")

DATA_README = """\
# qc data

Synced between computers via git (`qc sync`, automatically once a day).
Edit the files by hand or through the `qc` menu. The menu works like a file system: a file = a folder, an entry in it = a "file".
The folder comes from `group` (`group = "prod/eu"` is a folder inside a folder, `group = "/"` is the root) or from the file name;
subfolders work too: `ssh/prod/eu.toml` → folder `prod/eu`. Entry names are shared across the whole section.

- `ssh/*.toml` — servers. They are compiled into `.generated/ssh_config` (included from `~/.ssh/config`),
  so `ssh <name>`, `scp`, `rsync` work without the menu too.
- `tunnels/*.toml` — tunnels, kept up in the background by the `qcd` daemon.
- `commands/<folder>/<name>.toml` — commands, one file = one command: the file name is the command name,
  the folder is the menu folder. `{{name}}` — ask for the value when the command is picked.
- `deploy/<folder>/<name>.toml` — deploys, one file = one deploy: steps run in order, here (`local`) or on a server
  (`on` + `run`), the first failing step stops it. `_name.toml` is a template, not a deploy: `template = "_name"`
  takes its `[vars]` and `[[steps]]`. A server that has a sudo cred (`use = "sudo"` or `"both"`) gets its sudo
  password typed from the vault.
- `users/<login>/` — one person's account: `secure/` holds the account's key (locked with that person's master
  password), `creds/<name>.toml` — the person's creds: a login, a password (encrypted) and the addresses
  it fits, like a saved login in a browser. Everything above is shared and has no logins or passwords: a `user` /
  `password` written into `ssh/` is not used. `qc login <login>` — the first time it creates the account, on another
  computer it logs in to it. Nobody writes into other people's folders (qc does not commit such changes).
  A forgotten master password cannot be recovered.
- `shared/` — the team's creds: `creds/<name>.toml` (encrypted with the key of the system account `shared`),
  `secure/` (its public key and one copy of the private key per member, encrypted to that member's key).
  Everybody writes here; a conflict in `shared/creds/` is settled by `qc sync` itself: the version with the later
  `updated` stays, the other one goes to `~/.local/state/qc/shared-lost/`. `qc shared init|add|rm` manages members.

```toml
# ssh/example.toml
group = "Example"

[hosts.bastion]
host = "10.0.0.1"
port = 22                 # always written (qc adds it on save when it is missing)

[hosts.db]
host = "192.168.1.10"
port = 22
jump = "bastion"          # = ssh -J
# hop = "bastion"         # instead of jump, when the bastion forbids port forwarding: qc logs in to it and runs
#                         # ssh to db there (an interactive login only: no tunnels or scp through db)
# options = { Compression = "yes" }

# users/alice/creds/bastion.toml — Alice's own cred (Bob has his own users/bob/creds/)
user = "alice"
where = ["10.0.0.1:22"]   # host:port of the servers it fits (like a site in a browser's saved logins)
# servers = ["db"]        # optional: only these servers (one address, different logins)
use = "login"             # login | sudo | both (sudo: typed at a sudo prompt by `qc deploy`)
updated = 2026-12-15T14:03:00Z   # qc sets it when the password changes
# identity = "~/.ssh/id_ed25519"
password = \"\"\"
-----BEGIN AGE ENCRYPTED FILE-----
(encrypted: the password and, once more, user / where / servers / use — if they differ, qc does not give the password)
-----END AGE ENCRYPTED FILE-----
\"\"\"

# tunnels/example.toml
[tunnels.db-pg]
via = "db"                # server from ssh/
local = 15432             # port on this computer
# bind = "127.0.0.2"      # local address, 127.0.0.1 by default: the same port can run on 127.0.0.2,
                          # 127.0.0.3… at once; 0.0.0.0 opens it to the whole network
remote = "127.0.0.1:5432" # where to on the other side
autostart = false         # bring up at login

[tunnels.bastion-open]
via = "bastion"           # only via: keep the connection open in the background, no ports;
                          # ssh / scp / ProxyJump through "bastion" reuse it without a new login

# commands/example/pg-activity.toml — one command, no [commands.…] header
title = "Active queries"
run = "psql -h 127.0.0.1 -p {{port}} -U {{user}} -c 'select pid, state, query from pg_stat_activity'"
tags = ["pg"]

# deploy/example/app.toml — one deploy
title = "App → db server"
[vars]                    # {{name}} in steps; built in: {{tmp}} (a temp folder here), {{stamp}}, {{name}}
src = "~/src/app"
[[steps]]
name = "archive main"
local = "git -C {{src}} fetch -q origin main && git -C {{src}} archive -o {{tmp}}/app.zip origin/main"
[[steps]]
name = "upload"
local = "scp {{tmp}}/app.zip db:"
[[steps]]
name = "install"
on = "db"
confirm = "Replace /opt/app?"
run = '''
sudo rm -rf /opt/app && sudo unzip -q ~/app.zip -d /opt/app
cd /opt/app && docker compose up -d --build
'''
```
"""

GITIGNORE = ".generated/\n*.tmp\n"


class SyncError(Exception):
    def __init__(self, message: str, conflict: list[str] | None = None):
        super().__init__(message)
        self.conflict = conflict or []


def _env() -> dict:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"  # on a timer there is nobody to ask for a password — fail with an error instead
    env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o ConnectTimeout=15")
    env["LC_ALL"] = "C"
    env["GIT_EDITOR"] = "true"  # `git rebase --continue` must not open an editor
    return env


def git(*args: str, check: bool = True, timeout: int = 60, cwd=None) -> subprocess.CompletedProcess:
    try:
        r = subprocess.run(["git", *args], cwd=cwd or paths.data_dir(), env=_env(),
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SyncError(f"git {args[0]}: no response for {timeout} s — no network?") from None
    if check and r.returncode != 0:
        lines = [ln.strip() for ln in (r.stderr or r.stdout).splitlines() if ln.strip()]
        main = next((ln for ln in lines if ln.startswith("qc-git-filter:")), None) or \
            next((ln for ln in lines if ln.lower().startswith(("fatal:", "error:", "remote: error"))),
                 lines[0] if lines else f"exit code {r.returncode}")
        raise SyncError(f"git {args[0]}: {main}")
    return r


def _identity_args() -> list[str]:
    r = subprocess.run(["git", "config", "user.email"], capture_output=True, text=True)
    if r.stdout.strip():
        return []
    return ["-c", "user.name=qc", "-c", f"user.email=qc@{socket.gethostname()}"]


def is_repo() -> bool:
    return (paths.data_dir() / ".git").exists()


def remote_url() -> str:
    if not is_repo():
        return ""
    return git("remote", "get-url", "origin", check=False).stdout.strip()


def branch() -> str:
    return git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()


def _foreign_paths(staged: list[str]) -> list[str]:
    """Changes in other people's account folders (users/<other>/…): nobody but the owner writes there.
    users/system/ (the team's key and its copies for the members) is open to everybody."""
    from qc import account

    me = account.current()
    out = []
    for p in staged:
        parts = p.split("/")
        if len(parts) > 2 and parts[0] == account.USERS and parts[1] not in (me, account.SYSTEM):
            out.append(p)
    return out


def _put_back(foreign: list[str]) -> str:
    """Return other people's files to the last committed state; what was on disk is kept in the state folder."""
    keep = paths.state_dir() / "foreign" / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    for rel in foreign:
        src = paths.data_dir() / rel
        if src.is_file():
            dst = keep / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
    git("reset", "-q", "--", *foreign, check=False)
    tracked = set(git("ls-files", "--", *foreign, check=False).stdout.split())
    if tracked:
        git("checkout", "-q", "HEAD", "--", *sorted(tracked), check=False)
    for rel in set(foreign) - tracked:
        (paths.data_dir() / rel).unlink(missing_ok=True)
    return str(keep)


def commit_local(message: str) -> bool:
    """Commit everything. The git filter encrypts the passwords on the way in; if it cannot (no key), the commit fails
    with its message — a plain password never reaches git."""
    from qc import config, gitfilter

    try:
        config.ensure_ports()  # port = 22 where a server has none
    except OSError:
        pass
    try:
        gitfilter.install(paths.data_dir())
    except OSError:
        pass
    git("add", "-A")
    staged = git("diff", "--cached", "--name-only", "-z", check=False).stdout.split("\0")
    foreign = _foreign_paths([p for p in staged if p])
    if foreign:
        kept = _put_back(foreign)
        _log(f"⚠ not committed — other accounts' files: {', '.join(foreign)} (copy: {kept})")
    if git("diff", "--cached", "--quiet", check=False).returncode == 0:
        return False
    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    git(*_identity_args(), "commit", "-q", "-m", f"{message} ({socket.gethostname()}, {stamp})")
    return True


def _log(text: str) -> None:
    paths.state_dir().mkdir(parents=True, exist_ok=True)
    with open(paths.state_dir() / "sync.log", "a") as f:
        f.write(f"{dt.datetime.now().strftime('%Y-%m-%d %H:%M')} {text}\n")


def _write_skeleton() -> None:
    base = paths.data_dir()
    base.mkdir(parents=True, exist_ok=True)
    for sub in SUBDIRS:
        (base / sub).mkdir(exist_ok=True)
        keep = base / sub / ".gitkeep"
        if not any(p for p in (base / sub).iterdir() if p.name != ".gitkeep"):
            keep.touch()
    for name, text in (("README.md", DATA_README), (".gitignore", GITIGNORE)):
        if not (base / name).exists():
            (base / name).write_text(text)


def init_local() -> None:
    """~/qc without git (new computer, remote not set yet) — create a local repo."""
    _write_skeleton()
    if not is_repo():
        git("init", "-q", "-b", "main")
    if git("rev-parse", "--verify", "--quiet", "HEAD", check=False).returncode != 0:
        git("add", "-A")
        git(*_identity_args(), "commit", "-q", "-m", SKELETON_MSG)


def _pristine() -> bool:
    """The local repo holds only the initial layout — safe to replace it with the data from the server."""
    log = git("log", "--format=%s", check=False).stdout.strip().splitlines()
    clean = not git("status", "--porcelain").stdout.strip()
    skeleton = {"README.md", ".gitignore", *(f"{d}/.gitkeep" for d in SUBDIRS)}
    files = set(git("ls-files", check=False).stdout.split())
    return clean and log == [SKELETON_MSG] and files <= skeleton


def attach(url: str) -> str:
    """Attach the data repo (Settings menu or `qc setup <url>`). Returns what was done."""
    url = url.strip()
    if not url:
        raise SyncError("the URL is empty")
    base = paths.data_dir()
    if not base.exists() or not any(base.iterdir()):
        base.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", url, str(base), cwd=base.parent, timeout=120)
        if git("rev-parse", "--verify", "--quiet", "HEAD", check=False).returncode != 0:
            init_local()  # the repo on the server is empty — push the initial layout
            git("push", "-q", "-u", "origin", branch())
            done = "the repo was empty — added the initial layout and pushed it"
        else:
            _write_skeleton()
            done = "data pulled"
    else:
        init_local()
        old = remote_url()
        git("remote", "set-url" if old else "add", "origin", url)
        try:
            git("fetch", "-q", "origin", timeout=120)
        except SyncError:
            # the URL does not work — restore the old one so sync does not break
            git("remote", "set-url", "origin", old) if old else git("remote", "remove", "origin")
            raise
        heads = [ln.split("refs/heads/", 1)[1] for ln in
                 git("ls-remote", "--heads", "origin").stdout.splitlines() if "refs/heads/" in ln]
        if not heads:
            commit_local("qc: changes made before attaching the repo")
            git("push", "-q", "-u", "origin", branch())
            done = "the repo was empty — pushed the data from this computer"
        else:
            rb = "main" if "main" in heads else heads[0]
            if _pristine():
                git("checkout", "-q", "-B", rb, f"origin/{rb}")
                done = "data pulled"
            else:
                commit_local("qc: changes made before attaching the repo")
                r = git(*_identity_args(), "merge", "-q", "--allow-unrelated-histories", "--no-edit",
                        f"origin/{rb}", check=False)
                if r.returncode != 0:
                    files = git("diff", "--name-only", "--diff-filter=U", check=False).stdout.split()
                    git("merge", "--abort", check=False)
                    raise SyncError("local data conflicts with the repo: " + ", ".join(files), files)
                if branch() != rb:
                    git("branch", "-q", "-M", rb)
                git("push", "-q", "-u", "origin", rb)
                done = "local data merged with the repo and pushed"
            git("branch", "-q", "-u", f"origin/{rb}", check=False)
            _write_skeleton()
    settings.set_value("sync.remote", url)
    _after_change()
    _record({"ok": True, "message": f"attached {url}: {done}"})
    return done


def set_remote_only(url: str) -> None:
    settings.set_value("sync.remote", url.strip())


def _after_change() -> None:
    """After pulling: the filter is in place, ciphers brought by git are decrypted (if the daemon is unlocked),
    ssh_config is rebuilt (the daemon notices file changes on its own)."""
    from qc import config, gitfilter, sshgen

    try:
        gitfilter.install(paths.data_dir())
        gitfilter.relay(paths.data_dir(), gitfilter.daemon_decrypt)
    except Exception:  # noqa: BLE001 — a failed relay only leaves the ciphers until the next unlock
        pass
    try:
        sshgen.write(config.load())
    except OSError:
        pass


# ---------- sync ----------

def _state_file():
    return paths.state_dir() / "sync.json"


def last_result() -> dict | None:
    try:
        return json.loads(_state_file().read_text())
    except (OSError, ValueError):
        return None


def _record(result: dict) -> None:
    result["time"] = time.time()
    paths.state_dir().mkdir(parents=True, exist_ok=True)
    _state_file().write_text(json.dumps(result, ensure_ascii=False))
    with open(paths.state_dir() / "sync.log", "a") as f:
        stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        f.write(f"{stamp} {'✓' if result['ok'] else '✗'} {result['message']}\n")


@contextmanager
def _lock():
    paths.state_dir().mkdir(parents=True, exist_ok=True)
    with open(paths.state_dir() / "sync.lock", "w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SyncError("sync is already running") from None
        yield


def _counts(br: str) -> tuple[int, int]:
    """(behind, ahead) relative to origin/<branch> as of the last fetch."""
    r = git("rev-list", "--left-right", "--count", f"origin/{br}...HEAD", check=False)
    if r.returncode != 0:
        return 0, int(git("rev-list", "--count", "HEAD", check=False).stdout.strip() or 0)
    behind, ahead = r.stdout.split()
    return int(behind), int(ahead)


def _mergeable(rel: str) -> bool:
    """Files a conflict in which qc settles itself: the servers' entries and the team's key folder."""
    return (rel.startswith("ssh/") and rel.endswith(".toml")) or rel.startswith("users/system/")


def _merge_sections(base: str | None, ours: str | None, theirs: str | None) -> tuple[str, list[tuple[str, str]]]:
    """Three-way merge of a servers' file by [hosts.<name>] tables: a table changed by one side only — that change;
    by both — ours wins (the last write is the local one) and theirs is returned as lost. The texts are what git
    holds (passwords are ciphers there; an unchanged table is the same text on every side)."""
    from qc import hosttext

    def parts(text):
        return dict(hosttext.sections(text)) if text is not None else {}

    b, o, t = parts(base), parts(ours), parts(theirs)
    order = [k for k, _ in hosttext.sections(theirs or "")] + [k for k, _ in hosttext.sections(ours or "")]
    keys = list(dict.fromkeys(order + list(b)))
    out, lost = [], []
    for k in keys:
        bv, ov, tv = b.get(k), o.get(k), t.get(k)
        if ov == tv:
            pick = ov
        elif ov == bv:
            pick = tv
        elif tv == bv:
            pick = ov
        else:
            pick = ov
            if tv is not None:
                lost.append((k or "(file head)", tv))
        if pick is not None:
            out.append(pick if pick.endswith("\n") or not pick else pick + "\n")
    return "".join(out), lost


def _resolve_shared(rel: str) -> str:
    """Both sides changed a servers' file (ssh/*.toml) or something in users/system/: settled by qc. A servers' file is
    merged by [hosts.<name>] tables (see _merge_sections); other files — ours (the local one). What is lost goes to
    ~/.local/state/qc/shared-lost/<time>/ and is noted in sync.log. During a rebase stage 1 is the common ancestor,
    stage 2 is the server's version, stage 3 is ours."""
    import tomllib

    def stage(n: int) -> str | None:
        r = git("show", f":{n}:{rel}", check=False)
        return r.stdout if r.returncode == 0 else None

    base, theirs, ours = stage(1), stage(2), stage(3)
    lost: list[tuple[str, str]] = []
    if ours is None or theirs is None:  # one side deleted it: the one that still has it stays
        text = ours if ours is not None else theirs
        lost = []
    elif rel.endswith(".toml") and rel.startswith("ssh/"):
        text, lost = _merge_sections(base, ours, theirs)
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            text, lost = ours, [("(whole file)", theirs)]
    else:
        text, lost = ours, ([("(whole file)", theirs)] if theirs != ours else [])
    path = paths.data_dir() / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    git("add", "--", rel)
    where = ""
    if lost:
        keep = paths.state_dir() / "shared-lost" / dt.datetime.now().strftime("%Y%m%d-%H%M%S") / rel.replace("/", "_")
        keep.parent.mkdir(parents=True, exist_ok=True)
        keep.write_text("\n".join(f"# lost: {k}\n{v}" for k, v in lost))
        where = f" (lost: {', '.join(k for k, _ in lost)}; saved in {keep})"
    _log(f"⚠ {rel}: conflict settled, the local version wins where both changed{where}")
    return f"{rel}" + (f" ({len(lost)} lost)" if lost else "")


def _sync() -> dict:
    if not is_repo():
        raise SyncError("~/qc is not a repo yet — add a git URL in Settings")
    if not remote_url():
        raise SyncError("data repo URL is not set — Settings → git URL")
    gitdir = paths.data_dir() / ".git"
    if (gitdir / "rebase-merge").exists() or (gitdir / "rebase-apply").exists() or (gitdir / "MERGE_HEAD").exists():
        raise SyncError("unfinished merge in ~/qc — resolve it by hand (git status)")
    commit_local("qc sync: changes")
    br = branch()
    git("fetch", "-q", "origin", timeout=60)
    pulled = 0
    resolved: list[str] = []
    has_remote = git("rev-parse", "--verify", "--quiet", f"origin/{br}", check=False).returncode == 0
    if has_remote:
        behind, _ = _counts(br)
        if behind:
            r = git(*_identity_args(), "rebase", "-q", f"origin/{br}", check=False)
            for _ in range(50):  # each of our commits may conflict in turn
                if r.returncode == 0:
                    break
                files = git("diff", "--name-only", "--diff-filter=U", check=False).stdout.split()
                if not files or not all(_mergeable(f) for f in files):
                    git("rebase", "--abort", check=False)
                    raise SyncError("conflict in " + (", ".join(files) or "files") +
                                    " — resolve it by hand in ~/qc", files)
                for f in files:
                    resolved.append(_resolve_shared(f))
                r = git(*_identity_args(), "rebase", "--continue", check=False)
                if r.returncode != 0 and not git("diff", "--name-only", "--diff-filter=U", check=False).stdout.strip():
                    r = git(*_identity_args(), "rebase", "--skip", check=False)  # the resolution left nothing of our commit
            else:
                git("rebase", "--abort", check=False)
                raise SyncError("rebase does not finish — resolve it by hand in ~/qc")
            pulled = behind
    _, ahead = _counts(br) if has_remote else (0, int(git("rev-list", "--count", "HEAD").stdout))
    if ahead:
        git("push", "-q", "-u", "origin", br, timeout=60)
    parts = []
    if pulled:
        parts.append(f"pulled {pulled}")
    if resolved:
        parts.append(f"{len(resolved)} conflict(s) settled by servers' entries: {', '.join(resolved)}")
    if ahead:
        parts.append(f"pushed {ahead}")
    _after_change()  # ciphers that came with the pull (or stayed locked before) — decrypt what the keys allow
    return {"ok": True, "message": ", ".join(parts) or "already up to date", "pulled": pulled, "pushed": ahead}


def sync(notify: bool = False) -> dict:
    try:
        with _lock():
            try:
                result = _sync()
            except SyncError as e:
                result = {"ok": False, "message": str(e), "conflict": e.conflict}
            _record(result)
    except SyncError as e:  # already running
        return {"ok": False, "message": str(e), "busy": True}
    if notify and not result["ok"]:
        subprocess.run(["notify-send", "-a", "qc", "-i", "dialog-warning", "qc: sync failed",
                        result["message"]], capture_output=True)
    return result


def log_tail(n: int = 20) -> list[str]:
    try:
        return (paths.state_dir() / "sync.log").read_text().splitlines()[-n:]
    except OSError:
        return []


def fetch() -> bool:
    """Quiet fetch for the menu status (to see whether the server has anything new)."""
    if not (is_repo() and remote_url()):
        return False
    try:
        git("fetch", "-q", "origin", timeout=20)
        return True
    except SyncError:
        return False


def next_run() -> dt.datetime | None:
    try:
        out = subprocess.run(
            ["systemctl", "--user", "show", "qc-sync.timer", "-p", "NextElapseUSecRealtime", "--value"],
            capture_output=True, text=True, timeout=3).stdout.split()
        return dt.datetime.strptime(f"{out[1]} {out[2]}", "%Y-%m-%d %H:%M:%S")
    except (OSError, subprocess.TimeoutExpired, IndexError, ValueError):
        return None


def status() -> dict:
    st: dict = {"repo": is_repo(), "remote": "", "dirty": 0, "ahead": 0, "behind": 0,
                "last": last_result(), "next": next_run(), "schedule": settings.get("sync.schedule"),
                "merging": False}
    if not st["repo"]:
        return st
    st["remote"] = remote_url()
    gitdir = paths.data_dir() / ".git"
    st["merging"] = any((gitdir / n).exists() for n in ("rebase-merge", "rebase-apply", "MERGE_HEAD"))
    try:
        st["dirty"] = len(git("status", "--porcelain").stdout.splitlines())
        br = branch()
        if git("rev-parse", "--verify", "--quiet", f"origin/{br}", check=False).returncode == 0:
            st["behind"], st["ahead"] = _counts(br)
        elif st["remote"]:
            st["ahead"] = int(git("rev-list", "--count", "HEAD", check=False).stdout.strip() or 0)
    except SyncError:
        pass
    return st


def _when(t: dt.datetime) -> str:
    today = dt.date.today()
    if t.date() == today:
        day = "today"
    elif t.date() == today - dt.timedelta(days=1):
        day = "yesterday"
    elif t.date() == today + dt.timedelta(days=1):
        day = "tomorrow"
    else:
        day = t.strftime("%d.%m")
    return f"{day} {t:%H:%M}"


def status_line(st: dict) -> tuple[str, str]:
    """(level, text) for the menu status line and `qc status`. Level: ok | warn | error | off."""
    if not st["repo"] or not st["remote"]:
        return "off", "○ sync is not set up — Settings → data repo URL"
    last = st["last"]
    if st["merging"]:
        return "error", "⚠ unfinished merge in ~/qc — resolve it by hand (git status)"
    extra = []
    if st["ahead"]:
        extra.append(f"↑{st['ahead']} not pushed")
    if st["behind"]:
        extra.append(f"↓{st['behind']} on the server")
    if st["dirty"]:
        extra.append(f"uncommitted changes: {st['dirty']}")
    if st["schedule"] == "off":
        extra.append("auto sync off")
    elif st["next"]:
        extra.append(f"next {_when(st['next'])}")
    if last and not last.get("ok"):
        when = _when(dt.datetime.fromtimestamp(last["time"]))
        if last.get("conflict"):
            return "error", f"⚠ {when}: {last['message']}"
        return "error", f"✗ sync {when}: {last['message']}" + (" · " + " · ".join(extra) if extra else "")
    head = f"✓ synced {_when(dt.datetime.fromtimestamp(last['time']))}" if last else "○ never synced yet"
    level = "warn" if (st["ahead"] or st["behind"] or st["dirty"] or not last) else "ok"
    return level, " · ".join([head, *extra])
