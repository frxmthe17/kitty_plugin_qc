"""Editing ~/qc data in an editor (vim): find an entry's file and line, template for a new entry, check after exit."""
from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from qc import account, config, creds, paths, settings, sshgen

# menu section → (folder in ~/qc, TOML table, template for a new entry)
SECTIONS = {
    "ssh": ("ssh", "hosts", '''
[hosts.{name}]
host = ""                 # address (shared: everybody gets the server; the login and password are a cred, Creds tab)
port = 22                 # always written
# jump = ""               # jump host (= ssh -J)
# hop = ""                # or: log in to that server and run ssh there (its sshd forbids forwarding, -J fails)
description = ""
'''),
    "tun": ("tunnels", "tunnels", '''
[tunnels.{name}]
via = ""                  # server from ssh/
local = 15432             # port on this computer
# bind = "127.0.0.2"      # local address, 127.0.0.1 by default: the same port can run on 127.0.0.2,
                          # 127.0.0.3… at once; 0.0.0.0 opens it to the whole network
remote = "127.0.0.1:5432" # where to connect on the remote side
                          # no local and remote: just keep the connection to via open in the background —
                          # ssh, scp and jumps through it then reuse it (no new login, no password)
autostart = false
description = ""
'''),
    # one file = one command, the file name is the command name: no table header
    "cmd": ("commands", "", '''title = ""
run = ""                  # {{{{name}}}} asks for a value when chosen
tags = []
'''),
    # one file = one deploy; steps run in order, the first failing one stops the deploy
    "dep": ("deploy", "", '''title = ""
# template = "_common"    # take [vars] and [[steps]] from _common.toml in this folder; own [vars] win

[vars]                    # {{{{name}}}} in steps; built in: {{{{tmp}}}} (temp folder here), {{{{stamp}}}}, {{{{name}}}}
server = ""

[[steps]]
name = "build"
local = """
echo build here
"""

[[steps]]
name = "install"
on = "{{{{server}}}}"         # a server from ssh/; a sudo cred (use = "sudo") on it types the sudo password
confirm = "Install?"      # asked before the step
run = """
echo on the server
"""
'''),
}
ONE_PER_FILE = ("cmd", "dep")
NEW_NAME = {"ssh": "new-server", "tun": "new-tunnel", "cmd": "new-command", "dep": "new-deploy"}
TOML_LINE_RE = re.compile(r"at line (\d+)")


def editor() -> list[str]:
    """Editor: settings edit.editor → $VISUAL → $EDITOR → vim."""
    cmd = settings.get("edit.editor") or os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vim"
    return shlex.split(cmd)


def is_vim(cmd: list[str]) -> bool:
    return Path(cmd[0]).name in ("vim", "nvim", "vi", "gvim", "vimx")


def editor_cmd(files: list[Path], line: int | None = None, line2: int | None = None) -> list[str]:
    """line — in the first file; line2 — in the second (vim tabs only)."""
    cmd = editor()
    if not shutil.which(cmd[0]):
        raise EditError(f"editor '{cmd[0]}' not found: install vim or set qc config edit.editor <command>")
    args = [str(f) for f in files]
    if len(files) > 1 and is_vim(cmd):
        go = f"tabnext 2 | {line2 or 1} | tabfirst" + (f" | {line}" if line else "")
        return [*cmd, "-p", "-c", go, *args]  # several files open as tabs
    return [*cmd, *([f"+{line}"] if line else []), *args]


class EditError(Exception):
    pass


def entry_line(path: Path, table: str, name: str) -> int | None:
    """Line number of '[hosts.name]' in the file."""
    pat = re.compile(rf'^\s*\[\s*{table}\s*\.\s*(?:"{re.escape(name)}"|\'{re.escape(name)}\'|{re.escape(name)})\s*\]')
    try:
        for i, line in enumerate(path.read_text().splitlines(), 1):
            if pat.match(line):
                return i
    except OSError:
        pass
    return None


def items(data: config.Data, tab: str) -> dict:
    return {"ssh": data.hosts, "tun": data.tunnels, "cmd": data.commands, "dep": data.deploys}[tab]


def locate(data: config.Data, tab: str, name: str) -> tuple[Path, int | None]:
    obj = items(data, tab).get(name)
    if obj is None:
        raise EditError(f"no '{name}'")
    path = paths.data_dir() / obj.file
    if tab in ONE_PER_FILE:
        return path, None
    return path, entry_line(path, SECTIONS[tab][1], name)


def with_account(data: config.Data, tab: str, name: str, files: list[Path]) -> tuple[list[Path], int | None]:
    """A server's login and password are in a cred, not in the shared file: open the cred that fits the server
    next to it (a second vim tab). No cred — nothing is added. → (files, line in the 2nd file)."""
    if tab != "ssh" or name not in data.hosts:
        return files, None
    ref = data.hosts[name].cred_source
    if not ref:
        return files, None
    try:
        path = creds.path_of(*creds.parse_ref(ref))
    except creds.CredError:
        return files, None
    return ([*files, path], 1) if path.is_file() else (files, None)


def dir_files(data: config.Data, tab: str, d: str) -> list[Path]:
    """Files a menu folder is built from (including nested folders); files directly in it come first."""
    d = config.norm_dir(d)
    own, deeper = [], []
    for x in items(data, tab).values():
        p = paths.data_dir() / x.file
        if x.group == d and p not in own:
            own.append(p)
        elif (not d or x.group.startswith(d + "/")) and p not in deeper:
            deeper.append(p)
    return own + [p for p in deeper if p not in own]


def find_any(data: config.Data, what: str) -> tuple[str, list[Path], int | None]:
    """For `qc edit`: an entry name (in any section) or a folder/file."""
    for tab in ("ssh", "tun", "cmd", "dep"):
        if what in items(data, tab):
            path, line = locate(data, tab, what)
            return tab, [path], line
    base = paths.data_dir()
    for c in data.creds:
        if what in (c.name, c.ref):
            return "cred", [c.file], None
    p = Path(what).expanduser()
    for cand in (p, base / what, base / f"{what}.toml"):
        if cand.is_file():
            return "", [cand.resolve()], None
    for tab in ("ssh", "tun", "cmd", "dep"):
        files = dir_files(data, tab, what)
        if files and what.strip("/"):
            return tab, files, None
    raise EditError(f"'{what}' not found: no entry, folder or file in {base}")


def unique_name(data: config.Data, tab: str) -> str:
    base, n, have = NEW_NAME[tab], 1, items(data, tab)
    name = base
    while name in have:
        n += 1
        name = f"{base}-{n}"
    return name


def toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass
class Draft:
    """New entry: the template is appended to a file; if it is left untouched in the editor, the file is restored."""
    path: Path
    line: int
    name: str
    original: str | None  # None: the file did not exist
    written: str = ""

    def rollback_if_untouched(self) -> bool:
        try:
            now = self.path.read_text()
        except OSError:
            return False
        if now != self.written:
            return False
        if self.original is None:
            self.path.unlink()
        else:
            self.path.write_text(self.original)
        return True


def new_command(data: config.Data, cwd: str, name: str, tab: str = "cmd") -> Draft:
    """A new command (or deploy) is a new file: commands/<menu folder>/<name>.toml."""
    sub, _, template = SECTIONS[tab]
    name = name.strip().removesuffix(".toml")
    if not config.NAME_RE.match(name):
        raise EditError(f"name '{name}': only Latin letters, digits, . _ -")
    if name in items(data, tab):
        raise EditError(f"'{name}' already exists in {items(data, tab)[name].file}")
    folder = config.norm_dir(cwd)
    path = paths.data_dir() / sub / folder / f"{name}.toml" if folder else paths.data_dir() / sub / f"{name}.toml"
    if path.exists():
        raise EditError(f"{path} already exists")
    text = template.format(name=name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return Draft(path=path, line=1, name=name, original=None, written=text)


def new_entry(data: config.Data, tab: str, cwd: str, new_file: str | None = None) -> Draft:
    """Append an entry template to the current folder's file (or create the file new_file in the section)."""
    sub, _, template = SECTIONS[tab]
    if tab in ONE_PER_FILE:
        raise EditError("one file per entry: use new_command")
    if new_file:
        rel = new_file.strip().strip("/")
        if "/" in rel or rel.startswith("."):
            raise EditError("file name without '/': the menu folder is set by group inside the file")
        if not rel.endswith(".toml"):
            rel += ".toml"
        path = paths.data_dir() / sub / rel
    else:
        own = [f for f in dir_files(data, tab, cwd)
               if any(x.group == config.norm_dir(cwd) and paths.data_dir() / x.file == f
                      for x in items(data, tab).values())]
        if not own:
            raise EditError("the folder has no file of its own")
        path = own[0]
    original = path.read_text() if path.exists() else None
    head = original if original is not None else ""
    if original is None:
        # menu folder = group; the file goes to the section root, so group is written as the full path
        want = config.norm_dir(cwd)
        auto = Path(rel).stem
        if want != auto:
            head = f"group = {toml_str(want or '/')}\n"
    if head and not head.endswith("\n"):
        head += "\n"
    name = unique_name(data, tab)
    body = template.format(name=name)
    text = head + body
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    line = len(head.splitlines()) + 2  # the '[hosts.new-server]' line
    return Draft(path=path, line=line, name=name, original=original, written=text)


@dataclass
class Result:
    ok: bool
    errors: list[str] = field(default_factory=list)
    line: int | None = None   # where the first error is (to reopen there)
    file: Path | None = None
    committed: bool = False
    notes: list[str] = field(default_factory=list)  # what qc did on its own (a login moved into a cred…)


def after_edit(files: list[Path], message: str) -> Result:
    """Check the edited files; if all is good, rebuild ssh_config and commit to ~/qc."""
    from qc import sync

    base = paths.data_dir()
    rels = set()
    for f in files:
        try:
            rels.add(str(f.resolve().relative_to(base.resolve())))
        except ValueError:
            pass
    notes: list[str] = []
    try:
        notes = account.absorb()  # logins typed into shared files go into a cred of whoever saved them
    except Exception:  # noqa: BLE001
        pass
    try:
        config.ensure_ports()  # port = 22 where a server has none
    except OSError:
        pass
    try:
        creds.seal_plain()  # a password typed into a cred file is encrypted at once
    except Exception:  # noqa: BLE001
        pass
    data = config.load()
    mine = {n for store in (data.hosts, data.tunnels, data.commands, data.deploys)
            for n, x in store.items() if x.file in rels or getattr(x, "template_file", "") in rels}
    errors, line, bad_file = [], None, None
    for i in config.check(data):
        if i.level != "error":
            continue
        rel = next((r for r in rels if i.text.startswith(r + ":")), None)
        if rel or any(f"'{n}'" in i.text for n in mine):
            errors.append(str(i))
            if line is None and rel and (m := TOML_LINE_RE.search(i.text)):
                line, bad_file = int(m.group(1)), base / rel
    if errors:
        return Result(False, errors, line, bad_file or (files[0] if files else None), notes=notes)
    try:
        sshgen.write(data)
    except OSError:
        pass
    committed = False
    try:
        if sync.is_repo():
            committed = sync.commit_local(message)
    except Exception:  # the commit is optional: the edit is already on disk and goes out with qc sync
        pass
    return Result(True, committed=committed, notes=notes)


def snapshot(files: list[Path]) -> dict[Path, float]:
    out = {}
    for f in files:
        try:
            out[f] = f.stat().st_mtime_ns
        except OSError:
            out[f] = 0
    return out


# ---------- creds edited in the editor ----------

def is_cred_file(path: Path) -> bool:
    p = path.resolve()
    try:
        if p.parent == creds.shared_dir().resolve():
            return True
        return bool(account.current()) and p.parent == creds.mine_dir().resolve()
    except (OSError, creds.CredError):
        return False


def cred_signature(path: Path) -> tuple | None:
    """What a re-seal depends on: the plain part and the encrypted one."""
    if not path.is_file():
        return None
    c = creds.read_file(path, creds.MINE)
    return (str(sorted(creds.open_part(c).items(), key=str)), c.cipher, c.problem)


def cred_snapshot(files: list[Path]) -> dict[Path, tuple | None]:
    return {f: cred_signature(f) for f in files if is_cred_file(f)}


def creds_to_reseal(before: dict[Path, tuple | None]) -> list[str]:
    """References of the creds whose plain part was changed in the editor: their encrypted copy of it must be
    refreshed (that needs the keys). A plain-text password typed in is encrypted here and now (public key only)."""
    try:
        creds.seal_plain()
    except Exception:  # noqa: BLE001
        pass
    out = []
    for f, sig in before.items():
        if not f.is_file():
            continue
        now = cred_signature(f)
        if now != sig and now and not now[2]:
            scope = creds.SHARED if f.resolve().parent == creds.shared_dir().resolve() else creds.MINE
            out.append(f"{scope}:{f.stem}")
    return out


def remember_password(data: config.Data, server: str, secret: str, login: str = "") -> str:
    """Save a typed password: into the cred that fits the server (a shared one — for everybody), or, if there is
    none, into a new cred of yours for the server's address. Returns what was done."""
    h = data.hosts.get(server)
    if h is None:
        raise creds.CredError(f"no server '{server}'")
    if h.cred_source:
        creds.set_password(h.cred_source, secret)
        who = "everybody's (shared)" if h.cred_source.startswith("shared:") else "your"
        return f"password of the cred {h.cred_source} updated ({who})"
    user = h.user or login.split("@")[0]
    taken = {c.name for c in data.creds if c.scope == creds.MINE}
    name, n = server, 1
    while name in taken:
        n += 1
        name = f"{server}-{n}"
    creds.create(creds.MINE, name, user, [creds.addr_of(h)], secret)
    return f"cred '{name}' created: {user} at {creds.addr_of(h)}"
