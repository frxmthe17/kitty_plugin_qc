"""Editing ~/qc data in an editor (vim): find an entry's file and line, template for a new entry, check after exit."""
from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from qc import account, config, hosttext, paths, settings, sshgen

# menu section → (folder in ~/qc, TOML table, template for a new entry)
SECTIONS = {
    "ssh": ("ssh", "hosts", '''
[hosts.{name}]
host = ""                 # address
port = 22                 # always written
user = ""                 # the login; yours instead of the team's — users/<you>/hosts.toml (Passwords tab)
password = ""             # plain text on disk, encrypted in git (the team's key); Ctrl+P in Passwords sets it too
# sudo_password = ""      # typed at a sudo prompt by `qc deploy`
# identity = "~/.ssh/id_ed25519"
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
on = "{{{{server}}}}"         # a server from ssh/; its sudo_password is typed at the sudo prompt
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


def editor_cmd(files: list[Path], line: int | None = None) -> list[str]:
    cmd = editor()
    if not shutil.which(cmd[0]):
        raise EditError(f"editor '{cmd[0]}' not found: install vim or set qc config edit.editor <command>")
    args = [str(f) for f in files]
    if len(files) > 1 and is_vim(cmd):
        return [*cmd, "-p", *args]  # a folder: its files open as tabs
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
        config.ensure_ports()  # port = 22 where a server has none
    except OSError:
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
    except Exception as e:  # the edit is on disk; qc sync commits it later — unless the filter refuses (no key)
        notes.append(f"not committed: {e}")
    return Result(True, committed=committed, notes=notes)


def snapshot(files: list[Path]) -> dict[Path, float]:
    out = {}
    for f in files:
        try:
            out[f] = f.stat().st_mtime_ns
        except OSError:
            out[f] = 0
    return out


# ---------- passwords ----------

def set_secret(data: config.Data, server: str, field: str, value: str, scope: str) -> str:
    """Write a password (field: password | sudo_password) of a server into the team's file (scope "system") or
    into your own users/<you>/hosts.toml (scope "mine"). Plain text on disk — the git filter encrypts it on commit.
    Returns what was done. Refuses early if the commit would not be able to encrypt it."""
    h = data.hosts.get(server)
    if h is None:
        raise EditError(f"no server '{server}'")
    if field not in hosttext.SECRETS:
        raise EditError(f"field: {', '.join(hosttext.SECRETS)}")
    from qc import vault

    if scope == "system":
        if not vault.system_initialized():
            raise EditError("the team's key is not set up — qc system init (or set your own password: scope mine)")
        path = paths.data_dir() / h.file
    else:
        me = account.current()
        if not me or not vault.initialized():
            raise EditError("not logged in — qc login <login>")
        path = account.hosts_file(me)
    text = path.read_text() if path.exists() else ""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(hosttext.set_field(text, server, field, value))
    what = "sudo password" if field == "sudo_password" else "password"
    who = "the team's — everybody gets it with the next sync" if scope == "system" else "yours"
    return f"{what} of {server} saved in {path.relative_to(paths.data_dir())} ({who})"


def default_scope(h: config.Host, field: str = "password") -> str:
    """Where a typed password goes: where the current one comes from; no password — yours if you are logged in."""
    src = h.sources.get(field)
    if src:
        return src
    return "mine" if account.current() else "system"


def _move_fields(data: config.Data, server: str, to: str, move: bool) -> str:
    """to "mine": fields that come from the team's file → your hosts.toml (move: removed from the team's file).
    to "system": your fields → the team's file (over its values), removed from yours."""
    from qc import vault

    h = data.hosts.get(server)
    if h is None:
        raise EditError(f"no server '{server}'")
    src = "system" if to == "mine" else "mine"
    if any(s == src for s in h.locked.values()):
        raise EditError("a password is still encrypted — qc unlock first")
    fields = [f for f in hosttext.FIELDS if h.sources.get(f) == src and getattr(h, f)]
    if not fields:
        raise EditError(f"nothing to move: no fields come from {src}")
    me = account.current()
    if not me or not vault.initialized():
        raise EditError("not logged in — qc login <login>")
    if to == "system" and not vault.system_initialized():
        raise EditError("the team's key is not set up — qc system init")
    team, mine = paths.data_dir() / h.file, account.hosts_file(me)
    dst, srcp = (mine, team) if to == "mine" else (team, mine)
    dtext = dst.read_text() if dst.exists() else ""
    stext = srcp.read_text() if srcp.exists() else ""
    for f in fields:
        dtext = hosttext.set_field(dtext, server, f, getattr(h, f))
        if to == "system" or move:
            stext = hosttext.remove_field(stext, server, f)
    if to == "system":
        stext = hosttext.drop_empty_section(stext, server)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(dtext)
    if stext != (srcp.read_text() if srcp.exists() else ""):
        srcp.write_text(stext)
    return ", ".join(fields)


def make_mine(data: config.Data, server: str, move: bool = False) -> str:
    f = _move_fields(data, server, "mine", move)
    return f"{f} of {server} copied to your own file" + (" and removed from the team's" if move else "")


def make_system(data: config.Data, server: str) -> str:
    f = _move_fields(data, server, "system", True)
    return f"{f} of {server} moved to the team's file — everybody sees them"
