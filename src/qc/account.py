"""qc accounts: what is shared and what is personal in the data repo.

Shared (everybody gets it with the next sync): ssh/ tunnels/ commands/ deploy/ — addresses, ports, jumps, steps.
Personal: logins and passwords. Each person has an account folder in the same repo:

  users/<login>/hosts.toml          user / password / sudo_password / identity per server name from ssh/
  users/<login>/secure/identity.age the account's private age key, locked with the account's master password
  users/<login>/secure/recipient.txt
  users/<login>/secure/<name>.age   the account's passwords

Which account is used on this computer — settings `account.login` (`qc login <login>`), it is not synced.
The first `qc login <login>` creates the account and asks for a new master password; on another computer the same
`qc login <login>` (after the repo is synced) asks for that master password and everything saved is there.
A forgotten master password cannot be recovered: the account's passwords are lost, logins in hosts.toml stay.

Logins and passwords written into shared ssh/ files are not used. qc moves them into the account of whoever
saved the file (absorb), so one person's login never reaches the others.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

from qc import paths, settings

USERS = "users"
CRED_FIELDS = ("user", "password", "sudo_password", "identity")
LOGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
HOSTS = "hosts.toml"
HEADER = """\
# Account {login}: your logins and password references for the servers in ssh/ (by server name).
# Only you write here (qc does it when you save a server or a password); the others have their own users/<login>/.
# password / sudo_password are names of entries in users/{login}/secure, not the passwords themselves.
"""
_TABLE_RE = re.compile(r"""^\s*\[\s*hosts\s*\.\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9._-]+))\s*\]""")
_ANY_TABLE_RE = re.compile(r"^\s*\[")
_CRED_LINE_RE = re.compile(rf"^\s*({'|'.join(CRED_FIELDS)})\s*=")


class AccountError(Exception):
    pass


def current() -> str | None:
    login = settings.get("account.login")
    return str(login) if login else None


def check_login(login: str) -> str:
    login = (login or "").strip()
    if not LOGIN_RE.match(login):
        raise AccountError(f"login '{login}': lowercase Latin letters, digits, . _ - (up to 32)")
    return login


def users_dir() -> Path:
    return paths.data_dir() / USERS


def account_dir(login: str) -> Path:
    return users_dir() / login


def secure_dir(login: str) -> Path:
    return account_dir(login) / "secure"


def exists(login: str) -> bool:
    """The account has its key (it was created, here or on another computer)."""
    return (secure_dir(login) / "identity.age").is_file()


def logins() -> list[str]:
    d = users_dir()
    return sorted(p.name for p in d.iterdir() if p.is_dir() and LOGIN_RE.match(p.name)) if d.is_dir() else []


def hosts_file(login: str | None = None) -> Path:
    login = login or current()
    if not login:
        raise AccountError("not logged in — qc login <login>")
    return account_dir(login) / HOSTS


# ---------- the account's hosts.toml ----------

def creds(login: str | None = None) -> tuple[dict[str, dict[str, str]], list[str]]:
    """({server: {field: value}}, problems) from the account's hosts.toml."""
    login = login or current()
    if not login:
        return {}, []
    path = hosts_file(login)
    if not path.is_file():
        return {}, []
    try:
        with path.open("rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        return {}, [f"{USERS}/{login}/{HOSTS}: cannot be read: {e}"]
    out, problems = {}, []
    for name, h in (doc.get("hosts") or {}).items():
        if not isinstance(h, dict):
            continue
        extra = sorted(set(h) - set(CRED_FIELDS))
        if extra:
            problems.append(f"{USERS}/{login}/{HOSTS}: server '{name}': only {', '.join(CRED_FIELDS)} belong here "
                            f"(addresses are shared, in ssh/): {', '.join(extra)} ignored")
        out[str(name)] = {k: str(v) for k, v in h.items() if k in CRED_FIELDS and v not in (None, "")}
    return out, problems


def _q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_creds(values: dict[str, dict[str, str]], login: str | None = None) -> Path:
    login = login or current()
    path = hosts_file(login)
    lines = [HEADER.format(login=login)]
    for name in sorted(values):
        fields = {k: v for k, v in values[name].items() if k in CRED_FIELDS and v}
        if not fields:
            continue
        key = name if re.match(r"^[A-Za-z0-9_-]+$", name) else _q(name)
        lines.append(f"[hosts.{key}]")
        lines += [f"{k} = {_q(fields[k])}" for k in CRED_FIELDS if k in fields]
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("\n".join(lines))
    tmp.replace(path)
    return path


def set_creds(server: str, **fields: str | None) -> Path:
    """Set (value) or clear (None/"") the account's fields for one server."""
    values, _ = creds()
    cur = values.setdefault(server, {})
    for k, v in fields.items():
        if k not in CRED_FIELDS:
            raise AccountError(f"'{k}' is not a login/password field")
        if v:
            cur[k] = str(v)
        else:
            cur.pop(k, None)
    return write_creds(values)


# ---------- logins and passwords written into shared files ----------

def shared_creds(base: Path | None = None) -> dict[Path, dict[str, dict[str, str]]]:
    """{file: {server: {field: value}}} — login/password lines found in shared ssh/*.toml."""
    base = base or paths.data_dir()
    out: dict[Path, dict[str, dict[str, str]]] = {}
    d = base / "ssh"
    if not d.is_dir():
        return out
    for path in sorted(d.rglob("*.toml")):
        found = _scan(path)[0]
        if found:
            out[path] = found
    return out


def _scan(path: Path) -> tuple[dict[str, dict[str, str]], list[str]]:
    """(found credentials, the file's lines without them)."""
    try:
        lines = path.read_text().splitlines(keepends=True)
    except OSError:
        return {}, []
    found: dict[str, dict[str, str]] = {}
    keep: list[str] = []
    server = None
    for line in lines:
        m = _TABLE_RE.match(line)
        if m:
            server = m.group(1) or m.group(2) or m.group(3)
        elif _ANY_TABLE_RE.match(line):
            server = None
        if server and _CRED_LINE_RE.match(line):
            try:
                (k, v), = tomllib.loads(line).items()
            except (tomllib.TOMLDecodeError, ValueError):
                keep.append(line)  # a multi-line value or something odd: leave it, qc check reports it
                continue
            if v not in (None, ""):
                found.setdefault(server, {})[k] = str(v)
            continue
        keep.append(line)
    return found, keep


def absorb(base: Path | None = None) -> list[str]:
    """Move login/password lines from shared ssh/ files into the current account (they win over what was there).
    Not logged in — nothing is moved. Returns what was moved, for messages."""
    if not current():
        return []
    base = base or paths.data_dir()
    moved: list[str] = []
    values, _ = creds()
    changed = False
    for path in sorted((base / "ssh").rglob("*.toml")) if (base / "ssh").is_dir() else []:
        found, keep = _scan(path)
        if not found:
            continue
        for server, fields in found.items():
            values.setdefault(server, {}).update(fields)
            moved += [f"{server}.{k}" for k in fields]
        path.write_text("".join(keep))
        changed = True
    if changed:
        write_creds(values)
    return moved


# ---------- create / log in ----------

def create(login: str, master: str) -> None:
    """A new account: its own age key locked with the master password. Becomes the account of this computer."""
    from qc import vault

    login = check_login(login)
    if exists(login):
        raise AccountError(f"account '{login}' already exists — log in with its master password")
    if not master:
        raise AccountError("the master password is empty")
    prev = current()
    settings.set_value("account.login", login)
    try:
        vault.init(master)
    except Exception:
        settings.set_value("account.login", prev or "")
        raise
    path = hosts_file(login)
    if not path.exists():
        write_creds({}, login)


def login(login: str, master: str):
    """Log in to an existing account on this computer. Returns the unlocked key."""
    from qc import vault

    login = check_login(login)
    if not exists(login):
        raise AccountError(f"no account '{login}' in {users_dir()} — sync first (qc sync) or create it")
    ident = vault.unlock(master, secure_dir(login))
    settings.set_value("account.login", login)
    return ident


def logout() -> None:
    settings.set_value("account.login", "")


# ---------- the old shared vault (one key for everybody, ~/qc/secure) ----------

def legacy_dir() -> Path:
    return paths.data_dir() / "secure"


def legacy_exists() -> bool:
    return (legacy_dir() / "identity.age").is_file()


def import_legacy(old_master: str, only: set[str] | None = None) -> list[str]:
    """Copy passwords of the old shared vault into the current account (re-encrypted with its key).
    Entries the account already has are skipped. Returns the copied names."""
    from qc import vault

    if not current():
        raise AccountError("not logged in — qc login <login>")
    old = vault.unlock(old_master, legacy_dir())
    have = set(vault.names())
    copied = []
    for p in sorted(legacy_dir().glob("*.age")):
        name = p.stem
        if p.name == "identity.age" or name in have or (only is not None and name not in only):
            continue
        vault.put(name, vault.get(name, old, legacy_dir()))
        copied.append(name)
    return copied
