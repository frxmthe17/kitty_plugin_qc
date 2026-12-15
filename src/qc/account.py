"""qc accounts: what is shared and what is personal in the data repo.

Shared (everybody gets it with the next sync): ssh/ tunnels/ commands/ deploy/ — addresses, ports, jumps, steps —
and shared/ (the team's creds, see creds.py). Personal: your logins and passwords, in an account folder:

  users/<login>/creds/<name>.toml   your creds: login, where it fits, the encrypted password (creds.py)
  users/<login>/secure/identity.age the account's private age key, locked with the account's master password
  users/<login>/secure/recipient.txt

Which account is used on this computer — settings `account.login` (`qc login <login>`), it is not synced.
The first `qc login <login>` creates the account and asks for a new master password; on another computer the same
`qc login <login>` (after the repo is synced) asks for that master password and everything saved is there.
A forgotten master password cannot be recovered: the account's passwords are lost, logins stay readable.

Logins and passwords written into shared ssh/ files are not used. qc moves the login into a cred of the account of
whoever saved the file (absorb), so one person's login never reaches the others.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

from qc import paths, settings

USERS = "users"
CRED_FIELDS = ("user", "password", "sudo_password", "identity")  # what used to be written into ssh/*.toml
LOGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
HOSTS = "hosts.toml"  # the old per-account file (before creds); `qc migrate` reads it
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
    """The old users/<login>/hosts.toml (only `qc migrate` and the check for it use it)."""
    login = login or current()
    if not login:
        raise AccountError("not logged in — qc login <login>")
    return account_dir(login) / HOSTS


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
    """Move login lines from shared ssh/ files into a cred of the current account (the server's address).
    Passwords written there are dropped — they are stored only encrypted, in creds. Not logged in — nothing is moved.
    Returns what was done, for messages."""
    from qc import creds

    if not current():
        return []
    base = base or paths.data_dir()
    done: list[str] = []
    own = [c for c in creds.load_all() if c.scope == creds.MINE and not c.problem]
    for path in sorted((base / "ssh").rglob("*.toml")) if (base / "ssh").is_dir() else []:
        found, keep = _scan(path)
        if not found:
            continue
        try:
            hosts = tomllib.loads(path.read_text()).get("hosts") or {}
        except (OSError, tomllib.TOMLDecodeError):
            continue  # not valid TOML: leave the file, qc check reports it
        for server, fields in found.items():
            h = hosts.get(server) or {}
            addr = f"{h.get('host', '')}:{h.get('port') or 22}"
            if "password" in fields or "sudo_password" in fields:
                done.append(f"{server}: a password in a shared file is dropped — passwords are kept only encrypted, "
                            "in Creds")
            user = fields.get("user")
            if not user or not h.get("host"):
                continue
            same = [c for c in own if creds.fits(c, server, addr)]
            if any(c.user == user for c in same):
                continue
            if same:
                done.append(f"{server}: login '{user}' ignored — your cred '{same[0].name}' ({same[0].user}) "
                            "already fits it; change it in the Creds tab")
                continue
            name = _free_name(server, own)
            try:
                c = creds.create(creds.MINE, name, user, [addr], None, identity=fields.get("identity", ""))
            except creds.CredError as e:
                done.append(f"{server}: login '{user}' not moved: {e}")
                continue
            own.append(c)
            done.append(f"{server}: login '{user}' → your cred '{name}'")
        path.write_text("".join(keep))
    return done


def _free_name(base: str, taken) -> str:
    names = {c.name for c in taken}
    name, n = base, 1
    while name in names:
        n += 1
        name = f"{base}-{n}"
    return name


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


def import_legacy(old_master: str) -> list[str]:
    """Copy passwords of the old shared vault (~/qc/secure) into creds of the current account.
    The servers' logins come from the account's old hosts.toml (as in qc migrate); without it — one cred per
    password name, with no login and no address yet (fill them in, or they fit nothing).
    Returns what was created, for messages."""
    from qc import migrate, vault

    if not current():
        raise AccountError("not logged in — qc login <login>")
    old = vault.unlock(old_master, legacy_dir())
    return migrate.from_legacy(current(), legacy_dir(), old)
