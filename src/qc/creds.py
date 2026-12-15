"""Creds: a login (and a password) for the servers at some addresses — like a saved login in a browser.

One cred = one file, `users/<login>/creds/<name>.toml` (yours) or `shared/creds/<name>.toml` (the team's):

    user = "me"
    where = ["10.0.0.1:22"]       # host:port of the servers it fits
    # servers = ["db"]            # optional: only these servers (one address, different logins)
    use = "login"                 # login | sudo | both
    updated = 2026-12-15T14:03:00Z
    # from = "shared/bastion@2026-12-10T09:00:00Z"   # a copy of a shared cred: which version it was taken from
    password = \"\"\"
    -----BEGIN AGE ENCRYPTED FILE-----
    ...
    -----END AGE ENCRYPTED FILE-----
    \"\"\"

Everything but the password is plain text: what lies where is visible without a master password. The encrypted
part holds the password and, once more, user / where / servers / use. When the password is read, the plain part is
compared with the encrypted one: if they differ (the file was edited by hand), the password is not given out until
the change is confirmed in the menu (the view, Ctrl+S) — nobody can quietly re-point a password to another address.

Which cred a server gets (config.load → assign): your own by the server's address, otherwise a shared one;
separately for logging in (use login|both) and for sudo (use sudo|both).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from qc import account, paths, vault

MINE, SHARED = "mine", "shared"
USES = ("login", "sudo", "both")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
ARMOR = "BEGIN AGE ENCRYPTED FILE"
ORIGIN_RE = re.compile(r"^shared/(.+)@(.+)$")

CHANGED_MSG = "cred '{name}' was changed outside qc — open it in the menu and confirm (Ctrl+S in the view)"


class CredError(Exception):
    pass


# ---------- time ----------

def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def aware(t: dt.datetime) -> dt.datetime:
    """A TOML local datetime (no zone) is taken as this computer's time."""
    return t.astimezone() if t.tzinfo is None else t


def fmt_ts(t: dt.datetime | None) -> str:
    return aware(t).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


def parse_ts(value) -> dt.datetime | None:
    if isinstance(value, dt.datetime):
        return aware(value)
    if isinstance(value, dt.date):
        return aware(dt.datetime(value.year, value.month, value.day))
    if isinstance(value, str) and value.strip():
        try:
            return aware(dt.datetime.fromisoformat(value.strip()))
        except ValueError:
            return None
    return None


def show_ts(t: dt.datetime | None) -> str:
    return aware(t).astimezone().strftime("%Y-%m-%d %H:%M") if t else ""


# ---------- the model ----------

@dataclass
class Cred:
    name: str
    scope: str                       # mine | shared
    file: Path
    user: str = ""
    where: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    use: str = "login"
    updated: dt.datetime | None = None
    origin: str = ""                 # `from`: "shared/<name>@<updated>" — a copy of a shared cred
    identity: str = ""               # path of an ssh key
    cipher: str = ""                 # the armored age text (or, plain=True, a password typed into the file by hand)
    plain: bool = False
    problem: str = ""                # the file cannot be used

    @property
    def ref(self) -> str:
        return f"{self.scope}:{self.name}"

    @property
    def has_password(self) -> bool:
        return bool(self.cipher)

    @property
    def rel(self) -> str:
        try:
            return str(self.file.relative_to(paths.data_dir()))
        except ValueError:
            return str(self.file)

    @property
    def origin_parts(self) -> tuple[str, dt.datetime | None] | None:
        m = ORIGIN_RE.match(self.origin or "")
        return (m.group(1), parse_ts(m.group(2))) if m else None

    @property
    def kinds(self) -> tuple[str, ...]:
        return ("login", "sudo") if self.use == "both" else (self.use,)


def norm_addr(s: str) -> str:
    """'10.0.0.1' → '10.0.0.1:22'."""
    s = str(s).strip()
    host, sep, port = s.rpartition(":")
    return s if sep and host and port.isdigit() else f"{s}:22"


def addr_of(h) -> str:
    return f"{h.host}:{h.port or 22}"


def open_part(c: Cred) -> dict:
    """What is repeated inside the encrypted part."""
    return {"user": c.user, "where": sorted(norm_addr(w) for w in c.where), "servers": sorted(c.servers), "use": c.use}


def parse_ref(ref: str) -> tuple[str, str]:
    scope, sep, name = (ref or "").partition(":")
    if not sep or scope not in (MINE, SHARED) or not name:
        raise CredError(f"bad cred reference '{ref}' (mine:<name> or shared:<name>)")
    return scope, name


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name) or name.endswith(".toml"):
        raise CredError(f"bad name '{name}': only Latin letters, digits, . _ -")
    return name


def mine_dir(login: str | None = None) -> Path:
    login = login or account.current()
    if not login:
        raise CredError("not logged in — qc login <login> (the first login creates the account)")
    return account.account_dir(login) / "creds"


def shared_dir() -> Path:
    return paths.data_dir() / "shared" / "creds"


def path_of(scope: str, name: str) -> Path:
    return (shared_dir() if scope == SHARED else mine_dir()) / f"{check_name(name)}.toml"


# ---------- reading ----------

def read_file(path: Path, scope: str) -> Cred:
    c = Cred(name=path.stem, scope=scope, file=path)
    try:
        with path.open("rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        c.problem = f"cannot be read: {e}"
        return c
    if not NAME_RE.match(c.name):
        c.problem = "name of the file: only Latin letters, digits, . _ -"
    c.user = str(doc.get("user") or "")

    def strings(key: str) -> list[str]:
        v = doc.get(key)
        if v is None:
            return []
        if isinstance(v, str):
            return [v]
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            return list(v)
        c.problem = c.problem or f"{key} must be a list of strings"
        return []

    c.where, c.servers = strings("where"), strings("servers")
    c.use = str(doc.get("use") or "login")
    if c.use not in USES:
        c.problem = c.problem or f"use = '{c.use}': one of {', '.join(USES)}"
    c.updated = parse_ts(doc.get("updated"))
    c.origin = str(doc.get("from") or "")
    c.identity = str(doc.get("identity") or "")
    pw = doc.get("password")
    if isinstance(pw, str) and pw:
        c.cipher, c.plain = pw, ARMOR not in pw
    return c


def load_dir(d: Path, scope: str) -> list[Cred]:
    if not d.is_dir():
        return []
    return [read_file(p, scope) for p in sorted(d.glob("*.toml"))]


def load_all(login: str | None = None) -> list[Cred]:
    """Your creds and the shared ones."""
    login = login or account.current()
    mine = load_dir(account.account_dir(login) / "creds", MINE) if login else []
    return mine + load_dir(shared_dir(), SHARED)


def get(ref: str) -> Cred:
    scope, name = parse_ref(ref)
    path = path_of(scope, name)
    if not path.is_file():
        raise CredError(f"no cred '{ref}'")
    c = read_file(path, scope)
    if c.problem:
        raise CredError(f"cred '{ref}': {c.problem}")
    return c


def find(name: str) -> Cred:
    """By 'mine:x' / 'shared:x', or by a bare name: yours first, then the shared one."""
    if ":" in name and name.split(":", 1)[0] in (MINE, SHARED):
        return get(name)
    for scope in (MINE, SHARED):
        try:
            return get(f"{scope}:{name}")
        except CredError as e:
            if scope == SHARED:
                raise CredError(f"no cred '{name}'") from e
    raise CredError(f"no cred '{name}'")


# ---------- writing ----------

def _q(s: str) -> str:
    out = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{out}"'


def render(c: Cred) -> str:
    """The file as qc writes it — one field order, so a git diff is readable."""
    lines = [f"user = {_q(c.user)}", "where = [" + ", ".join(_q(w) for w in c.where) + "]"]
    if c.servers:
        lines.append("servers = [" + ", ".join(_q(s) for s in c.servers) + "]")
    lines.append(f"use = {_q(c.use)}")
    if c.updated:
        lines.append(f"updated = {fmt_ts(c.updated)}")
    if c.origin:
        lines.append(f"from = {_q(c.origin)}")
    if c.identity:
        lines.append(f"identity = {_q(c.identity)}")
    if c.cipher and not c.plain:
        lines.append('password = """\n' + c.cipher.strip() + '\n"""')
    elif c.cipher:
        lines.append(f"password = {_q(c.cipher)}")
    return "\n".join(lines) + "\n"


def _atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def _recipient(scope: str):
    return vault.shared_recipient() if scope == SHARED else vault._recipient()


def encrypt(c: Cred, secret: str) -> str:
    payload = json.dumps({"password": secret, **open_part(c)}, ensure_ascii=False, sort_keys=True)
    return vault._pyrage().encrypt(payload.encode(), [_recipient(c.scope)], armored=True).decode()


def write(c: Cred, secret: str | None) -> None:
    """Save the cred; secret — its password in the clear (encrypted here), None/"" — no password."""
    if not c.updated:
        c.updated = now()
    try:
        c.cipher, c.plain = (encrypt(c, secret), False) if secret else ("", False)
    except vault.VaultError as e:
        raise CredError(str(e)) from None
    _atomic(c.file, render(c))


def decrypt_raw(c: Cred, keys) -> tuple[str, dict]:
    """(password, the open part copied inside) — without comparing it with the file."""
    if not c.cipher:
        raise CredError(f"cred '{c.name}' has no password")
    if c.plain:
        return c.cipher, open_part(c)
    ident = keys.for_scope(c.scope) if keys else None
    if ident is None:
        if c.scope == SHARED and keys is not None:
            raise CredError("no access to the shared creds: ask a member to run qc shared add "
                            f"{account.current() or '<your login>'}")
        raise CredError("the password vault is locked")
    pyrage = vault._pyrage()
    try:
        data = json.loads(pyrage.decrypt(c.cipher.encode(), [ident]).decode())
    except pyrage.DecryptError:
        raise CredError(f"cred '{c.name}' is encrypted with another key "
                        f"({'the shared one' if c.scope == SHARED else 'not this account'})") from None
    except ValueError:
        raise CredError(f"cred '{c.name}': the encrypted part is damaged") from None
    return str(data.get("password", "")), {k: data.get(k) for k in ("user", "where", "servers", "use")}


def password(ref: str, keys) -> str:
    """The password, if the plain part still matches the encrypted one."""
    c = get(ref)
    if c.plain:
        raise CredError(f"cred '{c.name}': the password in the file is not encrypted yet — "
                        "save it from the menu or qc cred set")
    secret, inner = decrypt_raw(c, keys)
    if inner != open_part(c):
        raise CredError(CHANGED_MSG.format(name=c.name))
    return secret


def verify(c: Cred, keys) -> str:
    """ok | nopass | plain | changed | noaccess | broken — for the menu's ⚠ column (needs the keys)."""
    if not c.cipher:
        return "nopass"
    if c.plain:
        return "plain"
    try:
        _, inner = decrypt_raw(c, keys)
    except CredError as e:
        return "noaccess" if "no access" in str(e) else "broken"
    return "ok" if inner == open_part(c) else "changed"


def create(scope: str, name: str, user: str, where: list[str], secret: str | None, use: str = "login",
           servers: list[str] | None = None, identity: str = "") -> Cred:
    name = check_name(name)
    if use not in USES:
        raise CredError(f"use: one of {', '.join(USES)}")
    path = path_of(scope, name)
    if path.exists():
        raise CredError(f"cred '{scope}:{name}' already exists")
    c = Cred(name=name, scope=scope, file=path, user=user.strip(), where=[norm_addr(w) for w in where if w.strip()],
             servers=list(servers or []), use=use, identity=identity, updated=now())
    write(c, secret)
    return c


def set_password(ref: str, secret: str | None) -> Cred:
    """A new password for the cred (needs only the public key). The change time is now."""
    c = get(ref)
    c.updated = now()
    write(c, secret)
    return c


def reseal(ref: str, keys) -> bool:
    """After the plain part was edited by hand (or confirmed in the menu): encrypt the password again with the
    current plain part. True — something was rewritten."""
    c = get(ref)
    if not c.cipher:
        return False
    secret, inner = decrypt_raw(c, keys)
    if not c.plain and inner == open_part(c):
        return False
    c.updated = now()
    write(c, secret)
    return True


def seal_plain() -> tuple[list[str], list[str]]:
    """A password typed into a cred file by hand (`password = "abc"`) is encrypted now, with the public key only.
    → (sealed refs, files that could not be sealed — they must not be committed)."""
    done, bad = [], []
    for c in load_all():
        if c.problem or not (c.cipher and c.plain):
            continue
        secret = c.cipher
        try:
            c.updated = now()
            write(c, secret)
            done.append(c.ref)
        except CredError:
            bad.append(c.rel)
    return done, bad


def delete(ref: str) -> None:
    scope, name = parse_ref(ref)
    try:
        path_of(scope, name).unlink()
    except FileNotFoundError:
        raise CredError(f"no cred '{ref}'") from None


# ---------- shared ↔ mine ----------

def take(ref: str, keys) -> Cred:
    """A shared cred → your own copy (same name), remembering which version it was taken from."""
    scope, name = parse_ref(ref)
    if scope != SHARED:
        raise CredError("only a shared cred can be taken")
    src = get(ref)
    secret = password(ref, keys) if src.cipher else None
    if path_of(MINE, name).exists():
        raise CredError(f"you already have a cred '{name}' — refresh the copy instead")
    dst = Cred(name=name, scope=MINE, file=path_of(MINE, name), user=src.user, where=list(src.where),
               servers=list(src.servers), use=src.use, identity=src.identity, updated=src.updated,
               origin=f"shared/{name}@{fmt_ts(src.updated)}")
    write(dst, secret)
    return dst


def push(ref: str, keys, overwrite: bool = False) -> Cred:
    """Your cred → the shared one (encrypted with the team's key); yours becomes a copy of it."""
    scope, name = parse_ref(ref)
    if scope != MINE:
        raise CredError("only your own cred can be sent to the shared ones")
    src = get(ref)
    secret = password(ref, keys) if src.cipher else None
    dpath = path_of(SHARED, name)
    if dpath.exists() and not overwrite:
        raise CredError(f"shared cred '{name}' already exists")
    stamp = now()
    dst = Cred(name=name, scope=SHARED, file=dpath, user=src.user, where=list(src.where),
               servers=list(src.servers), use=src.use, identity=src.identity, updated=stamp)
    write(dst, secret)
    src.origin, src.updated = f"shared/{name}@{fmt_ts(stamp)}", stamp
    write(src, secret)
    return dst


def refresh(ref: str, keys) -> Cred:
    """Your copy ← the current shared cred it was taken from."""
    c = get(ref)
    parts = c.origin_parts
    if not parts:
        raise CredError(f"'{c.name}' is not a copy of a shared cred (no from = …)")
    sref = f"shared:{parts[0]}"
    src = get(sref)
    secret = password(sref, keys) if src.cipher else None
    c.user, c.where, c.servers, c.use, c.identity = src.user, list(src.where), list(src.servers), src.use, src.identity
    c.updated, c.origin = src.updated, f"shared/{src.name}@{fmt_ts(src.updated)}"
    write(c, secret)
    return c


# ---------- matching with servers ----------

def fits(c: Cred, name: str, addr: str) -> bool:
    return addr in {norm_addr(w) for w in c.where} and (not c.servers or name in c.servers)


def servers_for(c: Cred, hosts: dict) -> list[str]:
    return [n for n, h in hosts.items() if fits(c, n, addr_of(h))]


def where_text(c: Cred, hosts: dict) -> str:
    """'10.0.0.1:22 → db, web' (one address after another)."""
    out = []
    for w in c.where:
        a = norm_addr(w)
        names = [n for n, h in hosts.items() if addr_of(h) == a and (not c.servers or n in c.servers)]
        out.append(f"{w} → {', '.join(names) if names else '—'}")
    return "; ".join(out)


def source_text(c: Cred) -> str:
    if c.scope == SHARED:
        return "shared"
    return "copy of shared" if c.origin_parts else "mine"


def shared_newer(c: Cred, shared: dict[str, Cred]) -> bool:
    """The copy was taken from an older version than the shared cred has now."""
    parts = c.origin_parts
    if not parts or parts[0] not in shared:
        return False
    cur, taken = shared[parts[0]].updated, parts[1]
    return bool(cur and (taken is None or aware(cur) > aware(taken)))


def assign(hosts: dict, creds: list[Cred]) -> list[tuple[str, str]]:
    """Give every server the user / password / identity of the cred that fits it (own first, then shared),
    for logging in and for sudo. → [(level, text)] problems (two creds fit one server, a cred fits nothing…)."""
    issues: list[tuple[str, str]] = []
    usable = [c for c in creds if not c.problem]
    clashes: dict[tuple, list[str]] = {}
    for h in hosts.values():
        addr = addr_of(h)
        fit = [c for c in usable if fits(c, h.name, addr)]
        for kind in ("login", "sudo"):
            cand = [c for c in fit if kind in c.kinds]
            pick = None
            for scope in (MINE, SHARED):
                tier = sorted((c for c in cand if c.scope == scope), key=lambda c: c.name)
                if len(tier) > 1:
                    clashes.setdefault((scope, kind, tuple(c.name for c in tier)), []).append(h.name)
                if tier and pick is None:
                    pick = tier[0]
            if pick is None:
                continue
            if kind == "login":
                h.user = pick.user or None
                h.identity = pick.identity or None
                h.cred_source = pick.ref
                h.password = pick.ref if pick.has_password else None
            else:
                h.sudo_source = pick.ref
                h.sudo_password = pick.ref if pick.has_password else None
    by_ref = {(c.scope, c.name): c for c in usable}
    for (scope, kind, names), srv in sorted(clashes.items()):
        first = by_ref[(scope, names[0])]
        who = "your" if scope == MINE else "shared"
        issues.append(("error", f"{first.rel}: {who} {kind} creds {', '.join(names)} all fit "
                                f"{'server' if len(srv) == 1 else 'servers'} {', '.join(sorted(srv))} — "
                                "narrow one with servers = [\"…\"] or change where"))
    for c in creds:
        if c.problem:
            issues.append(("error", f"{c.rel}: {c.problem}"))
            continue
        if c.plain:
            issues.append(("warning", f"{c.rel}: the password is not encrypted — qc encrypts it when the file is saved "
                                      "(Ctrl+E in Creds, or qc cred set)"))
        for s in c.servers:
            if s not in hosts:
                issues.append(("warning", f"{c.rel}: servers: '{s}' is not in ssh/"))
        if not servers_for(c, hosts):
            issues.append(("warning", f"{c.rel}: cred '{c.name}' fits no server "
                                      f"(where: {', '.join(c.where) or 'empty'})"))
    return issues


# ---------- for the menu and the command line ----------

def warnings(c: Cred, hosts: dict, shared: dict[str, Cred], state: str | None, rejected: bool) -> list[str]:
    """The ⚠ column. state — from the daemon (verify), None while the keys are locked."""
    out = []
    if c.problem:
        return ["broken file"]
    if not servers_for(c, hosts):
        out.append("fits no server")
    if shared_newer(c, shared):
        out.append("newer in shared")
    if not c.cipher:
        out.append("no password")
    if state == "changed":
        out.append("changed outside qc")
    elif state == "broken":
        out.append("cannot be decrypted")
    elif state == "plain":
        out.append("password not encrypted")
    if rejected:
        out.append("rejected by the server")
    return out
