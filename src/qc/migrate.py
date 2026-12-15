"""`qc migrate`: the account's old format (users/<login>/hosts.toml + secure/<entry>.age) → creds.

Servers that share a login, a password entry and an address become one cred; a cred whose address also serves
other logins is narrowed with `servers`. The old files are left in place until `qc migrate --cleanup`.
Running it again changes nothing (a cred that already exists is skipped).
"""
from __future__ import annotations

import getpass
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from qc import account, config, creds, paths, vault


class MigrateError(Exception):
    pass


@dataclass
class Planned:
    name: str
    user: str
    use: str
    entry: str | None
    identity: str
    servers: list[str] = field(default_factory=list)
    where: list[str] = field(default_factory=list)
    narrow: bool = False  # written with servers = [...]


def legacy_hosts(login: str) -> tuple[dict[str, dict[str, str]], list[str]]:
    """{server: {field: value}} from users/<login>/hosts.toml."""
    path = account.hosts_file(login)
    if not path.is_file():
        return {}, []
    try:
        with path.open("rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise MigrateError(f"{path}: cannot be read: {e}") from None
    out = {}
    for name, h in (doc.get("hosts") or {}).items():
        if isinstance(h, dict):
            out[str(name)] = {k: str(v) for k, v in h.items() if k in account.CRED_FIELDS and v not in (None, "")}
    return out, []


def plan(old: dict[str, dict[str, str]], addr: dict[str, str]) -> tuple[list[Planned], list[str]]:
    """Group the servers' old fields into creds. addr — {server: host:port}. → (creds, notes)."""
    notes: list[str] = []
    groups: dict[tuple, list[str]] = {}
    for server, f in sorted(old.items()):
        if server not in addr:
            notes.append(f"server '{server}' (in the old hosts.toml) is not in ssh/ — skipped")
            continue
        user, pw, sp, ident = f.get("user", ""), f.get("password"), f.get("sudo_password"), f.get("identity", "")
        # a cred without a password is per address (the same login on two machines is two creds: a password set
        # for one must not apply to the other); one password entry is one password, so it may span addresses
        here = addr[server]
        if sp and sp == pw:
            groups.setdefault((user, pw, "both", ident, ""), []).append(server)
            continue
        if user or pw or ident:
            groups.setdefault((user, pw, "login", ident, "" if pw else here), []).append(server)
        if sp:
            groups.setdefault((user, sp, "sudo", "", ""), []).append(server)

    # an address that serves several logins (or sudo passwords): those creds are narrowed to their servers
    narrow: set[tuple] = set()
    for kind in ("login", "sudo"):
        by_addr: dict[str, set[tuple]] = {}
        for key, servers in groups.items():
            if kind in (("login", "sudo") if key[2] == "both" else (key[2],)):
                for s in servers:
                    by_addr.setdefault(addr[s], set()).add(key)
        for keys in by_addr.values():
            if len(keys) > 1:
                narrow |= keys

    out: list[Planned] = []
    taken: set[str] = set()
    for key in sorted(groups, key=lambda k: (k[1] or groups[k][0], k[2], k[0], k[3])):
        user, entry, use, ident, _ = key
        servers = groups[key]
        base = entry or servers[0]
        cands = [base] + ([f"{base}-sudo"] if use == "sudo" else []) + [f"{base}-{n}" for n in range(2, 99)]
        name = next(c for c in cands if c not in taken)
        taken.add(name)
        where = list(dict.fromkeys(addr[s] for s in servers))
        out.append(Planned(name=name, user=user, use=use, entry=entry, identity=ident,
                           servers=servers if key in narrow else [], where=where, narrow=key in narrow))
    return out, notes


def _read_entry(src: Path, entry: str, ident) -> str | None:
    path = src / f"{entry}.age"
    if not (vault.NAME_RE.match(entry) and path.is_file()):
        return None
    pyrage = vault._pyrage()
    try:
        return pyrage.decrypt(path.read_bytes(), [ident]).decode()
    except pyrage.DecryptError:
        raise MigrateError(f"password '{entry}' is encrypted with another key (not this account's)") from None


@dataclass
class Row:
    name: str
    user: str
    where: str
    use: str
    password: str
    servers: str
    state: str  # created | exists


def convert(login: str, old: dict[str, dict[str, str]], addr: dict[str, str], src: Path | None, ident,
            notes: list[str]) -> list[Row]:
    """Write the creds (needs the current account to be `login`). src/ident — where the passwords are read from."""
    planned, extra = plan(old, addr)
    notes += extra
    rows: list[Row] = []
    for p in planned:
        secret = None
        if p.entry:
            if src is not None and ident is not None:
                secret = _read_entry(src, p.entry, ident)
            if secret is None:
                notes.append(f"cred '{p.name}': password '{p.entry}' is not in the old vault — "
                             "the cred has no password (Ctrl+P in Creds adds it)")
        path = creds.path_of(creds.MINE, p.name)
        state, has = "created", bool(secret)
        if path.exists():
            cur = creds.read_file(path, creds.MINE)
            if (cur.user, sorted(cur.where), sorted(cur.servers), cur.use, cur.identity) != \
                    (p.user, sorted(p.where), sorted(p.servers), p.use, p.identity):
                notes.append(f"cred '{p.name}' already exists with other contents — left as it is")
            state, has = "exists", cur.has_password
        else:
            creds.create(creds.MINE, p.name, p.user, p.where, secret, use=p.use, servers=p.servers,
                         identity=p.identity)
        rows.append(Row(p.name, p.user, ", ".join(p.where), p.use, "yes" if has else "no",
                        ", ".join(p.servers or [s for s, a in addr.items() if a in p.where]) or "—", state))
    return rows


def print_rows(rows: list[Row]) -> None:
    head = ("cred", "user", "where", "use", "password", "servers", "")
    table = [head] + [(r.name, r.user or "—", r.where, r.use, r.password, r.servers, r.state) for r in rows]
    w = [max(len(str(row[i])) for row in table) for i in range(len(head))]
    for row in table:
        print("  ".join(str(c).ljust(w[i]) for i, c in enumerate(row)).rstrip())


def _addresses(data: config.Data) -> dict[str, str]:
    return {n: creds.addr_of(h) for n, h in data.hosts.items()}


def run(cleanup: bool = False) -> None:
    """The command `qc migrate [--cleanup]`."""
    from qc import sync

    login = account.current()
    if not login:
        raise MigrateError("not logged in — qc login <login>")
    if cleanup:
        return _cleanup(login)
    old, _ = legacy_hosts(login)
    secdir = account.secure_dir(login)
    entries = sorted({e for f in old.values() for e in (f.get("password"), f.get("sudo_password")) if e})
    have = [e for e in entries if (secdir / f"{e}.age").is_file()]
    ident = None
    if have:
        try:
            ident = vault.unlock(getpass.getpass(f"qc: master password of '{login}': "), secdir)
        except (EOFError, KeyboardInterrupt):
            raise MigrateError("cancelled") from None
        except vault.VaultError as e:
            raise MigrateError(str(e)) from None
    if not old:
        print(f"nothing to convert: {account.hosts_file(login)} does not exist")
    config.ensure_ports(paths.data_dir())  # port = 22 in ssh/*.toml where it is missing
    data = config.load()
    notes: list[str] = []
    rows = convert(login, old, _addresses(data), secdir, ident, notes)
    # the servers the creds fit now (the daemon and the menu see them at once)
    data = config.load()
    by = {r.name: r for r in rows}
    for c in data.creds:
        if c.scope == creds.MINE and c.name in by:
            by[c.name].servers = ", ".join(creds.servers_for(c, data.hosts)) or "—"
    if rows:
        print_rows(rows)
    for n in notes:
        print(f"⚠ {n}")
    try:
        sync.commit_local("qc migrate: creds")
    except Exception as e:  # noqa: BLE001 — files are written; the next qc sync commits them
        print(f"⚠ not committed: {e}")
    if old:
        old_age = [f"secure/{e}.age" for e in entries if (secdir / f"{e}.age").is_file()]
        left = [f"{account.USERS}/{login}/{account.HOSTS}"] + \
               ([f"{len(old_age)} password file(s) in {account.USERS}/{login}/secure/"] if old_age else [])
        print(f"\nLeft in place: {' and '.join(left)}. After checking (qc check, the Creds tab), "
              "remove them with: qc migrate --cleanup")


def _cleanup(login: str) -> None:
    from qc import sync

    mine = creds.load_dir(creds.mine_dir(login), creds.MINE)
    if not mine:
        raise MigrateError("no creds yet — run qc migrate first, then clean up")
    secdir = account.secure_dir(login)
    gone = []
    for p in sorted(secdir.glob("*.age")):
        if p.name != vault.IDENTITY:
            p.unlink()
            gone.append(f"{account.USERS}/{login}/secure/{p.name}")
    hosts = account.hosts_file(login)
    if hosts.is_file():
        hosts.unlink()
        gone.append(f"{account.USERS}/{login}/{account.HOSTS}")
    for g in gone:
        print(f"removed {g}")
    if not gone:
        print("nothing to remove")
        return
    try:
        sync.commit_local("qc migrate: old files removed")
    except Exception as e:  # noqa: BLE001
        print(f"⚠ not committed: {e}")


def from_legacy(login: str, legacy: Path, old_ident) -> list[str]:
    """qc login → copy from the old shared vault (~/qc/secure). Returns messages."""
    old, _ = legacy_hosts(login)
    data = config.load()
    notes: list[str] = []
    if old:
        rows = convert(login, old, _addresses(data), legacy, old_ident, notes)
        out = [f"cred '{r.name}' ({r.state}, password {r.password})" for r in rows]
    else:
        out = []
        for p in sorted(legacy.glob("*.age")):
            if p.name == vault.IDENTITY or not vault.NAME_RE.match(p.stem):
                continue
            if creds.path_of(creds.MINE, p.stem).exists():
                continue
            secret = _read_entry(legacy, p.stem, old_ident)
            creds.create(creds.MINE, p.stem, "", [], secret)
            out.append(f"cred '{p.stem}' (no login and no address yet — fill them in the Creds tab)")
    return out + notes
