"""`qc migrate`: "Creds v2" (users/<login>/creds/*.toml, shared/creds/*.toml, shared/secure/) → "Connections v3"
(the login and password right in the server's entry; your own ones in users/<login>/hosts.toml; users/system/secure/).

For every server the v2 cred that fits it (yours first, then a shared one) is read and decrypted (the master password
is asked). By default everything goes to the team's file ssh/*.toml; the creds named in `--mine name1,name2` go to
your own users/<login>/hosts.toml. The plan is shown as a table and confirmed; the files are edited as text (comments
stay); the filter (gitfilter.py) is installed and the result committed — in git the passwords are ciphers.
Running it again changes nothing. The old files are removed with `qc migrate --cleanup` after checking.
"""
from __future__ import annotations

import getpass
import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from qc import account, config, gitfilter, hosttext, paths, sync, vault


class MigrateError(Exception):
    pass


@dataclass
class V2:
    name: str
    scope: str  # mine | shared
    user: str = ""
    where: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    use: str = "login"
    identity: str = ""
    password: str = ""  # a cipher, or plain text typed into the file
    file: Path | None = None


def norm_addr(s: str) -> str:
    s = str(s).strip()
    host, sep, port = s.rpartition(":")
    return s if sep and host and port.isdigit() else f"{s}:22"


def read_dir(d: Path, scope: str) -> list[V2]:
    out = []
    for p in sorted(d.glob("*.toml")) if d.is_dir() else []:
        try:
            doc = tomllib.loads(p.read_text())
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise MigrateError(f"{p}: cannot be read: {e}") from None

        def strings(k: str) -> list[str]:
            v = doc.get(k)
            return [v] if isinstance(v, str) else [str(x) for x in (v or [])]

        out.append(V2(name=p.stem, scope=scope, user=str(doc.get("user") or ""), where=strings("where"),
                      servers=strings("servers"), use=str(doc.get("use") or "login"),
                      identity=str(doc.get("identity") or ""), password=str(doc.get("password") or ""), file=p))
    return out


def old_dirs(login: str) -> tuple[Path, Path]:
    return account.account_dir(login) / "creds", paths.data_dir() / "shared" / "creds"


def old_shared_secure() -> Path:
    return paths.data_dir() / "shared" / "secure"


def fits(c: V2, name: str, addr: str) -> bool:
    return addr in {norm_addr(w) for w in c.where} and (not c.servers or name in c.servers)


def kinds(c: V2) -> tuple[str, ...]:
    return ("login", "sudo") if c.use == "both" else (c.use,)


def secret_of(c: V2, idents: dict) -> str:
    """The password of a v2 cred in the clear ("" — none)."""
    if not c.password:
        return ""
    if not hosttext.is_armored(c.password):
        return c.password
    ident = idents.get(c.scope)
    if ident is None:
        raise MigrateError(f"cred '{c.scope}:{c.name}' is encrypted to the team's key and you have no copy of it")
    pyrage = vault._pyrage()
    try:
        return str(json.loads(pyrage.decrypt(c.password.encode(), [ident]).decode()).get("password", ""))
    except (pyrage.DecryptError, ValueError):
        raise MigrateError(f"cred '{c.scope}:{c.name}' cannot be decrypted with your keys") from None


@dataclass
class Row:
    server: str
    user: str = ""
    identity: str = ""
    password: str = ""
    sudo: str = ""
    dest: dict[str, str] = field(default_factory=dict)  # field → "system" | "mine"
    notes: list[str] = field(default_factory=list)

    @property
    def where(self) -> str:
        return "+".join(sorted(set(self.dest.values()))) or "—"


def plan(data: config.Data, mine_creds: list[V2], shared_creds: list[V2], mine_names: set[str],
         idents: dict, login: str) -> list[Row]:
    rows = []
    for h in data.hosts.values():
        addr = f"{h.host}:{h.port or 22}"
        row = Row(h.name)
        for kind in ("login", "sudo"):
            pick = None
            for tier in (mine_creds, shared_creds):
                fit = sorted((c for c in tier if kind in kinds(c) and fits(c, h.name, addr)), key=lambda c: c.name)
                if fit:
                    pick = fit[0]
                    break
            if pick is None:
                continue
            dest = "mine" if pick.name in mine_names else "system"
            if kind == "login":
                row.user, row.identity = pick.user, pick.identity
                row.password = secret_of(pick, idents)
                for k, v in (("user", row.user), ("identity", row.identity), ("password", row.password)):
                    if v:
                        row.dest[k] = dest
            else:
                row.sudo = secret_of(pick, idents)
                if row.sudo:
                    row.dest["sudo_password"] = dest
                if not row.user and pick.user and "user" not in row.dest:
                    row.user, row.dest["user"] = pick.user, dest
        if row.dest:
            rows.append(row)
    return rows


def _target(row: Row, k: str) -> tuple[str, str]:
    return {"user": row.user, "identity": row.identity, "password": row.password, "sudo_password": row.sudo}[k], \
        row.dest[k]


def apply(rows: list[Row], data: config.Data, login: str) -> list[str]:
    """Write the plan into the files as text. → the files that changed."""
    base = paths.data_dir()
    texts: dict[Path, str] = {}
    changed: set[Path] = set()
    for row in rows:
        h = data.hosts[row.server]
        for k in row.dest:
            value, dest = _target(row, k)
            path = base / h.file if dest == "system" else account.hosts_file(login)
            text = texts.get(path)
            if text is None:
                text = texts[path] = path.read_text() if path.exists() else ""
            have = hosttext.values(text).get(row.server, {}).get(k)
            if have == value:
                continue
            if have not in (None, "") and not hosttext.is_armored(have):
                row.notes.append(f"{k}: the file already has another value — kept")
                continue
            texts[path] = hosttext.set_field(text, row.server, k, value)
            changed.add(path)
    for path in sorted(changed):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(texts[path])
    return [str(p.relative_to(base)) for p in sorted(changed)]


def would_change(rows: list[Row], data: config.Data, login: str) -> bool:
    """Without writing: does the plan differ from what the files hold?"""
    base = paths.data_dir()
    for row in rows:
        h = data.hosts[row.server]
        for k in row.dest:
            value, dest = _target(row, k)
            path = base / h.file if dest == "system" else account.hosts_file(login)
            text = path.read_text() if path.exists() else ""
            have = hosttext.values(text).get(row.server, {}).get(k)
            if have != value and (have in (None, "") or hosttext.is_armored(have)):
                return True
    return False


def print_rows(rows: list[Row]) -> None:
    head = ("server", "login", "password", "sudo", "goes to")
    table = [head] + [(r.server, r.user or "—", "yes" if r.password else "—", "yes" if r.sudo else "—", r.where)
                      for r in rows]
    w = [max(len(str(row[i])) for row in table) for i in range(len(head))]
    for row in table:
        print("  ".join(str(c).ljust(w[i]) for i, c in enumerate(row)).rstrip())


def _yes(question: str) -> bool:
    try:
        return input(f"qc: {question} [y/N] ").strip().lower() in ("y", "yes", "д", "да")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def move_system_key() -> bool:
    """shared/secure → users/system/secure (git mv). True — moved."""
    src, dst = old_shared_secure(), vault.system_secure()
    if not src.is_dir() or dst.exists():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    tracked = sync.git("ls-files", "--", "shared/secure", check=False).stdout.strip()
    if tracked:
        sync.git("mv", "shared/secure", str(dst.relative_to(paths.data_dir())))
    else:
        src.rename(dst)
    shared = paths.data_dir() / "shared"
    try:
        shared.rmdir()  # only if it is empty now
    except OSError:
        pass
    return True


def run(cleanup: bool = False, mine: list[str] | None = None, yes: bool = False) -> None:
    """The command `qc migrate [--mine name1,name2] [--cleanup] [--yes]`."""
    login = account.current()
    if not login:
        raise MigrateError("not logged in — qc login <login>")
    mine_dir, shared_dir = old_dirs(login)
    if cleanup:
        return _cleanup(mine_dir, shared_dir)
    mine_creds, shared_creds = read_dir(mine_dir, "mine"), read_dir(shared_dir, "shared")
    if not (mine_creds or shared_creds):
        print("nothing to migrate: no v2 creds (users/%s/creds, shared/creds)" % login)
        return
    names = {c.name for c in mine_creds}
    unknown = [n for n in (mine or []) if n not in names]
    if unknown:
        raise MigrateError(f"--mine: no such cred of yours: {', '.join(unknown)} (yours: {', '.join(sorted(names))})")
    idents: dict = {}
    if any(hosttext.is_armored(c.password) for c in mine_creds + shared_creds):
        try:
            master = getpass.getpass(f"qc: master password of '{login}': ")
        except (EOFError, KeyboardInterrupt):
            raise MigrateError("cancelled") from None
        try:
            idents["mine"] = vault.unlock(master)
        except vault.VaultError as e:
            raise MigrateError(str(e)) from None
        for d in (old_shared_secure(), vault.system_secure()):
            blob = d / f"identity.{login}.age"
            if blob.is_file():
                pyrage = vault._pyrage()
                try:
                    idents["shared"] = pyrage.x25519.Identity.from_str(
                        pyrage.decrypt(blob.read_bytes(), [idents["mine"]]).decode())
                except pyrage.DecryptError:
                    pass
                break
    config.ensure_ports(paths.data_dir())
    data = config.load()
    rows = plan(data, mine_creds, shared_creds, set(mine or []), idents, login)
    if not rows:
        print("nothing to migrate: no v2 cred fits a server")
        return
    if any(set(r.dest.values()) & {"system"} for r in rows) and not (
            vault.system_initialized() or (old_shared_secure() / vault.RECIPIENT).is_file()):
        raise MigrateError("the team's key is not set up (shared/secure/) — qc system init first, "
                           "or send everything to your own file: --mine " + ",".join(sorted(names)))
    print_rows(rows)
    if not would_change(rows, data, login) and not old_shared_secure().is_dir() and gitfilter.installed(paths.data_dir()):
        print("✓ nothing to change: everything is already in the servers' files")
        return
    if not yes and not _yes("write this into the files?"):
        print("cancelled, nothing changed")
        return
    if move_system_key():
        print("✓ shared/secure → users/system/secure")
    files = apply(rows, data, login)
    for r in rows:
        for n in r.notes:
            print(f"⚠ {r.server}: {n}")
    for f in files:
        print(f"✓ {f}")
    done = gitfilter.install(paths.data_dir())
    if done:
        print("✓ git filter installed: " + ", ".join(done))
    try:
        sync.commit_local("qc migrate: connections v3")
        print("✓ committed (in git the passwords are encrypted)")
    except Exception as e:  # noqa: BLE001
        raise MigrateError(f"files are written, but the commit failed: {e}") from None
    print("\nThe old creds are still there. After checking (qc pass ls, qc check): qc migrate --cleanup")


def _cleanup(mine_dir: Path, shared_dir: Path) -> None:
    gone = []
    for d in (mine_dir, shared_dir):
        if d.is_dir():
            for p in sorted(d.glob("*")):
                p.unlink()
                gone.append(str(p.relative_to(paths.data_dir())))
            d.rmdir()
    if not gone:
        print("nothing to remove")
        return
    try:
        (paths.data_dir() / "shared").rmdir()  # if nothing else is left in it
    except OSError:
        pass
    for g in gone:
        print(f"removed {g}")
    try:
        sync.commit_local("qc migrate: v2 creds removed")
    except Exception as e:  # noqa: BLE001
        print(f"⚠ not committed: {e}")
