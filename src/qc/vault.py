"""Keys of the current account, ~/qc/users/<login>/secure — safe to keep in a (private) git repo.

Layout (see account.py — every person has an own account, key and master password):
  recipient.txt   public age key ("age1…"); passwords can be ADDED without the master password
  identity.age    the private age key, itself encrypted with the account's master password (scrypt)

The passwords themselves live in the servers' files (ssh/*.toml, users/<login>/hosts.toml): plain text on disk,
encrypted to the public key by the git filter (gitfilter.py) on the way to git.

The system account (users/system/secure/) holds the team's key: recipient.txt (public) and one copy of the
private key per member, identity.<login>.age, encrypted to that member's public key. A member who unlocked
his own account reads the team's passwords too; adding a member is one more copy.

Decrypting (what git brought in as ciphers) needs the private key, which needs the master password. The daemon keeps
the unlocked keys in memory for a while (settings vault.timeout_hours); the git filter asks it to decrypt.
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

from qc import paths

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
IDENTITY = "identity.age"
RECIPIENT = "recipient.txt"
GITATTRIBUTES = "*.age binary\n"


class VaultError(Exception):
    pass


def _pyrage():
    try:
        import pyrage
        from pyrage import passphrase, x25519  # noqa: F401
    except ImportError:
        raise VaultError("the pyrage library is missing — reinstall qc: pipx install --force qc") from None
    return pyrage


def secure_dir() -> Path:
    """The current account's vault. Not logged in — there is no vault."""
    from qc import account

    login = account.current()
    if not login:
        raise VaultError("not logged in — qc login <login> (the first login creates the account)")
    return account.secure_dir(login)


def initialized() -> bool:
    try:
        d = secure_dir()
    except VaultError:
        return False
    return (d / IDENTITY).is_file() and (d / RECIPIENT).is_file()


def check_name(name: str) -> str:
    name = name.strip()
    if not NAME_RE.match(name) or name.endswith(".age"):
        raise VaultError(f"bad name '{name}': only Latin letters, digits, . _ -")
    return name


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def init(master: str) -> None:
    """Create the vault: a new age key, its private half locked with the master password."""
    if initialized():
        raise VaultError("the vault already exists")
    if not master:
        raise VaultError("the master password is empty")
    pyrage = _pyrage()
    ident = pyrage.x25519.Identity.generate()
    d = secure_dir()
    _write(d / IDENTITY, pyrage.passphrase.encrypt(str(ident).encode(), master))
    (d / RECIPIENT).write_text(str(ident.to_public()) + "\n")
    ga = d / ".gitattributes"
    if not ga.exists():
        ga.write_text(GITATTRIBUTES)
    (d / ".gitkeep").unlink(missing_ok=True)


def _recipient():
    pyrage = _pyrage()
    try:
        return pyrage.x25519.Recipient.from_str((secure_dir() / RECIPIENT).read_text().strip())
    except (OSError, pyrage.RecipientError) as e:
        raise VaultError(f"the vault is not set up ({e})") from None


def unlock(master: str, d: Path | None = None):
    """Master password → the private key (pyrage Identity). Slow on purpose (scrypt, about a second)."""
    pyrage = _pyrage()
    try:
        blob = ((d or secure_dir()) / IDENTITY).read_bytes()
    except OSError:
        raise VaultError("the account has no key — qc login <login> creates it") from None
    try:
        return pyrage.x25519.Identity.from_str(pyrage.passphrase.decrypt(blob, master).decode())
    except pyrage.DecryptError:
        raise VaultError("wrong master password") from None


def change_master(old: str, new: str) -> None:
    if not new:
        raise VaultError("the master password is empty")
    ident = unlock(old)
    _write(secure_dir() / IDENTITY, _pyrage().passphrase.encrypt(str(ident).encode(), new))


# ---------- the system account (the team's key) ----------

SYSTEM = "system"


@dataclass
class Keys:
    """The unlocked keys: the account's own and (if the account has a copy) the team's `system` key."""
    mine: object
    system: object | None = None

    def for_scope(self, scope: str):
        return self.system if scope == SYSTEM else self.mine


def system_secure() -> Path:
    return paths.data_dir() / "users" / SYSTEM / "secure"


def system_initialized() -> bool:
    return (system_secure() / RECIPIENT).is_file()


def system_recipient():
    pyrage = _pyrage()
    try:
        return pyrage.x25519.Recipient.from_str((system_secure() / RECIPIENT).read_text().strip())
    except (OSError, pyrage.RecipientError):
        raise VaultError("the team's key is not set up — qc system init") from None


def member_recipient(login: str):
    from qc import account

    pyrage = _pyrage()
    try:
        return pyrage.x25519.Recipient.from_str((account.secure_dir(login) / RECIPIENT).read_text().strip())
    except (OSError, pyrage.RecipientError):
        raise VaultError(f"'{login}' has no public key (users/{login}/secure/recipient.txt) — "
                         "sync first, or the account does not exist") from None


def account_recipient(scope: str):
    """The public key passwords of a scope are encrypted to: SYSTEM, or an account's login."""
    return system_recipient() if scope == SYSTEM else member_recipient(scope)


def system_copy(login: str) -> Path:
    return system_secure() / f"identity.{login}.age"


def system_members() -> list[str]:
    d = system_secure()
    if not d.is_dir():
        return []
    return sorted(p.name[len("identity."):-len(".age")] for p in d.glob("identity.*.age"))


def system_access(login: str | None = None) -> bool:
    """The account has a copy of the system key (it can read the team's passwords once unlocked)."""
    from qc import account

    login = login or account.current()
    return bool(login) and system_copy(login).is_file()


def system_unlock(identity, login: str | None = None):
    """The system private key from the copy encrypted to this account; None — there is no copy."""
    from qc import account

    pyrage = _pyrage()
    login = login or account.current()
    try:
        blob = system_copy(login).read_bytes()
    except OSError:
        return None
    try:
        return pyrage.x25519.Identity.from_str(pyrage.decrypt(blob, [identity]).decode())
    except pyrage.DecryptError:
        raise VaultError("the copy of the system key is encrypted to another key (the account was re-created?) "
                         "— ask a member to run qc system add " + str(login)) from None


def _system_files() -> None:
    d = system_secure()
    d.mkdir(parents=True, exist_ok=True)
    ga = d / ".gitattributes"
    if not ga.exists():
        ga.write_text(GITATTRIBUTES)


def system_init() -> None:
    """Create the system key and a copy for the current account. Needs no master password."""
    from qc import account

    if not initialized():
        raise VaultError("not logged in — qc login <login>")
    if system_initialized():
        raise VaultError("the team's key is already set up — qc system add <login> adds a member")
    pyrage = _pyrage()
    ident = pyrage.x25519.Identity.generate()
    _system_files()
    _write(system_copy(account.current()), pyrage.encrypt(str(ident).encode(), [_recipient()]))
    (system_secure() / RECIPIENT).write_text(str(ident.to_public()) + "\n")


def system_add(login: str, system_identity) -> None:
    """A copy of the system key for another member (needs his public key and the system key from an unlocked account)."""
    _write(system_copy(login), _pyrage().encrypt(str(system_identity).encode(), [member_recipient(login)]))


def system_remove(login: str) -> None:
    try:
        system_copy(login).unlink()
    except FileNotFoundError:
        raise VaultError(f"'{login}' has no copy of the system key") from None


def unlock_keys(master: str) -> Keys:
    """Master password → the account's key and, if there is a copy, the system key."""
    mine = unlock(master)
    try:
        return Keys(mine, system_unlock(mine))
    except VaultError:
        return Keys(mine, None)  # a stale copy must not block the account itself


def commit(message: str) -> None:
    """Commit the change to ~/qc right away (it goes to the server with the next sync)."""
    from qc import sync

    try:
        if sync.is_repo():
            sync.commit_local(message)
    except Exception:  # noqa: BLE001 — the file is already saved; qc sync will commit it later
        pass


def fingerprint(secret: str) -> str:
    """To compare clipboard contents without keeping the password around."""
    return hashlib.sha256(secret.encode()).hexdigest()


# ---------- ssh prompts ----------

# "user@host's password: " (password auth) and "(user@host) Password: " (keyboard-interactive)
PROMPT_RE = re.compile(r"(?:\(([^@()\s]+)@([^()\s]+)\)\s*)?(?:([^@\s]+)@([^'\s]+)'s\s+)?password\s*:", re.I)


def parse_prompt(prompt: str) -> tuple[str | None, str | None] | None:
    """(user, host) from an ssh password prompt; None if this is not a password prompt
    (host key confirmation, key passphrase…)."""
    if "passphrase" in prompt.lower():
        return None
    m = PROMPT_RE.search(prompt)
    if not m:
        return None
    user = m.group(1) or m.group(3)
    host = m.group(2) or m.group(4)
    return user, host


def match_host(data, prompt: str, chain: list[str], any_host: bool = False) -> str | None:
    """Which server from ~/qc/ssh the prompt is about. The tunnel/connection chain goes first,
    so two servers with the same address but different passwords do not get mixed up.
    any_host — also servers without a saved password (a tunnel asks the user for those)."""
    parsed = parse_prompt(prompt)
    if parsed is None:
        return None
    user, host = parsed
    pool = [n for n in chain if n in data.hosts] + [n for n in data.hosts if n not in chain]
    with_pw = [n for n in pool if any_host or data.hosts[n].password]
    if host is None:
        in_chain = [n for n in chain if n in data.hosts and (any_host or data.hosts[n].password)]
        return in_chain[0] if len(in_chain) == 1 else None
    for name in with_pw:
        h = data.hosts[name]
        if host in (h.host, name) and (user is None or h.user is None or user == h.user):
            return name
    return None


def host_chain(data, name: str) -> list[str]:
    """The server and its jump hosts (or hop): ['db', 'bastion']."""
    out: list[str] = []
    while name and name in data.hosts and name not in out:
        out.append(name)
        name = data.hosts[name].prev
    return out


def chain_passwords(data, name: str) -> list[str]:
    """Vault entries needed to connect to the server (itself and its jump hosts)."""
    return [data.hosts[n].password for n in host_chain(data, name) if data.hosts[n].password]
