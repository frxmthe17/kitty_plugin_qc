"""qc accounts: what is shared and what is personal in the data repo.

Shared (everybody gets it with the next sync): ssh/ tunnels/ commands/ deploy/ — addresses, ports, jumps, steps, and
the team's logins and passwords of the servers (in ssh/*.toml; plain text on disk, encrypted in git with the key of
the system account, see gitfilter.py and vault.py). Personal, in an account folder:

  users/<login>/hosts.toml          your own user / password / sudo_password / identity of servers, over the team's
  users/<login>/secure/identity.age the account's private age key, locked with the account's master password
  users/<login>/secure/recipient.txt

`system` is the team's account (users/system/secure/, a shared key), it cannot be taken as a login.
Which account is used on this computer — settings `account.login` (`qc login <login>`), it is not synced.
The first `qc login <login>` creates the account and asks for a new master password; on another computer the same
`qc login <login>` (after the repo is synced) asks for that master password and everything saved is there.
A forgotten master password cannot be recovered: the account's own passwords are lost, logins stay readable.
"""
from __future__ import annotations

import re
from pathlib import Path

from qc import hosttext, paths, settings

USERS = "users"
SYSTEM = "system"  # the team's account: a shared key, nobody logs in as it
CRED_FIELDS = hosttext.FIELDS  # what a server's entry and your hosts.toml can hold
LOGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
HOSTS = "hosts.toml"  # users/<login>/hosts.toml — your overrides


class AccountError(Exception):
    pass


def current() -> str | None:
    login = settings.get("account.login")
    return str(login) if login else None


def check_login(login: str) -> str:
    login = (login or "").strip()
    if login == SYSTEM:
        raise AccountError(f"'{SYSTEM}' is the team's account, it cannot be used as a login")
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
    return sorted(p.name for p in d.iterdir() if p.is_dir() and LOGIN_RE.match(p.name) and p.name != SYSTEM) \
        if d.is_dir() else []


def hosts_file(login: str | None = None) -> Path:
    """users/<login>/hosts.toml: your own user / password / sudo_password / identity over the team's."""
    login = login or current()
    if not login:
        raise AccountError("not logged in — qc login <login>")
    return account_dir(login) / HOSTS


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
