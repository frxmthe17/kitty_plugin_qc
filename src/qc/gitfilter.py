"""The git filter `qc` (like git-crypt): passwords are plain text in your working tree and encrypted in git.

.gitattributes puts the filter on `ssh/**/*.toml` and `users/*/hosts.toml`; .git/config says how to run it
(`qc setup`, `qc login` and `qc migrate` install both, see install()).

  clean   (git add / commit): the value of every `password` / `sudo_password` of a [hosts.<name>] becomes an armored
          age cipher (a multi-line TOML string). ssh/ files are encrypted to the system key, users/<x>/hosts.toml to the
          key of the account x. Only public keys are needed. Inside the cipher, besides the password, are the server's
          name, host, port and user: a cipher moved to another address is not decrypted blindly (see smudge).
          It is deterministic: a cache .git/qc-filter/cache (plain value → cipher) gives the same cipher for an
          unchanged value, otherwise git would see every file as changed all the time.
          Any error (no key…) makes clean fail: a plain password never reaches git.
  smudge  (git checkout / pull): a cipher is decrypted by the daemon, which holds the unlocked keys of your account
          and of the system; the answer goes to the cache. No key (locked, somebody else's file), or the server's
          host / port / user inside the cipher differ from the file's — the cipher stays as it is (the menu shows ⚠:
          "address changed", Ctrl+S in the view encrypts the password anew for the new address).
  relay   after unlock / qc sync: files whose working copy still has ciphers are rewritten through smudge.

Comments and the layout of the files stay: only the values are replaced.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Callable

from qc import hosttext, vault

PATTERNS = ("ssh/**/*.toml", "users/*/hosts.toml")
GITATTRIBUTES_LINES = [f"{p} filter=qc" for p in PATTERNS]
SYSTEM = vault.SYSTEM
VERSION = 1

Decrypt = Callable[[str, str], "dict | None"]  # (cipher, scope) → the payload, None — no access


class FilterError(Exception):
    pass


# ---------- which file, which key ----------

def scope_of(rel: str) -> str | None:
    """SYSTEM for ssh/…, the login for users/<login>/hosts.toml, None — not a file of the filter."""
    parts = rel.split("/")
    if parts[0] == "ssh" and rel.endswith(".toml"):
        return SYSTEM
    if len(parts) == 3 and parts[0] == "users" and parts[2] == "hosts.toml" and parts[1] != SYSTEM:
        return parts[1]
    return None


def filter_files(root: Path) -> list[str]:
    out: list[str] = []
    ssh = root / "ssh"
    if ssh.is_dir():
        out += sorted(str(p.relative_to(root)) for p in ssh.rglob("*.toml")
                      if not any(x.startswith(".") for x in p.relative_to(ssh).parts))
    users = root / "users"
    if users.is_dir():
        out += sorted(f"users/{d.name}/hosts.toml" for d in users.iterdir()
                      if d.name != SYSTEM and (d / "hosts.toml").is_file())
    return out


def _ssh_index(root: Path) -> dict[str, tuple[str, int, str]]:
    """{server: (host, port, user)} from the ssh/ files of the working tree."""
    out: dict[str, tuple[str, int, str]] = {}
    for rel in filter_files(root):
        if scope_of(rel) != SYSTEM:
            continue
        try:
            doc = tomllib.loads((root / rel).read_text())
        except (OSError, tomllib.TOMLDecodeError):
            continue
        out.update(_entries(doc))
    return out


def _entries(doc: dict) -> dict[str, tuple[str, int, str]]:
    out = {}
    for name, h in (doc.get("hosts") or {}).items():
        if isinstance(h, dict):
            user = h.get("user")
            out[str(name)] = (str(h.get("host") or ""), int(h.get("port") or 22) if str(h.get("port") or 22).isdigit()
                              else 22, "" if user is None or hosttext.is_armored(user) else str(user))
    return out


def context(rel: str, text: str, root: Path) -> dict[str, tuple[str, int, str]]:
    """{server: (host, port, user)} of the servers of the file: what is written inside a cipher and checked after."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise FilterError(f"{rel}: not valid TOML: {e}") from None
    own = _entries(doc)
    if scope_of(rel) == SYSTEM:
        return own
    ssh = _ssh_index(root)
    out = {}
    for name, h in (doc.get("hosts") or {}).items():
        base = ssh.get(str(name), ("", 22, ""))
        user = h.get("user") if isinstance(h, dict) else None
        out[str(name)] = (base[0], base[1], base[2] if user is None or hosttext.is_armored(user) else str(user))
    return out


# ---------- cache ----------

def gitdir(root: Path) -> Path:
    r = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=root, capture_output=True, text=True)
    return Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else root / ".git"


def _cache_file(root: Path) -> Path:
    return gitdir(root) / "qc-filter" / "cache"


def cache_key(rel: str, server: str, field: str, value: str, ctx: tuple[str, int, str]) -> str:
    host, port, user = ctx
    return hashlib.sha256("|".join([rel, server, field, value, host, str(port), user]).encode()).hexdigest()


def cache_load(root: Path) -> dict[str, str]:
    try:
        d = json.loads(_cache_file(root).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def cache_put(root: Path, items: dict[str, str]) -> None:
    if not items:
        return
    f = _cache_file(root)
    cache = cache_load(root)
    if all(cache.get(k) == v for k, v in items.items()):
        return
    cache.update(items)
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_name(f.name + f".{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(cache, fh)
    os.replace(tmp, f)
    f.chmod(0o600)


# ---------- clean / smudge on a text ----------

def clean_text(rel: str, text: str, root: Path) -> str:
    scope = scope_of(rel)
    if scope is None:
        return text
    todo = [a for a in hosttext.scan(text)
            if a.key in hosttext.SECRETS and not (a.value in (None, "") or hosttext.is_armored(a.value))]
    if not todo:
        return assert_no_plain(rel, text)
    ctx = context(rel, text, root)
    cache, new = cache_load(root), {}
    out = text
    for a in reversed(todo):
        if not isinstance(a.value, str):
            raise FilterError(f"{rel}: [hosts.{a.server}] {a.key} must be a string")
        info = ctx.get(a.server, ("", 22, ""))
        key = cache_key(rel, a.server, a.key, a.value, info)
        cipher = cache.get(key)
        if not cipher:
            cipher = encrypt(scope, {"server": a.server, "field": a.key, "host": info[0], "port": info[1],
                                     "user": info[2], "value": a.value})
            new[key] = cipher
        out = hosttext.replace_value(out, a, hosttext.armored_value(cipher))
    assert_no_plain(rel, out)
    cache_put(root, new)
    return out


def assert_no_plain(rel: str, text: str) -> str:
    """The safety net of clean: a password the filter did not encrypt (at the top of the file, in an inline table
    `hosts.x = { password = … }`, a quoted key…) stops the commit instead of going to git in plain text."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise FilterError(f"not valid TOML: {e}") from None
    left: list[str] = []

    def walk(node, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                here = f"{path}.{k}" if path else str(k)
                if str(k).lower() in hosttext.SECRETS and isinstance(v, str) and v and not hosttext.is_armored(v):
                    left.append(here)
                walk(v, here)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(doc, "")
    if left:
        raise FilterError(f"{', '.join(left)}: a password outside a plain `[hosts.<name>]` entry "
                          "(write it as `password = \"…\"` under [hosts.<name>])")
    return text


def encrypt(scope: str, payload: dict) -> str:
    try:
        recipient = vault.account_recipient(scope)
    except vault.VaultError as e:
        raise FilterError(f"no key to encrypt the password of the {'team' if scope == SYSTEM else scope}: {e}") from None
    data = json.dumps({"v": VERSION, **payload}, ensure_ascii=False, sort_keys=True)
    return vault._pyrage().encrypt(data.encode(), [recipient], armored=True).decode().strip()


def open_cipher(keys, cipher: str, scope: str) -> dict | None:
    """The payload of a cipher, with the unlocked keys; None — these keys do not open it."""
    from qc import account

    if keys is None:
        return None
    ident = keys.system if scope == SYSTEM else (keys.mine if scope == account.current() else None)
    if ident is None:
        return None
    pyrage = vault._pyrage()
    try:
        data = json.loads(pyrage.decrypt(cipher.strip().encode(), [ident]).decode())
    except (pyrage.DecryptError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def matches(payload: dict, server: str, field: str, ctx: tuple[str, int, str]) -> bool:
    return (payload.get("server") == server and payload.get("field") == field
            and (payload.get("host"), int(payload.get("port") or 22), payload.get("user") or "") == tuple(ctx))


def smudge_text(rel: str, text: str, root: Path, decrypt: Decrypt) -> str:
    scope = scope_of(rel)
    if scope is None or hosttext.ARMOR not in text:
        return text
    todo = [a for a in hosttext.scan(text) if a.key in hosttext.SECRETS and hosttext.is_armored(a.value)]
    if not todo:
        return text
    try:
        ctx = context(rel, text, root)
    except FilterError:
        return text
    out, new = text, {}
    for a in reversed(todo):
        payload = decrypt(a.value, scope)
        info = ctx.get(a.server)
        if not payload or info is None or not matches(payload, a.server, a.key, info):
            continue
        value = str(payload.get("value", ""))
        new[cache_key(rel, a.server, a.key, value, info)] = a.value.strip()
        out = hosttext.replace_value(out, a, hosttext.q(value))
    cache_put(root, new)
    return out


# ---------- the process git runs ----------

def daemon_decrypt(cipher: str, scope: str) -> dict | None:
    from qc import client

    try:
        r = client.request("decrypt", timeout=10, cipher=cipher, scope=scope)
    except (client.DaemonDown, OSError, ValueError):
        return None
    return r.get("payload") if r.get("ok") else None


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in ("clean", "smudge"):
        print("usage: qc-git-filter clean|smudge <path>", file=sys.stderr)
        sys.exit(2)
    mode, rel = sys.argv[1], sys.argv[2]
    raw = sys.stdin.buffer.read()
    root = Path.cwd()
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        sys.stdout.buffer.write(raw)
        return
    if mode == "clean":
        try:
            out = clean_text(rel, text, root)
        except Exception as e:  # noqa: BLE001 — whatever it is, the plain password must not get into git
            print(f"qc-git-filter: {rel}: not encrypted, so not stored: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        try:
            out = smudge_text(rel, text, root, daemon_decrypt)
        except Exception:  # noqa: BLE001 — a failed smudge leaves the file as git has it
            out = text
    sys.stdout.buffer.write(out.encode())


# ---------- installing ----------

def program() -> list[str]:
    near = Path(sys.executable).parent / "qc-git-filter"
    if near.exists():
        return [str(near)]
    import shutil

    which = shutil.which("qc-git-filter")
    return [which] if which else [sys.executable, "-m", "qc.gitfilter"]


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def installed(root: Path) -> bool:
    """The attributes and the commands of the filter are in place."""
    try:
        attrs = (root / ".gitattributes").read_text().splitlines()
    except OSError:
        return False
    if not all(line in attrs for line in GITATTRIBUTES_LINES):
        return False
    cfg = {k: _git(root, "config", "--get", f"filter.qc.{k}").stdout.strip() for k in ("clean", "smudge", "required")}
    return bool(cfg["clean"] and cfg["smudge"]) and cfg["required"] == "true"


def install(root: Path) -> list[str]:
    """.gitattributes (the lines are added to what is there) and .git/config of the repo. → what was changed."""
    done = []
    f = root / ".gitattributes"
    text = f.read_text() if f.exists() else ""
    have = text.splitlines()
    add = [ln for ln in GITATTRIBUTES_LINES if ln not in have]
    if add:
        f.write_text(text + ("" if not text or text.endswith("\n") else "\n") + "\n".join(add) + "\n")
        done.append(".gitattributes")
    try:
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)  # passwords are plain text in the working tree: the data folder is only yours
            done.append(f"{root} → 700")
    except OSError:
        pass
    prog = " ".join(shlex.quote(p) for p in program())
    want = {"clean": f"{prog} clean %f", "smudge": f"{prog} smudge %f", "required": "true"}
    for k, v in want.items():
        if _git(root, "config", "--get", f"filter.qc.{k}").stdout.strip() != v:
            _git(root, "config", f"filter.qc.{k}", v)
            if ".git/config" not in done:
                done.append(".git/config")
    return done


def relay(root: Path, decrypt: Decrypt) -> list[str]:
    """Files whose working copy still holds ciphers → rewritten with what decrypt can open. → the files."""
    changed = []
    for rel in filter_files(root):
        path = root / rel
        try:
            text = path.read_text()
        except OSError:
            continue
        if hosttext.ARMOR not in text:
            continue
        new = smudge_text(rel, text, root, decrypt)
        if new != text:
            mode = path.stat().st_mode & 0o777
            tmp = path.with_name(path.name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode or 0o644)
            with os.fdopen(fd, "w") as fh:
                fh.write(new)
            os.replace(tmp, path)
            changed.append(rel)
    # git remembers the size of the file it saw last; a rewritten file would look "modified" until git cleans it
    # again: `git add` does that and stores the same blob (the cipher comes from the cache) with fresh stat data.
    # Only for files that really are unchanged — a file with the user's own edits is not staged behind his back.
    for rel in changed:
        if _git(root, "diff", "--quiet", "--", rel).returncode == 0:
            _git(root, "add", "--", rel)
    return changed


if __name__ == "__main__":
    main()
