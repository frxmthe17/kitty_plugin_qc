"""qc command line. Without arguments, opens the menu."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from qc import account, askpass, client, config, creds, install, migrate, paths, ports, settings, sshgen, sync, vault


def die(msg: str, code: int = 1) -> None:
    print(f"qc: {msg}", file=sys.stderr)
    sys.exit(code)


# ---------- ssh ----------

def do_ssh(name: str, extra: list[str]) -> None:
    data = config.load()
    if name not in data.hosts:
        near = [h for h in data.hosts if name.lower() in h.lower()]
        die(f"no server '{name}'" + (f"; similar: {', '.join(near)}" if near else ""))
    sshgen.write(data)
    who = account.current()
    print(f"qc: {name} — " + " → ".join(config.route(data, name))
          + (f"  (logins of account {who})" if who else "  (not logged in to an account: ssh's default login)"),
          file=sys.stderr)
    env = ssh_env(data, name)
    os.execvpe(paths.ssh_bin(), [paths.ssh_bin(), *sshgen.config_args(), name, *extra], env or os.environ)


def ssh_env(data: config.Data, name: str) -> dict | None:
    """Passwords on the way to the server → take them from the creds (qc-askpass). None — type them by hand."""
    need = vault.chain_passwords(data, name)
    if not need:
        return None
    if not vault.initialized():
        return None
    try:
        client.ensure()
        if not client.request("vault").get("unlocked") and not unlock_interactive():
            return None
    except client.DaemonDown as e:
        print(f"qc: {e} — type the password by hand", file=sys.stderr)
        return None
    return askpass.env(vault.host_chain(data, name), secrets.token_hex(8))


# ---------- passwords ----------

def unlock_interactive(tries: int = 3) -> bool:
    """Ask the master password and unlock the vault in the daemon. False — gave up."""
    for _ in range(tries):
        try:
            pw = getpass.getpass("qc: master password: ")
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return False
        if not pw:
            return False
        r = client.request("unlock", timeout=30, password=pw)
        if r.get("ok"):
            return True
        print(f"qc: {r.get('error', 'error')}", file=sys.stderr)
    return False


def ask_new(what: str) -> str:
    try:
        a = getpass.getpass(f"{what}: ")
        b = getpass.getpass(f"{what} (again): ")
    except (EOFError, KeyboardInterrupt):
        die("cancelled")
    if a != b:
        die("the two entries differ")
    if not a:
        die("empty — nothing saved")
    return a


def fetch_secret(ref: str) -> str:
    """A cred's password: via the daemon (unlocking it if needed), or directly if the daemon is down."""
    try:
        client.ensure()
        r = client.request("secret", name=ref)
        if r.get("locked"):
            if not unlock_interactive():
                die("the vault is still locked")
            r = client.request("secret", name=ref)
        if not r.get("ok"):
            die(r.get("error", "error"))
        return r["secret"]
    except client.DaemonDown:
        try:
            keys = vault.unlock_keys(getpass.getpass("qc: master password: "))
            return creds.password(ref, keys)
        except (vault.VaultError, creds.CredError) as e:
            die(str(e))
    return ""


def ask_secret(what: str, optional: bool = False) -> str:
    """A new password, asked twice. optional — an empty answer means 'no password'."""
    try:
        a = getpass.getpass(f"{what}{' (Enter — none)' if optional else ''}: ")
        if optional and not a:
            return ""
        b = getpass.getpass(f"{what} (again): ")
    except (EOFError, KeyboardInterrupt):
        die("cancelled")
    if a != b:
        die("the two entries differ")
    if not a:
        die("empty — nothing saved")
    return a


def cred_table(data: config.Data, states: dict | None = None, rejected: dict | None = None) -> list[list[str]]:
    shared = {c.name: c for c in data.creds if c.scope == creds.SHARED}
    rows = [["name", "login", "where → servers", "source", "updated", "use", "⚠"]]
    for c in sorted(data.creds, key=lambda c: (c.scope != creds.MINE, c.name)):
        warn = creds.warnings(c, data.hosts, shared, (states or {}).get(c.ref), c.ref in (rejected or {}))
        rows.append([c.name, c.user or "—", creds.where_text(c, data.hosts) or "—", creds.source_text(c),
                     creds.show_ts(c.updated), c.use, ", ".join(warn)])
    return rows


def print_table(rows: list[list[str]]) -> None:
    w = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def daemon_creds_state() -> tuple[dict, dict]:
    """(verify() of every cred, rejected creds) from the daemon if it runs; unlocked only gives the first one."""
    try:
        r = client.request("status", timeout=2)
        return r.get("creds") or {}, r.get("rejected") or {}
    except (client.DaemonDown, OSError, ValueError):
        return {}, {}


def do_cred(action: str, name: str | None, shared: bool = False, login: str | None = None,
            where: str | None = None, use: str | None = None) -> None:
    from qc import clipboard

    try:
        if action == "init":
            die("passwords belong to an account now: qc login <login> (the first login creates it)")
        if action == "passwd":
            if not vault.initialized():
                die("not logged in — qc login <login>")
            old = getpass.getpass("current master password: ")
            vault.change_master(old, ask_new("new master password"))
            vault.commit("qc: master password changed")
            print("✓ master password changed")
            return
        if action == "ls":
            data = config.load()
            if not data.creds:
                print("no creds yet: qc cred add <name> (or the Creds tab, Ctrl+N)"
                      + ("" if account.current() else " — not logged in: qc login <login>"))
                return
            states, rejected = daemon_creds_state()
            print_table(cred_table(data, states, rejected))
            return
        if not name:
            die(f"qc cred {action} <name>")
        if action == "add":
            scope = creds.SHARED if shared else creds.MINE
            if scope == creds.MINE and not vault.initialized():
                die("not logged in — qc login <login> (the first login creates the account)")
            if shared and not vault.shared_initialized():
                die("shared creds are not set up — qc shared init")
            if creds.path_of(scope, name).exists():
                die(f"cred '{scope}:{name}' already exists — qc cred set {name} changes its password")
            user = login if login is not None else input("login: ").strip()
            addr = where if where is not None else input("address (host:port): ").strip()
            secret = ask_secret(f"password for '{name}'", optional=True)
            c = creds.create(scope, name, user, [addr] if addr else [], secret or None, use=use or "login")
            vault.commit(f"qc: cred {c.ref}")
            print(f"✓ saved {c.ref}")
            return
        ref = creds.find(name).ref
        if action == "set":
            creds.set_password(ref, ask_secret(f"new password for '{ref}'"))
            vault.commit(f"qc: cred {ref} password changed")
            print(f"✓ password of {ref} changed")
        elif action == "rm":
            if sys.stdin.isatty() and not _yes(f"delete the cred {ref}? (it stays in git history, encrypted)"):
                return
            creds.delete(ref)
            vault.commit(f"qc: cred {ref} removed")
            print(f"✓ removed {ref}")
        elif action == "get":
            print(fetch_secret(ref))
        elif action == "copy":
            seconds = int(settings.get("vault.clipboard_seconds") or 30)
            clipboard.copy(fetch_secret(ref), seconds)
            print(f"✓ copied, the clipboard is cleared in {seconds} s")
        elif action in ("take", "push", "refresh"):
            done = cred_op(action, ref)
            vault.commit(f"qc: cred {action} {ref}")
            print(f"✓ {action}: {done}")
    except (vault.VaultError, creds.CredError, clipboard.ClipboardError) as e:
        die(str(e))


def cred_op(op: str, ref: str, **extra) -> str:
    """take / push / refresh / reseal — they need the unlocked keys, which live in the daemon."""
    try:
        client.ensure()
        r = client.request("cred", timeout=30, op=op, ref=ref, **extra)
        if r.get("locked"):
            if not unlock_interactive():
                die("the vault is still locked")
            r = client.request("cred", timeout=30, op=op, ref=ref, **extra)
    except client.DaemonDown as e:
        die(str(e))
    if not r.get("ok"):
        die(r.get("error", "error"))
    return r.get("ref") or ("changed" if r.get("changed") else "nothing to change")


def do_shared(action: str, login: str | None) -> None:
    try:
        if action == "ls":
            if not vault.shared_initialized():
                print("shared creds are not set up — qc shared init")
                return
            print("members (have a copy of the shared key): " + (", ".join(vault.shared_members()) or "—"))
            return
        if action == "init":
            vault.shared_init()
            vault.commit("qc: shared creds set up")
            print(f"✓ the shared key is created, with a copy for {account.current()}. "
                  "qc shared add <login> gives it to another member")
            return
        if not login:
            die(f"qc shared {action} <login>")
        login = account.check_login(login)
        if action == "add":
            if not vault.shared_initialized():
                die("shared creds are not set up — qc shared init")
            vault.member_recipient(login)  # fails early if there is no such account
            ident = vault.unlock(getpass.getpass(f"qc: master password of '{account.current()}': "))
            sid = vault.shared_unlock(ident)
            if sid is None:
                die("you have no copy of the shared key yourself — ask a member to run qc shared add "
                    f"{account.current()}")
            vault.shared_add(login, sid)
            vault.commit(f"qc: shared key for {login}")
            print(f"✓ {login} can read the shared creds (after the next qc sync and an unlock)")
        elif action == "rm":
            vault.shared_remove(login)
            vault.commit(f"qc: shared key of {login} removed")
            print(f"✓ the copy of the shared key for {login} is deleted.\n"
                  "  He may already have the key: for real protection change the shared key and the passwords "
                  "of the shared creds (a new `shared/secure/recipient.txt`, qc shared init after removing "
                  "the old files, and re-enter the passwords).")
    except (EOFError, KeyboardInterrupt):
        die("cancelled")
    except (vault.VaultError, account.AccountError) as e:
        die(str(e))


def do_login(name: str | None, import_legacy: bool) -> None:
    """qc login <login>: the first time creates the account (new master password), afterwards logs in to it
    (its master password) — on any computer where the data repo is synced."""
    try:
        _do_login(name, import_legacy)
    except (EOFError, KeyboardInterrupt):
        print()
        die("cancelled")


def _do_login(name: str | None, import_legacy: bool) -> None:
    try:
        if not name:
            name = input("login: ")
        name = account.check_login(name)
        if account.exists(name):
            pw = getpass.getpass(f"qc: master password of '{name}': ")
            try:
                account.login(name, pw)
            except vault.VaultError as e:
                die(str(e))
            print(f"✓ logged in as {name}")
        else:
            known = account.logins()
            print(f"qc: new account '{name}'" + (f" (existing: {', '.join(known)})" if known else ""))
            print("qc: the master password locks all your passwords; forgotten — they are lost, nobody can recover it")
            pw = ask_new("new master password")
            account.create(name, pw)
            print(f"✓ account {name} created: {account.account_dir(name)}")
        _relock(pw)
        moved = account.absorb()
        if moved:
            print("✓ shared ssh/ files:\n  " + "\n  ".join(moved))
        if import_legacy or (account.legacy_exists() and _yes("copy passwords from the old shared vault (~/qc/secure)?")):
            if not account.legacy_exists():
                die("no old shared vault (~/qc/secure/identity.age)")
            old = getpass.getpass("qc: master password of the OLD shared vault: ")
            try:
                made = account.import_legacy(old)
            except (vault.VaultError, migrate.MigrateError, creds.CredError) as e:
                die(str(e))
            print(f"✓ from the old shared vault: {len(made)} item(s)")
            for m in made:
                print(f"  {m}")
        sync.commit_local(f"qc: account {name}")
        sshgen.write(config.load())
    except account.AccountError as e:
        die(str(e))


def _yes(question: str) -> bool:
    try:
        return input(f"qc: {question} [y/N] ").strip().lower() in ("y", "yes", "д", "да")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def _relock(master: str | None) -> None:
    """The daemon keeps the previous account's key — lock it; unlock the new one if the password is known."""
    try:
        client.ensure()
        client.request("lock")
        if master:
            client.request("unlock", timeout=30, password=master)
        client.request("reload", timeout=5)
    except client.DaemonDown:
        pass


def do_logout() -> None:
    who = account.current()
    account.logout()
    _relock(None)
    sshgen.write(config.load())
    print(f"✓ logged out{f' ({who})' if who else ''}: logins and passwords of the account are not used on this computer")


def do_lock(lock: bool) -> None:
    try:
        client.ensure()
        if lock:
            client.request("lock")
            print("✓ vault locked")
        elif client.request("vault").get("unlocked"):
            print("vault is already unlocked")
        elif unlock_interactive():
            print("✓ vault unlocked")
        else:
            sys.exit(1)
    except client.DaemonDown as e:
        die(str(e))


# ---------- tunnels ----------

ICON = {"running": "●", "starting": "◐", "retry": "↻", "error": "✗", "stopped": "○", "password": "?"}


def print_tunnels(resp: dict) -> None:
    ts = sorted(resp.get("tunnels", []), key=lambda t: (t["group"], t["name"]))
    if not ts:
        print("no tunnels: add a file to ~/qc/tunnels/ (see the example in ~/qc/README.md)")
    w = max([len(t["name"]) for t in ts] + [4])
    for t in ts:
        state = {"running": "running", "starting": "connecting…", "stopped": "stopped"}.get(t["state"], "")
        if t["state"] == "password" and t.get("ask"):
            state = f"waiting for the password for {t['ask']['login']}"
        if t["state"] == "retry":
            state = f"{t['error']}: retry in {max(0, int(t['retry_at'] - time.time()))} s"
        elif t["state"] == "error":
            state = t["error"]
        auto = " [auto]" if t["autostart"] else ""
        where = f"{'—':>5}   {t['via']} (kept open)" if not t["local"] else \
            f"{ports.short(t.get('bind'), t['local']):>5} → {t['via']}:{t['remote']}"
        print(f"{ICON.get(t['state'], '?')} {t['name']:<{w}}  {where}"
              f"  {state}{auto}")
    for i in resp.get("issues", []):
        if i["level"] == "warning" or re.search(r"\b(tunnel|port)\b", i["text"]):
            print(config.Issue(i["level"], i["text"]))


def type_password(t: dict) -> None:
    """The tunnel waits for a password that is not saved anywhere: type it here."""
    ask = t["ask"]
    label = f"password for {ask['login']}" if "@" in ask["login"] else ask["login"]
    try:
        value = getpass.getpass(f"{t['name']}: " + ("wrong password, try again. " if ask["failed"] else "")
                                + f"{label}: ") if sys.stdin.isatty() else ""
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        value = ""
    if value:
        client.request("password", tunnel=t["name"], secret=value)
    else:
        client.request("password", tunnel=t["name"], cancel=True)


def offer_save(items: list[dict]) -> None:
    """Typed passwords that worked: save them in a cred?"""
    from qc import edit

    data = config.load()
    for it in items:
        if not it.get("server") or not sys.stdin.isatty():
            continue
        verb = "Update the saved password" if it["update"] else "Save the password"
        where = f"in the cred {it['cred']}" if it.get("cred") else "in a new cred of yours"
        try:
            ans = input(f"{verb} for {it['login']} ({it['server']}) {where}? [Y/n] ")
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if ans.strip().lower() in ("n", "no"):
            continue
        try:
            if not it.get("cred") and not vault.initialized():
                print("qc: not logged in — qc login <login>, then save it again", file=sys.stderr)
                return
            msg = edit.remember_password(data, it["server"], it["secret"], it["login"])
            vault.commit("qc: password saved")
            print("✓ " + msg)
        except (vault.VaultError, creds.CredError) as e:
            print(f"qc: {e}", file=sys.stderr)


def do_tunnels(args) -> None:
    try:
        client.ensure()
        if args.action in (None, "ls"):
            print_tunnels(client.request("status"))
            return
        if args.action == "logs":
            if not args.names:
                die("qc t logs <tunnel>")
            r = client.request("logs", name=args.names[0], n=args.n)
            if not r.get("ok"):
                die(r.get("error", "error"))
            for t, line in r["lines"]:
                print(time.strftime("%H:%M:%S", time.localtime(t)), line)
            return
        if not args.names:
            die(f"qc t {args.action} <tunnel|folder|all> …")
        r = client.request(args.action, names=args.names)
        if not r.get("ok"):
            die(r.get("error", "error"))
        if args.action in ("up", "restart"):
            # wait for the result (running or error), but no longer than 20 s; a password question pauses the clock
            names, deadline = set(r["names"]), time.time() + 20
            asked: set[tuple] = set()
            time.sleep(0.3)
            while time.time() < deadline:
                st = client.request("status")
                mine = [t for t in st["tunnels"] if t["name"] in names]
                for t in mine:
                    ask = t.get("ask")
                    if t["state"] == "password" and ask and (t["name"], ask["since"]) not in asked:
                        asked.add((t["name"], ask["since"]))
                        type_password(t)
                        deadline = time.time() + 20
                if all(t["state"] in ("running", "error", "retry", "stopped") for t in mine):
                    break
                time.sleep(0.3)
            print_tunnels({"tunnels": mine})
            for t in mine:
                if t.get("unsaved"):
                    offer_save(client.request("take_unsaved", tunnel=t["name"]).get("items", []))
        else:
            print("stopped: " + ", ".join(r["names"]))
    except client.DaemonDown as e:
        die(str(e))


# ---------- deploy ----------

def do_deploy(name: str | None, wait: bool) -> None:
    from qc import deploy

    if not name:
        data = config.load()
        if not data.deploys:
            print("no deploys: add a file to ~/qc/deploy/<folder>/<name>.toml (see ~/qc/README.md)")
        w = max([len(n) for n in data.deploys] + [4])
        for d in sorted(data.deploys.values(), key=lambda d: (d.group, d.name)):
            where = ", ".join(d.servers()) or "this computer"
            print(f"{d.name:<{w}}  {d.title}  ({len(d.steps)} steps: {where})")
        return
    try:
        code = deploy.run(name, ssh_env, fetch_secret)
    except deploy.DeployError as e:
        print(f"qc: {e}", file=sys.stderr)
        code = 1
    except KeyboardInterrupt:
        print("\nqc: interrupted", file=sys.stderr)
        code = 130
    if wait and sys.stdin.isatty():
        try:
            input("\nEnter — close ")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.exit(code)


# ---------- misc ----------

def do_check() -> int:
    data = config.load()
    issues = config.check(data)
    sshgen.write(data)
    print(f"servers {len(data.hosts)}, tunnels {len(data.tunnels)}, commands {len(data.commands)}, "
          f"deploys {len(data.deploys)}")
    running = set()
    try:
        running = {(ports.norm_bind(t.get("bind")), t["local"])
                   for t in client.request("status", timeout=2).get("tunnels", [])
                   if t["state"] in ("running", "starting")}
    except (client.DaemonDown, OSError):
        pass
    low = config.unprivileged_port_start()
    wanted = {(ports.norm_bind(t.bind), t.local) for t in data.tunnels.values() if t.local >= low}
    for bind, port in sorted(wanted - running, key=lambda x: (x[1], x[0])):
        if not ports.port_free(bind, port):
            issues.append(config.Issue("warning", f"{ports.endpoint(bind, port)} is busy now: "
                                                  f"{ports.owner(port, bind)}"))
    if not sshgen.include_installed():
        issues.append(config.Issue("warning", "~/.ssh/config has no Include: `qc setup` will add it"))
    for i in issues:
        print(i)
    if not issues:
        print("✓ all good")
    return 1 if any(i.level == "error" for i in issues) else 0


def do_whoami() -> None:
    who = account.current()
    print(who or "not logged in — qc login <login>")
    if not who:
        return
    if not account.exists(who):
        print(f"qc: but {account.account_dir(who)} has no key — qc sync, or qc login {who} to create it")
        return
    mine = len(creds.load_dir(creds.mine_dir(who), creds.MINE))
    print(f"creds: {mine} yours, {len(creds.load_dir(creds.shared_dir(), creds.SHARED))} shared")
    if not vault.shared_initialized():
        print("shared: not set up — qc shared init (the first member creates the key)")
    elif vault.shared_access(who):
        print("shared: access (a copy of the shared key is encrypted to you; members: "
              + ", ".join(vault.shared_members()) + ")")
    else:
        print(f"shared: no access — ask a member to run: qc shared add {who}  "
              f"(members: {', '.join(vault.shared_members()) or '—'})")


def do_status() -> None:
    try:
        client.ensure()
        resp = client.request("status")
        ts = resp["tunnels"]
        up = [t["name"] for t in ts if t["state"] == "running"]
        bad = [f"{t['name']} ({t['error']})" for t in ts if t["state"] in ("error", "retry")]
        print(f"tunnels: {len(up)} of {len(ts)} running" + (f": {', '.join(up)}" if up else ""))
        for b in bad:
            print(f"  ✗ {b}")
    except client.DaemonDown as e:
        print(f"tunnels: {e}")
    print("sync: " + sync.status_line(sync.status())[1])
    print("account: " + (account.current() or "not logged in — qc login <login>"))
    if vault.initialized():
        try:
            v = client.request("vault", timeout=2)
            until = time.strftime(" until %H:%M", time.localtime(v["lock_at"])) if v.get("lock_at") else ""
            print("passwords: " + (f"unlocked{until}" if v.get("unlocked") else "locked"))
        except (client.DaemonDown, KeyError):
            print("passwords: locked")


def do_config(args) -> None:
    if not args.key:
        for section, values in settings.load().items():
            for k, v in values.items():
                print(f"{section}.{k} = {v}")
        return
    if args.value is None:
        print(settings.get(args.key) or "")
        return
    try:
        if args.key == "sync.remote":
            print(sync.attach(args.value))
        elif args.key == "sync.schedule":
            print("\n".join(install.apply_schedule(args.value)))
        else:
            settings.set_value(args.key, args.value)
    except (sync.SyncError, ValueError) as e:
        die(str(e))


def do_edit(what: str | None) -> None:
    """qc edit [name|folder|file]: open in the editor; after exit, check and commit."""
    from qc import edit

    data = config.load()
    try:
        if what:
            tab, files, line = edit.find_any(data, what)
            files, extra = edit.with_account(data, tab, what, files)
        else:
            files, line, extra = [paths.data_dir()], None, None
        cmd = edit.editor_cmd(files, line, extra)
    except edit.EditError as e:
        die(str(e))
    while True:
        before = edit.snapshot(files)
        cred_before = edit.cred_snapshot(files)
        subprocess.run(cmd)
        if what and edit.snapshot(files) == before:
            return
        for ref in edit.creds_to_reseal(cred_before):
            reseal_cli(ref)
        r = edit.after_edit([f for f in files if f.is_file()] or files, f"qc: edit {what or 'manually'}")
        for n in r.notes:
            print(f"qc: {n}")
        if r.ok:
            print("✓ saved" + (", committed to ~/qc" if r.committed else ""))
            return
        print("\n".join(r.errors), file=sys.stderr)
        if not what:
            sys.exit(1)
        try:
            ans = input("Open again? [Y/n] ").strip().lower()
        except EOFError:
            ans = "n"
        if ans in ("n", "no"):
            sys.exit(1)
        cmd = edit.editor_cmd([r.file] if r.file else files, r.line or line)


def reseal_cli(ref: str) -> None:
    """A cred's plain part was edited by hand: its encrypted copy is refreshed (needs the keys)."""
    try:
        client.ensure()
        r = client.request("cred", timeout=30, op="reseal", ref=ref)
        if r.get("locked") and unlock_interactive():
            r = client.request("cred", timeout=30, op="reseal", ref=ref)
    except client.DaemonDown as e:
        print(f"qc: {ref}: {e} — the password is not given out until it is confirmed", file=sys.stderr)
        return
    if r.get("ok"):
        if r.get("changed"):
            print(f"✓ {ref}: the encrypted part updated to match the file")
    elif r.get("locked"):
        print(f"qc: {ref}: still locked — open the cred in the Creds tab and confirm (Ctrl+S)", file=sys.stderr)
    else:
        print(f"qc: {ref}: {r.get('error', 'error')}", file=sys.stderr)


def popup_menu() -> tuple[tuple | None, bool]:
    """Menu in a separate window centered on screen (kitty panel). Returns (choice, whether the window opened)."""
    fd, path = tempfile.mkstemp(prefix="qc-popup.", dir=os.environ.get("XDG_RUNTIME_DIR") or None)
    os.close(fd)
    try:
        opts = [f"--{o}" for o in install.popup_opts()]
        cmd = [*install.qc_command(), "menu", "--in-popup", "--result", path]
        r = subprocess.run(["kitten", "panel", *opts, "--class", "qc-menu", *cmd])
        text = Path(path).read_text()
        if r.returncode != 0 or not text:
            return None, False
        value = json.loads(text)
        return (tuple(value) if value else None), True
    except (OSError, ValueError):
        return None, False
    finally:
        Path(path).unlink(missing_ok=True)


def do_menu(args) -> None:
    from qc import tui

    if not sys.stdin.isatty():
        die("the menu works only in a terminal")
    mode = "kitty" if args.kitty else ("bash" if args.out else "plain")
    window = settings.get("menu.window") or "popup"
    result = None
    if not args.in_popup and window == "popup" and install.popup_available():
        result, opened = popup_menu()
        if not opened:
            print("qc: could not open the menu window, showing the menu here (`qc config menu.window inline` stops trying)",
                  file=sys.stderr)
    else:
        opened = False
    if not opened:
        inline = not args.in_popup and window != "full"
        result = tui.run(mode, inline=inline, popup=bool(args.in_popup))
    if args.result:
        # menu in a window opened from a terminal: whoever opened the window acts on the choice
        Path(args.result).write_text(json.dumps(result or []))
        return
    if not result:
        return
    kind, value = result
    if kind == "ssh":
        if args.kitty:
            qc = install.qc_command()
            # --match: the tab opens next to the window the menu was called from (not in the menu window itself)
            match = ["--match", f"window_id:{args.kitty}"] if install.kitty_window_ok(args.kitty) else []
            subprocess.run(["kitty", "@", "launch", "--type=tab", *match, "--tab-title", value, *qc, "ssh", value])
            return
        do_ssh(value, [])
    elif kind == "deploy":
        if args.kitty:
            qc = install.qc_command()
            match = ["--match", f"window_id:{args.kitty}"] if install.kitty_window_ok(args.kitty) else []
            subprocess.run(["kitty", "@", "launch", "--type=tab", *match, "--tab-title", f"deploy {value}",
                            *qc, "deploy", value, "--wait"])
        elif args.out:
            with open(args.out, "w") as f:  # bash: put `qc deploy x` on the command line, Enter runs it
                f.write(f"qc deploy {value}")
        else:
            do_deploy(value, False)
    elif kind == "type":
        # a password typed into the kitty window (no Enter, nothing in the shell history)
        if args.kitty and install.kitty_window_ok(args.kitty):
            subprocess.run(["kitty", "@", "send-text", "--match", f"id:{args.kitty}", "--stdin"],
                           input=value.encode())
    elif kind == "insert":
        if args.kitty and install.kitty_window_ok(args.kitty):
            subprocess.run(["kitty", "@", "send-text", "--match", f"id:{args.kitty}", "--stdin"],
                           input=value.encode())
        elif args.out:
            with open(args.out, "w") as f:
                f.write(value)
        else:
            print(value)


def main() -> None:
    p = argparse.ArgumentParser(prog="qc", description="SSH, tunnels, quick commands and passwords in the terminal")
    sub = p.add_subparsers(dest="cmd")

    m = sub.add_parser("menu", help="menu (same as qc without arguments)")
    m.add_argument("--out", help="file for the chosen command (bash hotkey)")
    m.add_argument("--kitty", metavar="WINDOW_ID", help="launched from kitty: the window to insert the command into")
    m.add_argument("--in-popup", action="store_true", help="already in its own window: draw over the whole window")
    m.add_argument("--result", help=argparse.SUPPRESS)  # the menu window returns the choice to the qc that opened it

    s = sub.add_parser("ssh", help="connect to a server")
    s.add_argument("name")
    s.add_argument("extra", nargs=argparse.REMAINDER, help="extra ssh arguments / command to run on the server")

    t = sub.add_parser("t", help="tunnels: ls | up | down | restart | logs")
    t.add_argument("action", nargs="?", choices=["ls", "up", "down", "restart", "logs"])
    t.add_argument("names", nargs="*", help="tunnel or folder names (a folder includes its subfolders); 'all' for every tunnel")
    t.add_argument("-n", type=int, default=30, help="log lines")

    dp = sub.add_parser("deploy", help="run a deploy from ~/qc/deploy; without a name — list them")
    dp.add_argument("name", nargs="?")
    dp.add_argument("--wait", action="store_true", help="wait for Enter at the end (a kitty tab opened by the menu)")

    e = sub.add_parser("edit", help="edit in vim: qc edit <server|tunnel|command|folder|file>; without a name opens ~/qc")
    e.add_argument("what", nargs="?")

    lg = sub.add_parser("login", help="log in to your account (the first time it is created): logins and passwords")
    lg.add_argument("name", nargs="?")
    lg.add_argument("--import-legacy", action="store_true", help="copy passwords from the old shared ~/qc/secure")
    sub.add_parser("logout", help="stop using the account on this computer")
    sub.add_parser("whoami", help="the account of this computer")
    cred_actions = ["ls", "add", "set", "rm", "get", "copy", "take", "push", "refresh", "init", "passwd"]
    for cname, chelp in (("cred", "creds (login + password + where it fits): ls | add | set | rm | get | copy | "
                                  "take | push | refresh | passwd"),
                         ("pass", "alias of qc cred")):
        pw = sub.add_parser(cname, help=chelp)
        pw.add_argument("action", nargs="?", default="ls", choices=cred_actions)
        pw.add_argument("name", nargs="?")
        pw.add_argument("--shared", action="store_true", help="add: a shared cred (for the whole team)")
        pw.add_argument("--login", help="add: the login (otherwise asked)")
        pw.add_argument("--where", help="add: host:port it fits (otherwise asked)")
        pw.add_argument("--use", choices=["login", "sudo", "both"], help="add: what it is for (login by default)")
    sh = sub.add_parser("shared", help="the team's shared creds: init | add <login> | rm <login> | ls")
    sh.add_argument("action", choices=["init", "add", "rm", "ls"])
    sh.add_argument("login", nargs="?")
    mg = sub.add_parser("migrate", help="old users/<login>/hosts.toml + secure/*.age → creds")
    mg.add_argument("--cleanup", action="store_true", help="remove the old files after checking the result")
    sub.add_parser("unlock", help="unlock the password vault (asks the master password)")
    sub.add_parser("lock", help="lock the password vault")

    sub.add_parser("check", help="check ~/qc: port conflicts, broken references")
    sub.add_parser("status", help="short summary: tunnels and sync")
    sy = sub.add_parser("sync", help="sync ~/qc with git")
    sy.add_argument("--notify", action="store_true", help="KDE notification on error (for the timer)")

    c = sub.add_parser("config", help="settings: qc config sync.remote <url> | sync.schedule daily|hourly|off")
    c.add_argument("key", nargs="?")
    c.add_argument("value", nargs="?")

    st = sub.add_parser("setup", help="install: services, Include in ~/.ssh/config, bash and kitty hotkeys")
    st.add_argument("remote", nargs="?", help="URL of the git repository with the data")
    sub.add_parser("uninstall", help="remove services and qc blocks from configs (data is left untouched)")
    sub.add_parser("daemon", help="run the tunnels daemon (usually started by systemd)")
    si = sub.add_parser("shell-init", help="code for .bashrc")
    si.add_argument("shell", choices=["bash"])

    args = p.parse_args()
    if args.cmd in (None, "menu"):
        if args.cmd is None:
            args.out = args.kitty = None
            args.in_popup, args.result = False, None
        do_menu(args)
    elif args.cmd == "ssh":
        do_ssh(args.name, args.extra)
    elif args.cmd == "t":
        do_tunnels(args)
    elif args.cmd == "deploy":
        do_deploy(args.name, args.wait)
    elif args.cmd == "login":
        do_login(args.name, args.import_legacy)
    elif args.cmd == "logout":
        do_logout()
    elif args.cmd == "whoami":
        do_whoami()
    elif args.cmd in ("cred", "pass"):
        do_cred(args.action, args.name, args.shared, args.login, args.where, args.use)
    elif args.cmd == "shared":
        do_shared(args.action, args.login)
    elif args.cmd == "migrate":
        try:
            migrate.run(args.cleanup)
        except (migrate.MigrateError, creds.CredError, vault.VaultError, account.AccountError) as e:
            die(str(e))
    elif args.cmd in ("unlock", "lock"):
        do_lock(args.cmd == "lock")
    elif args.cmd == "edit":
        do_edit(args.what)
    elif args.cmd == "check":
        sys.exit(do_check())
    elif args.cmd == "status":
        do_status()
    elif args.cmd == "sync":
        r = sync.sync(notify=args.notify)
        print(("✓ " if r["ok"] else "✗ ") + r["message"])
        sys.exit(0 if r["ok"] else 1)
    elif args.cmd == "config":
        do_config(args)
    elif args.cmd == "setup":
        try:
            for line in install.setup(args.remote):
                print("•", line)
        except sync.SyncError as e:
            die(str(e))
    elif args.cmd == "uninstall":
        for line in install.uninstall():
            print("•", line)
    elif args.cmd == "daemon":
        from qc import daemon

        sys.exit(daemon.run())
    elif args.cmd == "shell-init":
        print(install.shell_init_bash())
