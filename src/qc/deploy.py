"""qc deploy: run a deploy's steps one after another — on this computer or on servers over ssh.

Every step runs in its own pseudo-terminal: progress bars, colours and questions work as in a normal terminal,
and you can type into it (Ctrl+C stops the step). All output also goes to a log file.
On a server that has a sudo_password (in its ssh/ entry or in your hosts.toml) the first sudo prompt of a step is
answered with it; if sudo says the password is wrong, it is not sent again — the prompt is left to you.
"""
from __future__ import annotations

import errno
import fcntl
import os
import re
import secrets
import select
import shlex
import signal
import sys
import tempfile
import termios
import time
import tty
from pathlib import Path

from qc import askpass, config, paths, sshgen, vault

SUDO_PROMPT = re.compile(r"\[sudo\][^\n]*:\s*$")  # "[sudo] password for x: ", "[sudo] пароль для x: "
PRELUDE = "set -euo pipefail\n"

BOLD, DIM, RED, GREEN, CYAN, RESET = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[36m", "\033[0m"


class DeployError(Exception):
    pass


def log_dir() -> Path:
    return paths.state_dir() / "deploy"


def say(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


# ---------- running one program in a pseudo-terminal ----------

def _winsize(fd: int) -> bytes | None:
    try:
        return fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8)
    except OSError:
        return None


def run_pty(argv: list[str], env: dict[str, str], log, sudo_secret: str | None = None) -> int:
    """Run argv in a pty, mirror it to the terminal and the log; answer the first sudo prompt with sudo_secret."""
    pid, master = os.forkpty()
    if pid == 0:
        try:
            os.execvpe(argv[0], argv, env)
        except OSError as e:
            os.write(2, f"qc: {argv[0]}: {e}\n".encode())
        os._exit(127)

    stdin_tty = os.isatty(0)
    size = _winsize(0) if stdin_tty else None
    if size:
        fcntl.ioctl(master, termios.TIOCSWINSZ, size)

    def resize(*_):
        s = _winsize(0)
        if s:
            try:
                fcntl.ioctl(master, termios.TIOCSWINSZ, s)
            except OSError:
                pass

    old_winch = signal.signal(signal.SIGWINCH, resize) if stdin_tty else None
    saved = termios.tcgetattr(0) if stdin_tty else None
    if stdin_tty:
        tty.setraw(0)
    tail, sudo_sent = "", False
    fds = [master, 0] if stdin_tty else [master]
    try:
        while True:
            try:
                ready, _, _ = select.select(fds, [], [])
            except InterruptedError:
                continue
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError as e:
                    if e.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    break
                log.write(data)
                shown = data
                if sudo_secret is not None:
                    tail = (tail + data.decode(errors="replace"))[-300:]
                    if SUDO_PROMPT.search(tail):
                        tail = ""
                        if not sudo_sent:
                            sudo_sent = True
                            time.sleep(0.2)  # let sudo switch echo off on its terminal before the password goes in
                            os.write(master, sudo_secret.encode() + b"\n")
                            shown = data + f"{DIM}(qc: the saved password){RESET}".encode()
                        elif stdin_tty:
                            shown = data + f"{DIM}(qc: the saved password did not work — type it){RESET}".encode()
                        else:
                            os.write(master, b"\x03")  # nobody can type here: stop instead of waiting forever
                            shown = data + f"{DIM}(qc: the saved password did not work){RESET}\n".encode()
                os.write(1, shown)
            if 0 in ready:
                data = os.read(0, 65536)
                if not data:
                    fds = [master]
                else:
                    os.write(master, data)
    finally:
        if saved is not None:
            termios.tcsetattr(0, termios.TCSAFLUSH, saved)
        if old_winch is not None:
            signal.signal(signal.SIGWINCH, old_winch)
        os.close(master)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


# ---------- a deploy ----------

def step_argv(data: config.Data, server: str, script: str) -> list[str]:
    if not server:
        return ["bash", "-c", PRELUDE + script]
    # -t: a terminal on the server, so sudo, progress bars and questions behave as usual;
    # bash -l: a login shell, as when you log in by hand — ~/.profile sets PATH (pip/pipx tools in ~/.local/bin,
    # e.g. the ansible that has the community.general collection)
    return [paths.ssh_bin(), *sshgen.config_args(), "-t", server, "bash -lc " + shlex.quote(PRELUDE + script)]


def ask(question: str) -> bool:
    try:
        return input(f"{BOLD}{question}{RESET} [Y/n] ").strip().lower() not in ("n", "no", "н", "нет")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def run(name: str, ssh_env, prepare) -> int:
    """ssh_env(data, server) → env with passwords for logging in (or None); prepare(data, servers) → the data, after
    asking to unlock if a password of those servers is still encrypted (it is loaded again then)."""
    data = config.load()
    d = data.deploys.get(name)
    if d is None:
        near = [x for x in data.deploys if name.lower() in x.lower()]
        raise DeployError(f"no deploy '{name}'" + (f"; similar: {', '.join(near)}" if near else ""))
    issues = [i for i in config.check(data) if i.level == "error" and f"'{name}'" in i.text]
    if issues:
        raise DeployError("\n".join(str(i) for i in issues))
    sshgen.write(data)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    tmp = tempfile.mkdtemp(prefix=f"qc-deploy-{name}.")
    extra = {"name": name, "stamp": stamp, "tmp": tmp}

    # values nobody set ({{branch}} with no var) are asked once, before anything runs
    steps = [(st, d.render(st.on, extra), d.render(st.run, extra), d.render(st.confirm, extra)) for st in d.steps]
    missing: list[str] = []
    for _, on, script, _ in steps:
        for m in config.PLACEHOLDER_RE.finditer(script + on):
            if m.group(1) not in missing:
                missing.append(m.group(1))
    if missing:
        for var in missing:
            try:
                extra[var] = input(f"{d.title or name}: value for {{{{{var}}}}}: ")
            except (EOFError, KeyboardInterrupt):
                print()
                return 130
        steps = [(st, d.render(st.on, extra), d.render(st.run, extra), d.render(st.confirm, extra))
                 for st in d.steps]

    # passwords first: the master password is asked now, not in the middle of the deploy
    servers = [d.render(srv, extra) for srv in d.servers()]
    data = prepare(data, [n for srv in servers for n in vault.host_chain(data, srv)])
    envs, sudo = {}, {}
    for srv in servers:
        envs[srv] = ssh_env(data, srv)
        h = data.hosts[srv]
        if h.sudo_password:
            sudo[srv] = h.sudo_password
        elif "sudo_password" in h.locked:
            say(f"{DIM}qc: the sudo password of {srv} is still encrypted — type it at the prompt "
                f"(qc unlock decrypts it){RESET}")

    # local steps (scp, rsync to those servers) get the same passwords: every server of the deploy and its jump hosts
    local_env = None
    if any(envs.values()):
        chain: list[str] = []
        for srv in envs:
            chain += [n for n in vault.host_chain(data, srv) if n not in chain]
        local_env = askpass.env(chain, secrets.token_hex(8))

    log_dir().mkdir(parents=True, exist_ok=True)
    log_path = log_dir() / f"{name}-{stamp}.log"
    say(f"{BOLD}{CYAN}▶ {d.title or name}{RESET}  {DIM}log: {log_path}{RESET}")
    started = time.time()
    with log_path.open("ab") as log:
        for i, (st, on, script, confirm) in enumerate(steps, 1):
            where = f" {DIM}@ {on}{RESET}" if on else ""
            head = f"[{i}/{len(steps)}] {st.name}"
            say(f"\n{BOLD}{CYAN}━━ {head}{RESET}{where}")
            log.write(f"\n===== {head}{' @ ' + on if on else ''} — {time.strftime('%H:%M:%S')}\n".encode())
            if confirm and not ask(confirm):
                say(f"{RED}✗ stopped before step {i}{RESET}")
                log.write(b"===== stopped by the user\n")
                return 1
            env = dict((envs.get(on) if on else local_env) or os.environ)
            if on and "kitty" in env.get("TERM", ""):
                env["TERM"] = "xterm-256color"  # servers do not know xterm-kitty
            t0 = time.time()
            code = run_pty(step_argv(data, on, script), env, log, sudo.get(on))
            log.flush()
            if code != 0:
                say(f"\n{RED}{BOLD}✗ step {i} «{st.name}» failed (exit code {code}){RESET}  {DIM}log: {log_path}{RESET}")
                log.write(f"===== failed: exit code {code}\n".encode())
                return code if code > 0 else 128 - code  # killed by a signal: 128 + its number, like bash
            say(f"{GREEN}✓ {st.name}{RESET} {DIM}{time.time() - t0:.0f} s{RESET}")
        log.write(b"===== done\n")
    say(f"\n{GREEN}{BOLD}✓ {d.title or name}: done in {time.time() - started:.0f} s{RESET}")
    try:
        for f in Path(tmp).iterdir():
            f.unlink()
        Path(tmp).rmdir()
    except OSError:
        pass
    return 0
