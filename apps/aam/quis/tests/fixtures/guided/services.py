"""A stand-in for `launchctl` and `systemctl --user` that really runs the service: it starts the program a
service file names, with the environment it names, and stops it again. Its state is a folder, FAKE_SERVICES:
<name>.pid for each service that runs, <name>.path for the file it was loaded from, `calls` for every call. FAKE_SERVICES_FAIL makes a start fail.
FAKE_DIR/lingers holds how many seconds launchctl goes on listing a service that was told to go, as it does while the service ends; <name>.ends is
when that is over. No real service manager is ever asked."""

import os
import plistlib
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

STATE = Path(os.environ["FAKE_SERVICES"])
STATE.mkdir(parents=True, exist_ok=True)
args = sys.argv[2:]
with open(STATE / "calls", "a") as f:
    f.write(" ".join([sys.argv[1], *args]) + "\n")


def alive(name):
    try:
        os.kill(int((STATE / f"{name}.pid").read_text()), 0)
        return True
    except (OSError, ValueError):
        return False


def loaded(name):
    path, ends = STATE / f"{name}.path", STATE / f"{name}.ends"
    if ends.exists() and time.time() > float(ends.read_text()):
        path.unlink(missing_ok=True)
        ends.unlink()
    return path.read_text() if path.exists() else ""


def stop(name):
    pid = STATE / f"{name}.pid"
    if not alive(name):
        return False
    number = int(pid.read_text())
    os.kill(number, signal.SIGTERM)
    for _ in range(200):
        if not alive(name):
            break
        time.sleep(0.02)
    else:
        os.kill(number, signal.SIGKILL)
    pid.unlink(missing_ok=True)
    return True


def start(name, argv, env, log):
    hang = Path(os.environ.get("FAKE_DIR", "/nonexistent")) / "hang"
    if hang.exists() and hang.read_text() == "service":
        (hang.parent / "hanging").write_text(str(os.getpid()))
        time.sleep(60)
    if os.environ.get("FAKE_SERVICES_FAIL"):
        sys.exit("Bootstrap failed: 5: Input/output error")
    kept = {k: v for k, v in os.environ.items() if k == "HOME" or k.startswith("QUIS_TEST_") or k == "QUIS_JUDGMENT_MEMORY_KEYCHAIN"}
    # A child of a child, so that nobody has to wait for it.
    if os.fork() == 0:
        os.setsid()
        with open(log or os.devnull, "ab") as out:
            p = subprocess.Popen(argv, env={**kept, "PATH": "/usr/bin:/bin", **env}, stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True)
        (STATE / f"{name}.pid").write_text(str(p.pid))
        os._exit(0)
    os.wait()


if sys.argv[1] == "launchctl":
    if args[0] == "bootstrap":
        job = plistlib.loads(Path(args[2]).read_bytes())
        if loaded(job["Label"]):
            if (STATE / f"{job['Label']}.ends").exists():
                sys.exit("Bootstrap failed: 37: Operation already in progress")
            sys.exit("Bootstrap failed: 5: Input/output error")
        (STATE / f"{job['Label']}.path").write_text(args[2])
        start(job["Label"], job["ProgramArguments"], job.get("EnvironmentVariables", {}), job.get("StandardErrorPath"))
    elif args[0] == "bootout":
        name = args[1].rsplit("/", 1)[1]
        if not loaded(name):
            sys.exit("Boot-out failed: 3: No such process")
        stop(name)
        lingers = Path(os.environ["FAKE_DIR"]) / "lingers"
        if lingers.exists():
            if not (STATE / f"{name}.ends").exists():
                (STATE / f"{name}.ends").write_text(str(time.time() + float(lingers.read_text())))
            print("Boot-out failed: 36: Operation now in progress", file=sys.stderr)
            sys.exit(36)
        (STATE / f"{name}.path").unlink()
    elif args[0] == "print":
        name = args[1].rsplit("/", 1)[1]
        if not loaded(name):
            print(f'Bad request.\nCould not find service "{name}" in domain for user gui: 501', file=sys.stderr)
            sys.exit(113)
        print(f"{args[1]} = {{\n\tactive count = 1\n\tpath = {loaded(name)}\n\ttype = LaunchAgent\n\tstate = running\n\n\tprogram = /x\n}}")
else:
    verb, unit = args[1], args[-1]
    if verb == "restart":
        stop(unit)
        lines = (Path(os.environ.get("XDG_CONFIG_HOME") or Path(os.environ["HOME"]) / ".config") / "systemd/user" / unit).read_text().splitlines()
        unquote = lambda s: s.replace("%%", "%").replace("$$", "$")
        argv = [unquote(w) for line in lines if line.startswith("ExecStart=") for w in shlex.split(line[len("ExecStart="):])]
        env = dict(unquote(shlex.split(line[len("Environment="):])[0]).split("=", 1) for line in lines if line.startswith("Environment="))
        start(unit, argv, env, None)
    elif verb == "disable":
        stop(unit)
    elif verb == "show":
        own = Path(os.environ.get("XDG_CONFIG_HOME") or Path(os.environ["HOME"]) / ".config") / "systemd/user" / unit
        there = loaded(unit) or (str(own) if own.exists() else "")
        print(f"FragmentPath={there}\nActiveState={'active' if alive(unit) else 'inactive'}")
    elif verb == "is-active":
        sys.exit(0 if alive(unit) else 3)
