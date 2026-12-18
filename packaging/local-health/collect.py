"""One-way local measurement exporter. No arguments or network inputs."""
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}")
OUT = Path("/run/askio-health")


def local_json(path):
    # Reject symlinks, writable configuration and special files at every level.
    parts = Path(path).parts
    if not parts or parts[0] != "/" or ".." in parts:
        raise ValueError()
    fd = os.open("/", os.O_DIRECTORY)
    try:
        for part in parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid or info.st_mode & 0o022:
                raise ValueError()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 32768:
            raise ValueError()
        return json.loads(os.read(fd, 32769))
    finally:
        os.close(fd)


def held_count(path, filename, levels):
    if not NAME.fullmatch(filename) or not 0 <= levels <= 4:
        raise ValueError()
    if not Path(path).is_absolute() or ".." in Path(path).parts:
        raise ValueError()
    def walk(fd, parts, depth):
        if parts:
            names = parts[:1]
        elif depth:
            names = os.listdir(fd)
        else:
            try:
                info = os.stat(filename, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return 0
            if not stat.S_ISREG(info.st_mode):
                raise ValueError()
            return 1
        total = 0
        for name in names:
            child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                total += walk(child, parts[1:], depth if parts else depth - 1)
            finally:
                os.close(child)
        return total
    root = os.open("/", os.O_DIRECTORY)
    try:
        return walk(root, Path(path).parts[1:], levels)
    finally:
        os.close(root)


def run(*args):
    return subprocess.run(args, timeout=3, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)


def memory_limit(proc):
    # Only the numeric limit leaves this function.
    with (proc / "environ").open("rb") as stream:
        for item in stream.read(1048576).split(b"\0"):
            match = re.fullmatch(rb"GOMEMLIMIT=(\d{1,15})(B|KiB|MiB|GiB|TiB)?", item)
            if match:
                return int(match[1]) * 1024 ** [None,b"KiB",b"MiB",b"GiB",b"TiB"].index(
                    None if match[2] == b"B" else match[2])
    raise ValueError()


def sockets(proc, fds):
    owned = set()
    for fd in fds:
        try:
            owned.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    ports = set()
    for table in ("tcp", "tcp6"):
        path = proc / "net" / table
        try:
            with path.open() as stream:
                next(stream)
                for line in stream:
                    row = line.split()
                    if row[3] == "0A" and "socket:[" + row[9] + "]" in owned:
                        ports.add(int(row[1].split(":")[1], 16))
        except FileNotFoundError:
            if table != "tcp6":
                raise
    if len(ports) > 128:
        raise ValueError()
    return sorted(ports)


def measure(name, spec):
    if not NAME.fullmatch(name):
        raise ValueError()
    unit = name + ".service"
    def identity():
        return dict(line.split("=", 1) for line in run("/usr/bin/systemctl", "show",
            "-p", "ActiveState,MainPID,InvocationID", unit).stdout.splitlines())
    state = identity()
    pid = int(state["MainPID"])
    result = {"active": state["ActiveState"] == "active", "pid": pid}
    if not pid:
        return result
    proc = Path("/proc") / str(pid)
    def fds():
        return list((proc / "fd").iterdir())
    def field(key):
        return int(re.search("^" + key + r":\s+(\d+)", (proc / "status").read_text(), re.M)[1])
    def journal():
        r = run("/usr/bin/journalctl", "--quiet", "--no-pager", "-u", unit,
                "-p", "err", "--since=-3min", "-n", "1", "-o", "json", "--output-fields=PRIORITY")
        if r.stderr or not run("/usr/bin/journalctl", "--quiet", "-n", "1",
                               "-o", "json", "--output-fields=PRIORITY").stdout.strip():
            raise ValueError()
        return bool(r.stdout.strip())
    checks = {
        "ports": lambda: sockets(proc, fds()), "fd": lambda: len(fds()),
        "soft": lambda: int(re.search(r"^Max open files\s+(\d+)", (proc / "limits").read_text(), re.M)[1]),
        "anon": lambda: field("RssAnon") * 1024, "threads": lambda: field("Threads"),
        "goLimit": lambda: memory_limit(proc), "journalError": journal,
        "held": lambda: held_count(spec["heldRoot"], spec["filename"], spec["levels"]),
    }
    for key in spec["fields"]:
        try:
            result[key] = checks[key]()
        except (OSError, ValueError, TypeError, KeyError, IndexError, StopIteration, subprocess.SubprocessError):
            pass  # absent requested counters are failures at evaluation
    if identity() != state:
        raise ValueError()
    return result


def collect(config):
    if not 1 <= len(config["services"]) <= 32:
        raise ValueError()
    result = {"v": 1, "at": int(time.time()*1000), "services": {}}
    if "selector" in config:
        selector = config["selector"]
        try:
            data = local_json(selector["file"])
            for key in ("engine", "release"):
                if key in selector:
                    # Only locally mapped labels can leave the host.
                    rule = selector[key]
                    if "present" in rule:
                        value = data.get(rule["key"])
                        if value is not None and not isinstance(value, str):
                            raise ValueError()
                        label = rule["present"] if value and value.strip() else rule["absent"]
                    else:
                        label = rule["labels"].get(str(data[rule["key"]]))
                    if label and NAME.fullmatch(label):
                        result[key] = label
        except (OSError, KeyError, ValueError, TypeError):
            pass
    for name, spec in config["services"].items():
        try:
            result["services"][name] = measure(name, spec)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
    return result


if __name__ == "__main__":
    try:
        payload = json.dumps(collect(local_json("/etc/askio-health/config.json"))).encode()
        if len(payload) > 32768:
            raise ValueError()
        tmp = OUT / ".next"
        tmp.write_bytes(payload)
        os.replace(tmp, OUT / "snapshot.json")
    except Exception:
        raise SystemExit(1) from None
