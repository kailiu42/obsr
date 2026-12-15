"""Fixed image-side adapter: bounded scratch, literal argv, and flat file transfer."""

import json
import os
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
from urllib.parse import urlsplit


WRAPPER = "/usr/bin/obsr-source-service"
PROGRAMS = ("download_files", "verify_file", "recompress", "set_version", "extract_file")
CA_FILE = "/trust/ca.crt"


def require(condition):
    if not condition:
        raise ValueError("source service sandbox policy rejected")


def cgroup(name):
    with open("/sys/fs/cgroup/" + name, encoding="ascii") as file:
        return file.read().strip()


def verify_isolation(seccomp_filters, memory, pids, limits):
    require(os.geteuid() == os.getegid() == 10001 and os.getpid() == 1)
    with open("/proc/self/status", encoding="ascii") as file:
        status = dict(line.rstrip("\n").split(":", 1) for line in file if ":" in line)
    require(int(status["Seccomp"]) == 2 and int(status["Seccomp_filters"]) > seccomp_filters)
    require(int(status["NoNewPrivs"]) == 1)
    for capability in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        require(int(status[capability], 16) == 0)
    quota, period = map(int, cgroup("cpu.max").split())
    require(0 < quota <= period)
    require(0 < int(cgroup("memory.max")) <= memory and int(cgroup("memory.swap.max")) == 0)
    require(0 < int(cgroup("pids.max")) <= pids)

    writable_tmpfs = {"/dev": 64 << 20, **limits}
    allowed = {
        "/", "/input", "/proc", "/sys", "/etc/hostname", "/etc/hosts",
        "/etc/resolv.conf", "/run/.containerenv", "/dev/pts", "/dev/mqueue",
        "/dev/console", "/dev/null", "/dev/zero", "/dev/full", "/dev/random",
        "/dev/urandom", "/dev/tty", CA_FILE,
    }
    mounts = {}
    with open("/proc/self/mountinfo", encoding="utf-8") as file:
        for line in file:
            mount, filesystem = line.split(" - ", 1)
            _, _, _, _, target, options, *_ = mount.split()
            require(target in allowed or target in writable_tmpfs or target.startswith(("/proc/", "/sys/")))
            mounts[target] = (filesystem.split()[0], set(options.split(",")))
    require("ro" in mounts["/"][1])
    filesystem, options = mounts["/sys/fs/cgroup"]
    require(filesystem == "cgroup2" and "ro" in options)
    for path in ("/input", CA_FILE):
        if path == "/input" or path in mounts:
            require({"ro", "noexec", "nosuid", "nodev"} <= mounts[path][1])
    for path, limit in writable_tmpfs.items():
        filesystem, options = mounts[path]
        require(filesystem == "tmpfs")
        if path != "/dev":
            require({"rw", "noexec", "nosuid", "nodev"} <= options)
        stats = os.statvfs(path)
        require(0 < stats.f_frsize * stats.f_blocks <= limit)
        if path != "/dev":
            require(0 < stats.f_files <= 8192)

    require(os.access(WRAPPER, os.X_OK))
    require(all(os.access("/usr/lib/obs/service/" + program, os.X_OK) for program in PROGRAMS))


def verify_network():
    with open("/proc/net/dev", encoding="ascii") as file:
        interfaces = {line.split(":", 1)[0].strip() for line in file if ":" in line}
    proxy_ip = os.environ.get("OBSR_PROXY_IP")
    if not proxy_ip:
        require(interfaces == {"lo"})
        return
    require("lo" in interfaces and len(interfaces) == 2)
    with open("/proc/sys/net/ipv6/conf/all/disable_ipv6", encoding="ascii") as file:
        require(file.read().strip() == "1")
    with open("/proc/net/route", encoding="ascii") as file:
        routes = [line.split() for line in file.readlines()[1:]]
    require(len(routes) == 1 and routes[0][1] != "00000000" and routes[0][2] == "00000000")
    proxy = urlsplit(os.environ["HTTPS_PROXY"])
    port = proxy.port or 443
    addresses = {
        info[4][0]
        for info in socket.getaddrinfo(proxy.hostname, port, socket.AF_INET, socket.SOCK_STREAM)
    }
    require(addresses == {proxy_ip})
    context = ssl.create_default_context(cafile=CA_FILE)
    with socket.create_connection((proxy_ip, port), timeout=4) as connection:
        with context.wrap_socket(connection, server_hostname=proxy.hostname):
            pass


def copy_for_recompress():
    with os.scandir("/input") as entries:
        for entry in entries:
            if entry.name == ".old":
                require(entry.is_dir(follow_symlinks=False))
                os.symlink("/input/.old", "/work/.old")
            else:
                require(entry.is_file(follow_symlinks=False))
                shutil.copyfile(entry.path, "/work/" + entry.name)


def send_files(max_bytes, max_files):
    output = sys.stdout.buffer
    with os.scandir("/output") as entries:
        for index, entry in enumerate(entries):
            name = entry.name.encode("utf-8")
            require(index < max_files and 0 < len(name) <= 255)
            require(entry.is_file(follow_symlinks=False))
            with open(
                entry.path, "rb",
                opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
            ) as file:
                metadata = os.fstat(file.fileno())
                require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1)
                size = metadata.st_size
                require(0 <= size <= max_bytes)
                max_bytes -= size
                output.write(struct.pack(">ccQ", b"F", bytes([len(name)]), size))
                output.write(name)
                while size:
                    chunk = file.read(min(size, 64 * 1024))
                    require(chunk)
                    output.write(chunk)
                    size -= len(chunk)


def main():
    mode = sys.argv[1]
    filters, memory, pids, output, files, tmp, work, request_limit = map(int, sys.argv[2:])
    limits = {"/output": output, "/tmp": tmp}
    if mode in ("probe", "recompress"):
        limits["/work"] = work
    verify_isolation(filters, memory, pids, limits)
    verify_network()
    sys.stdout.buffer.write(b"R")
    if mode == "probe":
        return
    request = sys.stdin.buffer.readline(request_limit + 1)
    require(request.endswith(b"\n") and len(request) <= request_limit)
    argv = json.loads(request)
    require(argv[0] in PROGRAMS and argv[1:3] == ["--outdir", "/output"])
    require((argv[0] == "download_files") == ("OBSR_PROXY_IP" in os.environ))
    require((argv[0] == "recompress") == (mode == "recompress"))
    if mode == "recompress":
        copy_for_recompress()
    result = subprocess.run(
        [WRAPPER, *argv], cwd="/work" if mode == "recompress" else "/input",
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=False,
    )
    code = result.returncode
    if code < 0:
        code = 128 - code
    if code == 0:
        send_files(output, files)
    sys.stdout.buffer.write(bytes([ord("S"), code]))


if __name__ == "__main__":
    main()
