# SPDX-License-Identifier: MIT
SUMMARY = "Worker sandbox acceptance checks"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

python do_probe() {
    import errno
    import os
    from pathlib import Path
    import socket

    assert (os.getuid(), os.getgid()) == (1000, 1000)
    for name in (b"OBSR_YOCTO_HOST_SENTINEL", b"HTTP_PROXY", b"HTTPS_PROXY"):
        assert name not in os.environb, name
    assert d.getVar("BB_NO_NETWORK") == "1"
    assert set(os.listdir("/sys/class/net")) == {"lo"}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            # UDP connect looks up the route without sending a packet.
            probe.connect(("192.0.2.1", 9))
        except OSError as e:
            assert e.errno == errno.ENETUNREACH, e
        else:
            bb.fatal("sandbox has an external IPv4 route")

    status = dict(line.split(":\t", 1) for line in
                  Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
    assert int(status["CapEff"], 16) == 0
    assert int(status["CapBnd"], 16) == 0
    assert status["NoNewPrivs"] == "1"
    for readonly in ("/", "/obsr/layers/test", "/obsr/bitbake",
                     "/obsr/bitbake/source", "/obsr/downloads"):
        assert os.statvfs(readonly).f_flag & os.ST_RDONLY, readonly
    with open("/obsr/layers/test/conf/layer.conf", "rb") as source:
        assert source.read()
    try:
        Path("/obsr/layers/test/should-not-exist").touch(exist_ok=False)
    except OSError as e:
        assert e.errno == errno.EROFS, e
    else:
        bb.fatal("sandbox modified the host source tree")
    assert not os.statvfs("/obsr/work").f_flag & os.ST_RDONLY
}
do_probe[nostamp] = "1"
# Probe the container namespace, not BitBake's inner per-task network policy.
do_probe[network] = "1"
addtask probe

python do_wait() {
    import socket
    import time
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as progress:
        progress.connect("/obsr/sockets/progress")
        progress.sendall(b"cancel-ready")
    time.sleep(120)
    bb.fatal("worker did not cancel the running task")
}
do_wait[nostamp] = "1"
addtask wait

do_check() {
    bbfatal "worker check ran"
}
addtask check

do_check_workflow() {
    :
}
addtask check_workflow after do_check
