# Supply an independently approved Linux amd64 Python base by digest.
ARG PROBE_BASE
FROM ${PROBE_BASE}
USER 0:0
COPY probe-guest.py /opt/obsr-preflight/probe-guest.py
# This is metadata on inert, never-executed bytes. Do not grant this
# capability to the interpreter or rely on the fixture to acquire privilege.
RUN ["/usr/local/bin/python3", "-I", "-B", "-c", "import os, pathlib, struct; p=pathlib.Path('/opt/obsr-preflight/filecap-fixture'); p.write_bytes(b'OBSR Kata preflight file capability fixture\\n'); os.setxattr(p, 'security.capability', struct.pack('<5I', 0x02000000, 1, 0, 0, 0), os.XATTR_CREATE)"]
RUN ["getcap", "-n", "/opt/obsr-preflight/filecap-fixture"]
