#!/usr/bin/env python3
"""Make a pip-installed `speculos` package work on hosts without native
qemu-user ARM emulation (macOS) by re-executing its CLI inside the official
Speculos Docker image, and harden the client's readiness probe against the
docker-proxy accept race.

Idempotent: each patch is applied only if its anchor is found un-patched.
Fails loudly if the anchors drift (speculos version bump) so the user knows
to review instead of silently running unpatched.

Patches (test environment only — the app under test is untouched):

1. speculos/main.py::set_pdeath — guard the Linux-only prctl() call.
2. speculos/main.py::main — when SPECULOS_DOCKER=1, re-exec the exact CLI in
   `docker run` with the app.elf bind-mounted and API/APDU ports published 1:1.
3. speculos/client.py::_wait_until_ready — after the TCP connect succeeds,
   also require the HTTP API to answer (docker publishes the port early).
"""

import os
import re
import sys

PDEATH_ANCHOR = '''def set_pdeath(sig):
    """Set the parent death signal of the calling process."""

    PR_SET_PDEATHSIG = 1
    libc = ctypes.cdll.LoadLibrary("libc.so.6")
    libc.prctl(PR_SET_PDEATHSIG, sig)'''

PDEATH_PATCHED = '''def set_pdeath(sig):
    """Set the parent death signal of the calling process."""

    if sys.platform != "linux":
        # PR_SET_PDEATHSIG is Linux-specific; on macOS the qemu child is
        # reaped by Speculos' own teardown instead.
        return
    PR_SET_PDEATHSIG = 1
    libc = ctypes.cdll.LoadLibrary("libc.so.6")
    libc.prctl(PR_SET_PDEATHSIG, sig)'''

MAIN_ANCHOR = "def main(prog=None) -> int:\n"

MAIN_DOCKER = '''def _main_docker() -> int:
    """Re-exec this command line inside the Speculos Docker image."""
    image = os.environ.get("SPECULOS_DOCKER_IMAGE", "ghcr.io/ledgerhq/speculos:latest")
    argv = list(sys.argv[1:])
    mounts, ports, out = [], [], []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--api-port", "--apdu-port", "--vnc-port", "--automation-port") \\
                and i + 1 < len(argv):
            ports += ["-p", f"{argv[i + 1]}:{argv[i + 1]}"]
            out += [arg, argv[i + 1]]
            i += 2
        elif arg.endswith(".elf") and os.path.isabs(arg):
            mounts += ["-v", f"{os.path.dirname(arg)}:/app"]
            out.append(f"/app/{os.path.basename(arg)}")
            i += 1
        else:
            out.append(arg)
            i += 1
    docker_cmd = ["docker", "run", "--rm", "-i"] + ports + mounts + [image] + out
    os.execvp("docker", docker_cmd)
    return 1  # unreachable


def main(prog=None) -> int:
    if os.environ.get("SPECULOS_DOCKER"):
        return _main_docker()
'''

READY_ANCHOR = '''        if not connected:
            raise ClientException(f"Failed to connect to the speculos instance on port {self.port}")

        s.close()'''

READY_PATCHED = READY_ANCHOR + '''

        # With dockerized speculos, the published port accepts TCP (via the
        # docker proxy) before the in-container API server is ready; make sure
        # HTTP actually answers before proceeding.
        import requests
        http_ready = False
        for _i in range(0, 100):
            try:
                r = requests.get(f"http://127.0.0.1:{self.port}/events?currentscreenonly=true",
                                 timeout=2)
                if r.status_code == 200:
                    http_ready = True
                    break
            except requests.RequestException:
                pass
            time.sleep(0.1)
        if not http_ready:
            raise ClientException(f"Speculos API on port {self.port} not answering HTTP")'''


def patch_file(path: str, anchor: str, replacement: str, name: str) -> None:
    with open(path, encoding="utf-8") as f:
        content = f.read()
    if replacement in content:
        print(f"  {name}: already patched")
        return
    if anchor not in content:
        sys.exit(f"  {name}: anchor not found in {path} — speculos version "
                 f"drifted, please review {__file__}")
    with open(path, "w", encoding="utf-8") as f:
        f.write(content.replace(anchor, replacement, 1))
    print(f"  {name}: patched")


def main() -> None:
    import speculos
    pkg = os.path.dirname(speculos.__file__)
    print(f"patching speculos package at {pkg}")
    with open(os.path.join(pkg, "main.py"), encoding="utf-8") as f:
        main_py = f.read()
    changed = False
    if PDEATH_PATCHED not in main_py:
        if PDEATH_ANCHOR not in main_py:
            sys.exit("  set_pdeath: anchor not found — speculos version drifted")
        main_py = main_py.replace(PDEATH_ANCHOR, PDEATH_PATCHED, 1)
        changed = True
        print("  set_pdeath: patched")
    if "SPECULOS_DOCKER" not in main_py:
        if MAIN_ANCHOR not in main_py:
            sys.exit("  main: anchor not found — speculos version drifted")
        main_py = main_py.replace(MAIN_ANCHOR, MAIN_DOCKER, 1)
        changed = True
        print("  main (docker shim): patched")
    if changed:
        with open(os.path.join(pkg, "main.py"), "w", encoding="utf-8") as f:
            f.write(main_py)
    patch_file(os.path.join(pkg, "client.py"), READY_ANCHOR, READY_PATCHED,
               "client._wait_until_ready")


if __name__ == "__main__":
    main()
