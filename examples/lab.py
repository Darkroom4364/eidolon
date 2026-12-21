"""Start the owned demo target and proxy on loopback with disposable state."""

import argparse
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def loopback_address():
    # Lab requires a nonzero port. A racing bind fails startup, never attaches
    # the health check to somebody else's listener.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


def build(*targets):
    # Use Cargo's actual artifact paths, including custom target directories.
    result = subprocess.run(
        ["cargo", "build", "--locked", "--message-format=json-render-diagnostics",
         *targets],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    )
    artifacts = (json.loads(line) for line in result.stdout.splitlines())
    return {item["target"]["name"]: Path(item["executable"])
            for item in artifacts if item.get("executable")}


def drain(stream):
    # Demo writes synchronously emit audit events, even after startup.
    while stream.read(65536):
        pass


@contextmanager
def service(binary, state, address, *args, env):
    # Only pass explicit Lab settings, not inherited cluster configuration.
    with subprocess.Popen(
        [binary, *args], cwd=state, env=env, stdout=subprocess.PIPE, bufsize=0
    ) as child:
        reader = threading.Thread(target=drain, args=(child.stdout,))
        try:
            expected = f"{binary.name} listening on http://{address}".encode()
            deadline = time.monotonic() + 10
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([child.stdout], [], [], remaining)[0]:
                    raise RuntimeError(f"{binary.name} timed out binding {address}")
                line = child.stdout.readline()
                if not line:
                    raise RuntimeError(f"{binary.name} exited before binding {address}")
                if line.strip() == expected:
                    break
            reader.start()
            yield
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
            if reader.is_alive():
                reader.join()


def check_health(proxy):
    connection = HTTPConnection(proxy, timeout=5)
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        if response.status != 200 or json.load(response) != {
            "status": "ok", "target": "eidolon-demo-target"
        }:
            raise RuntimeError("unexpected demo health response through the proxy")
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="stop after the health check")
    parser.add_argument("--prebuilt", action="store_true",
                        help="use the extracted bundle's bin/ directory instead of Cargo")
    args = parser.parse_args()
    if args.prebuilt:
        directory = Path(__file__).resolve().parent / "bin"
        binaries = {name: directory / name for name in ("eidolon-demo-target", "eidolon-proxy")}
        for binary in binaries.values():
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise RuntimeError(f"missing executable {binary}; extract the complete Lab bundle")
    else:
        binaries = build("--bin", "eidolon-demo-target", "--bin", "eidolon-proxy")
    with tempfile.TemporaryDirectory(prefix="eidolon-lab-") as state:
        target = loopback_address()
        with service(
            binaries["eidolon-demo-target"], state, target,
            env={"EIDOLON_LAB_TARGET_ADDR": target},
        ):
            proxy = loopback_address()
            with service(
                binaries["eidolon-proxy"], state, proxy,
                "--listen-addr", proxy, "--upstream", f"http://{target}",
                "--event-log", "events.jsonl", "--debug-log", "debug.jsonl",
                "--intervention-control", "interventions.txt", "--policy-state", "policy-state.json",
                env={},
            ):
                check_health(proxy)
                print("Demo health check passed through Eidolon.", flush=True)
                if not args.check:
                    print(f"Open http://{proxy}/docs\nTemporary state: {state}\n"
                          "Ctrl+C to stop and clean up.", flush=True)
                    pid, status = os.wait()
                    raise RuntimeError(
                        f"Lab service {pid} exited unexpectedly ({os.waitstatus_to_exitcode(status)})"
                    )


if __name__ == "__main__":
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.default_int_handler)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, HTTPException, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Lab failed: {exc}")
