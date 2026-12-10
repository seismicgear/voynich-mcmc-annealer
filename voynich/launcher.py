"""
launcher.py — desktop entry point.

Starts the workbench server on a local port and opens the browser.
This is what the packaged executables and the `voynich-workbench`
console script run.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import pathlib
import re
import socket
import sys
import threading
import webbrowser


def _loopback_host(value: str) -> str:
    host = "127.0.0.1" if value.lower() == "localhost" else value
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("host must be a numeric loopback address") from exc
    if not address.is_loopback:
        raise argparse.ArgumentTypeError("this workbench only supports loopback execution")
    return str(address)


def _free_port(host: str = "127.0.0.1") -> int:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="voynich-workbench",
        description="Voynich Decipherment Workbench — local web GUI",
    )
    parser.add_argument("--port", type=int, default=0,
                        help="port to serve on (default: pick a free one)")
    parser.add_argument("--host", type=_loopback_host, default="127.0.0.1")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    parser.add_argument("--desktop-capability-stdin", action="store_true",
                        help="read this launch's local capability from standard input")
    args = parser.parse_args(argv)

    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    capability = None
    if args.desktop_capability_stdin:
        line = sys.stdin.buffer.readline(66)
        if not re.fullmatch(rb"[0-9a-f]{64}\n", line):
            parser.error("standard input did not contain a valid local launch capability")
        capability = line[:-1].decode("ascii")

    lease = None
    if getattr(sys, "frozen", False):
        from .custody import preflight_backend
        lease = preflight_backend(pathlib.Path(sys.executable))

    server = application = boundary = watcher = None
    finished = threading.Event()
    denied = threading.Event()
    try:
        from .webapp import create_app
        from werkzeug.serving import make_server
        application = create_app(host=args.host, port=None, capability=capability,
                                 backend_lease=lease)
        boundary = application.extensions["voynich.local_boundary"]
        # Bind before announcing a URL or handing a capability to a browser.
        server = make_server(args.host, args.port, application, threaded=True)
        boundary.bind(server.server_port)
        url = boundary.url

        def watch_current_custody():
            while not finished.wait(1.0):
                try:
                    lease.check_current()
                except Exception:
                    denied.set()
                    boundary.close()
                    server.shutdown()
                    return

        if lease is not None:
            lease.check_current()
            watcher = threading.Thread(target=watch_current_custody, daemon=True)
            watcher.start()
        print("Voynich Decipherment Workbench — built by Montgomery Kuykendall", flush=True)
        print(f"Serving at {url}  (Ctrl+C to quit)", flush=True)
        if not args.no_browser:
            webbrowser.open(url + "#cap=" + boundary.capability)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        finished.set()
        if boundary is not None:
            boundary.close()
        if server is not None:
            server.server_close()
        if application is not None:
            try:
                application.extensions["voynich.run_manager"].shutdown()
            except Exception:
                denied.set()
                print("Run history shutdown did not complete.", file=sys.stderr)
        if watcher is not None:
            watcher.join(timeout=2)
        if lease is not None:
            with contextlib.suppress(Exception):
                lease.close()
    return 1 if denied.is_set() else 0


if __name__ == "__main__":
    sys.exit(main())
