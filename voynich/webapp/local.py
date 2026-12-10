"""Per-launch authorization for the loopback workbench, independent of PQ custody."""

from __future__ import annotations

import ipaddress
import re
import secrets
import threading

from flask import g, jsonify, request

MAX_REQUEST_BYTES = 1024 * 1024
MAX_EXPERIMENT_BYTES = 128 * 1024 * 1024
_CAPABILITY = re.compile(r"[0-9a-f]{64}\Z")


class LocalBoundary:
    def __init__(self, host: str, port: int | None, capability: str | None = None):
        address = ipaddress.ip_address(host)
        if not address.is_loopback:
            raise ValueError("the research service requires a numeric loopback address")
        self.host = str(address)
        self.port = None
        self.capability = capability if capability is not None else secrets.token_hex(32)
        if not _CAPABILITY.fullmatch(self.capability):
            raise ValueError("invalid local launch capability")
        self._closed = threading.Event()
        self._requests = threading.BoundedSemaphore(16)
        if port is not None:
            self.bind(port)

    def bind(self, port: int) -> None:
        if self.port is not None or not 1 <= port <= 65535:
            raise ValueError("local endpoint must be bound exactly once")
        self.port = port

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def url(self) -> str:
        if self.port is None:
            raise RuntimeError("local endpoint is not bound")
        return f"http://{self.authority}/"

    def close(self) -> None:
        self._closed.set()
        self.capability = secrets.token_hex(32)

    def install(self, app) -> None:
        app.extensions["voynich.local_boundary"] = self
        app.config["MAX_CONTENT_LENGTH"] = MAX_EXPERIMENT_BYTES
        app.config["MAX_FORM_MEMORY_SIZE"] = MAX_REQUEST_BYTES
        app.config["MAX_FORM_PARTS"] = 20

        @app.before_request
        def authorize_local_request():
            if self._closed.is_set() or self.port is None:
                return jsonify(error="local launch is unavailable"), 503
            try:
                peer = ipaddress.ip_address(request.remote_addr or "")
            except ValueError:
                return jsonify(error="local peer required"), 403
            if not peer.is_loopback or request.scheme != "http":
                return jsonify(error="local peer required"), 403
            if request.headers.get("Host") != self.authority:
                return jsonify(error="incorrect local endpoint"), 403
            if any(name in request.headers for name in (
                "Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto",
                "X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL",
            )):
                return jsonify(error="proxy forwarding is not supported"), 403
            origin = request.headers.get("Origin")
            if origin is not None and origin != self.url[:-1]:
                return jsonify(error="incorrect local origin"), 403
            if request.headers.get("Sec-Fetch-Site") == "cross-site":
                return jsonify(error="cross-site requests are not permitted"), 403
            if request.path.startswith("/api/"):
                presented = request.headers.get("X-Voynich-Capability", "")
                if not _CAPABILITY.fullmatch(presented) or not secrets.compare_digest(
                    self.capability, presented
                ):
                    return jsonify(error="open this window from the current workbench launch"), 401
                maximum = MAX_EXPERIMENT_BYTES if request.path in ("/api/runs/restore", "/api/data/import") else MAX_REQUEST_BYTES
                request.max_content_length = maximum
                if request.content_length is not None and request.content_length > maximum:
                    return jsonify(error="request exceeds the operation's byte limit"), 413
                if not self._requests.acquire(blocking=False):
                    return jsonify(error="local request capacity is full"), 429
                g.voynich_request_permit = True
            elif request.method not in ("GET", "HEAD"):
                return jsonify(error="unsupported local request"), 405

        @app.after_request
        def protect_local_response(response):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
            response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; connect-src 'self'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            )
            return response

        @app.teardown_request
        def release_local_request(_error):
            if g.pop("voynich_request_permit", False):
                self._requests.release()
