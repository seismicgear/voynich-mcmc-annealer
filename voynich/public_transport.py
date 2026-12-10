"""Bounded public corpus acquisition through the enrolled hybrid TLS runtime."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse

from . import evidence_io as storage

_NODE_VERSION = "24.24.0"
_GROUP = "X25519MLKEM768"
_HOSTS = frozenset(("raw.githubusercontent.com", "api.github.com", "www.gutenberg.org"))
_MAX_BODY = 32 * 1024 * 1024
_MAX_RUNTIME = 256 * 1024 * 1024
_MAX_HEADER = 4096
_MAX_STDERR = 4096


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate public transport field")
        result[key] = value
    return result


def _json(data):
    def reject_constant(value):
        raise ValueError("Invalid public transport number")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=reject_constant)


def _identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "sha512": hashlib.sha512(data).hexdigest()}


def _reference(value):
    if not isinstance(value, dict) or set(value) != {"bytes", "sha256", "sha512"}:
        raise ValueError("Malformed enrolled public transport identity")
    if type(value["bytes"]) is not int or not 0 < value["bytes"] <= _MAX_RUNTIME:
        raise ValueError("Enrolled public transport runtime exceeds its byte bound")
    for key, width in (("sha256", 64), ("sha512", 128)):
        if not isinstance(value[key], str) or not re.fullmatch("[0-9a-f]{" + str(width) + "}", value[key]):
            raise ValueError("Malformed public transport digest")
    return value


def _runtime_sources():
    if getattr(sys, "frozen", False):
        root = Path(sys._MEIPASS).resolve(strict=True)
        identity = _json(storage.read_regular(root / "voynich" / "build_identity.json", 2 * 1024 * 1024))
        interpreter = identity.get("interpreter")
        enrolled = interpreter.get("transport") if isinstance(interpreter, dict) else None
        relative = "voynich/runtime/" + ("node.exe" if os.name == "nt" else "node")
        platform = {"win32": "win32", "darwin": "darwin", "linux": "linux"}.get(sys.platform)
        if (not isinstance(enrolled, dict)
                or set(enrolled) != {"runtime", "version", "openssl", "platform",
                                    "architecture", "relative_path", "executable"}
                or enrolled["runtime"] != "node" or enrolled["version"] != _NODE_VERSION
                or enrolled["platform"] != platform or platform is None
                or enrolled["relative_path"] != relative
                or not isinstance(enrolled["architecture"], str)
                or not isinstance(enrolled["openssl"], str)):
            raise ValueError("Frozen public transport is absent from the sealed build identity")
        _reference(enrolled["executable"])
        rows = identity.get("sources")
        if not isinstance(rows, list) or len(rows) > 4096:
            raise ValueError("Frozen public transport source inventory is invalid")
        selected = [row for row in rows if isinstance(row, dict)
                    and row.get("path") == "voynich/public_transport.mjs"]
        if len(selected) != 1 or set(selected[0]) != {"path", "bytes", "sha256", "sha512"}:
            raise ValueError("Frozen public transport source is not uniquely enrolled")
        script = storage.read_regular(root / "voynich" / "public_transport.mjs", 256 * 1024)
        expected_script = {key: selected[0][key] for key in ("bytes", "sha256", "sha512")}
        if _identity(script) != _reference(expected_script):
            raise ValueError("Frozen public transport source differs from its sealed build")
        return root / relative, script, enrolled

    configured = os.environ.get("VOYNICH_NODE_EXECUTABLE")
    if configured:
        candidate = Path(configured)
        if not candidate.is_absolute():
            raise ValueError("VOYNICH_NODE_EXECUTABLE must name an absolute installed runtime")
    else:
        discovered = shutil.which("node")
        if not discovered:
            raise RuntimeError("The enrolled Node 24.24.0 public transport runtime is unavailable")
        candidate = Path(discovered)
    candidate = candidate.resolve(strict=True)
    script_path = Path(__file__).resolve(strict=True).with_name("public_transport.mjs")
    script = storage.read_regular(script_path, 256 * 1024)
    return candidate, script, None


def _copy_runtime(source, destination, expected):
    source = storage.absolute(source)
    with storage.Directory(source.parent) as origin, storage.Directory(destination.parent, private=True) as target:
        incoming = origin.open(source.name, private=False)
        outgoing = None
        try:
            before = storage.identity(os.fstat(incoming))
            if before[2] <= 0 or before[2] > _MAX_RUNTIME:
                raise ValueError("Public transport runtime exceeds its byte bound")
            if expected is not None and before[2] != expected["bytes"]:
                raise ValueError("Public transport runtime length differs from the sealed build")
            outgoing = target.open(destination.name, write=True, create=True, private=True)
            length = 0
            sha256, sha512 = hashlib.sha256(), hashlib.sha512()
            while True:
                chunk = os.read(incoming, 1024 * 1024)
                if not chunk:
                    break
                length += len(chunk)
                if length > before[2]:
                    raise ValueError("Public transport runtime changed during admission")
                sha256.update(chunk)
                sha512.update(chunk)
                view = memoryview(chunk)
                while view:
                    count = os.write(outgoing, view)
                    if count <= 0:
                        raise OSError("Public transport runtime staging did not advance")
                    view = view[count:]
            actual = {"bytes": length, "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}
            if storage.identity(os.fstat(incoming)) != before or length != before[2]:
                raise ValueError("Public transport runtime changed during admission")
            fresh = origin.open(source.name, private=False)
            try:
                if storage.identity(os.fstat(fresh)) != before:
                    raise ValueError("Public transport runtime path changed during admission")
            finally:
                os.close(fresh)
            if expected is not None and actual != expected:
                raise ValueError("Public transport runtime differs from its sealed build")
            os.fsync(outgoing)
            if os.name != "nt":
                os.fchmod(outgoing, 0o500)
            target.check()
        finally:
            os.close(incoming)
            if outgoing is not None:
                os.close(outgoing)


@contextlib.contextmanager
def _runtime():
    source, script, enrolled = _runtime_sources()
    with tempfile.TemporaryDirectory(prefix="voynich-public-") as temporary:
        root = Path(temporary).resolve(strict=True) / "runtime"
        # Explicit private creation supplies the current-user DACL on Windows.
        # Retain the ancestry handles while the admitted process is running.
        with storage.Directory(root, create=True, private=True) as directory:
            directory.write_new("public_transport.mjs", script)
            runtime = root / ("node.exe" if os.name == "nt" else "node")
            _copy_runtime(source, runtime, None if enrolled is None else enrolled["executable"])
            if os.name != "nt":
                os.chmod(root / "public_transport.mjs", 0o400)
            directory.check()
            yield runtime, root / "public_transport.mjs", enrolled
            directory.check()


def _environment():
    environment = {"LANG": "C", "LC_ALL": "C"}
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        kernel.GetWindowsDirectoryW.restype = wintypes.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        length = kernel.GetWindowsDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            raise OSError("The Windows system directory is unavailable")
        environment["SystemRoot"] = buffer.value
        environment["WINDIR"] = buffer.value
        environment["PATH"] = str(Path(buffer.value) / "System32")
    else:
        environment["PATH"] = "/usr/bin:/bin"
    return environment


def _run(runtime, script, request, timeout, maximum):
    process = subprocess.Popen(
        [str(runtime), str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=str(script.parent), env=_environment(),
        shell=False, close_fds=True,
    )
    output, diagnostics, failures = bytearray(), bytearray(), []
    lock = threading.Lock()

    def collect(stream, target, limit):
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                if len(target) + len(chunk) > limit:
                    raise ValueError("Public transport exceeded its output bound")
                target.extend(chunk)
        except BaseException as error:
            with lock:
                failures.append(error)
            with contextlib.suppress(OSError):
                process.kill()

    readers = [
        threading.Thread(target=collect, args=(process.stdout, output, maximum + _MAX_HEADER), daemon=True),
        threading.Thread(target=collect, args=(process.stderr, diagnostics, _MAX_STDERR), daemon=True),
    ]
    try:
        for reader in readers:
            reader.start()
        process.stdin.write(request)
        process.stdin.close()
        try:
            code = process.wait(timeout=timeout + 5)
        except subprocess.TimeoutExpired as error:
            raise TimeoutError("Public corpus acquisition deadline exceeded") from error
        for reader in readers:
            reader.join(timeout=2)
        if any(reader.is_alive() for reader in readers):
            raise RuntimeError("Public corpus transport did not close its bounded streams")
        if failures or code != 0 or diagnostics:
            raise RuntimeError("The public corpus transport rejected the acquisition")
        return bytes(output)
    finally:
        if process.poll() is None:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2)
        for stream in (process.stdin, process.stdout, process.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        for reader in readers:
            if reader.ident is not None:
                reader.join(timeout=2)


def get_public_response(url: str, *, timeout: int, limit: int) -> tuple[bytes, dict]:
    if (not isinstance(url, str) or len(url) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in url)
            or "\\" in url or type(timeout) is not int or not 1 <= timeout <= 120
            or type(limit) is not int or not 0 <= limit <= _MAX_BODY):
        raise ValueError("Invalid bounded public corpus request")
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in _HOSTS or parsed.port is not None
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.netloc != parsed.hostname):
        raise ValueError("Public corpus transport destination is not enrolled")
    request = json.dumps({"url": url, "timeout_ms": timeout * 1000, "max_bytes": limit},
                         ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(request) > _MAX_HEADER:
        raise ValueError("Public corpus request exceeds its framing bound")
    with _runtime() as (runtime, script, enrolled):
        wire = _run(runtime, script, request, timeout, limit)
    line, separator, body = wire.partition(b"\n")
    if not separator or len(line) + 1 > _MAX_HEADER or len(body) > limit:
        raise ValueError("Public corpus response has invalid framing")
    header = _json(line)
    expected = {"schema", "version", "url", "bytes", "etag", "last_modified", "transport"}
    if (not isinstance(header, dict) or set(header) != expected
            or header["schema"] != "ki.voynich.public-response.v1" or header["version"] != 1
            or header["url"] != url or type(header["bytes"]) is not int or header["bytes"] != len(body)):
        raise ValueError("Public corpus response identity changed")
    transport = header["transport"]
    if (not isinstance(transport, dict)
            or set(transport) != {"runtime", "version", "openssl", "platform", "architecture",
                                 "protocol", "group", "resumed"}
            or transport["runtime"] != "node" or transport["version"] != _NODE_VERSION
            or transport["protocol"] != "TLSv1.3" or transport["group"] != _GROUP
            or transport["resumed"] is not False):
        raise ValueError("Public corpus response lacks its required transport identity")
    version = re.match(r"^(\d+)\.(\d+)\.(\d+)", transport["openssl"]) if isinstance(transport["openssl"], str) else None
    if not version or tuple(int(part) for part in version.groups()) < (3, 5, 0):
        raise ValueError("Public corpus response used an unsupported compiled provider")
    if enrolled is not None and any(transport[key] != enrolled[key]
                                   for key in ("runtime", "version", "openssl", "platform", "architecture")):
        raise ValueError("Public corpus transport differs from its sealed runtime identity")
    metadata = {key: header[key] for key in ("etag", "last_modified")}
    if any(value is not None and (not isinstance(value, str) or len(value) > 1024
                                 or any(ord(c) < 32 or ord(c) == 127 for c in value))
           for value in metadata.values()):
        raise ValueError("Public corpus response metadata exceeds its bound")
    return body, metadata
