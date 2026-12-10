"""Public bridge to independently installed Voynich custody.

The application never receives signing keys or selects an authority executable.
Unsigned local data remains local until an exact statement is independently admitted.
"""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import stat
import struct
import subprocess
import sys
import threading
import uuid
from typing import Any, Iterator, Mapping

MAX_STATEMENT = 32 * 1024 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_STAGE_FILES = 1024
MAX_STAGE_BYTES = 128 * 1024 * 1024
MAX_STAGE_MEMBER = 64 * 1024 * 1024
_SESSION_TIMEOUT = 120


class CustodyError(RuntimeError):
    """A custody operation failed without publishing private input or secret values."""


def _reject() -> CustodyError:
    return CustodyError("The independently installed Voynich custodian rejected this operation")


def _hex(value: Any, count: int) -> bool:
    return isinstance(value, str) and len(value) == count and all(c in "0123456789abcdef" for c in value)


def canonical_bytes(value: Any) -> bytes:
    try:
        data = json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise _reject() from None
    if not data or len(data) > MAX_STATEMENT:
        raise _reject()
    return data


def _strict_json(data: bytes, maximum: int = MAX_RESPONSE) -> Any:
    if not data or len(data) > maximum:
        raise _reject()

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise _reject()
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise _reject()

    def floating(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise _reject()
        return number

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant, parse_float=floating)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise _reject() from None


def _absolute(value: os.PathLike[str] | str) -> Path:
    try:
        raw = os.fspath(value)
        if not isinstance(raw, str) or "\0" in raw or any(part == ".." for part in Path(raw).parts):
            raise _reject()
        path = Path(os.path.abspath(raw))
        if os.name == "nt":
            drive, tail = os.path.splitdrive(str(path))
            if len(drive) != 2 or drive[1] != ":" or not drive[0].isalpha() or ":" in tail:
                raise _reject()
            if any(part.endswith((".", " ")) for part in path.parts[1:]):
                raise _reject()
        return path
    except (OSError, ValueError, TypeError):
        raise _reject() from None


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class _PosixSelection:
    def __init__(self, path: Path, trusted: bool):
        self.path = path
        self.trusted = trusted
        self.handles: list[tuple[int, str | None, int | None, os.stat_result]] = []
        self.fd = -1
        try:
            directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.handles.append((directory, None, None, os.fstat(directory)))
            parts = path.parts[1:]
            if not parts:
                raise _reject()
            for index, part in enumerate(parts):
                leaf = index == len(parts) - 1
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                if not leaf:
                    flags |= os.O_DIRECTORY
                descriptor = os.open(part, flags, dir_fd=directory)
                info = os.fstat(descriptor)
                self.handles.append((descriptor, part, directory, info))
                if leaf:
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise _reject()
                    self.fd = descriptor
                elif not stat.S_ISDIR(info.st_mode):
                    raise _reject()
                directory = descriptor
            self.check_current()
        except (OSError, ValueError):
            self.close()
            raise _reject() from None
        except BaseException:
            self.close()
            raise

    def check_current(self) -> None:
        for descriptor, name, parent, admitted in self.handles:
            current = os.fstat(descriptor)
            if name is not None:
                visible = os.stat(name, dir_fd=parent, follow_symlinks=False)
            else:
                visible = os.stat("/", follow_symlinks=False)
            if stat.S_ISDIR(admitted.st_mode):
                expected = (admitted.st_dev, admitted.st_ino, admitted.st_mode)
                if (current.st_dev, current.st_ino, current.st_mode) != expected or (visible.st_dev, visible.st_ino, visible.st_mode) != expected:
                    raise _reject()
            elif _file_identity(current) != _file_identity(admitted) or _file_identity(visible) != _file_identity(admitted):
                raise _reject()
            if self.trusted and (current.st_uid != 0 or current.st_mode & 0o022 or current.st_mode & 0o6000):
                raise _reject()

    def read(self, maximum: int) -> bytes:
        size = os.fstat(self.fd).st_size
        if size < 0 or size > maximum:
            raise _reject()
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            data = os.read(self.fd, min(65536, remaining))
            if not data:
                raise _reject()
            chunks.append(data)
            remaining -= len(data)
        if os.read(self.fd, 1):
            raise _reject()
        self.check_current()
        return b"".join(chunks)

    def close(self) -> None:
        for descriptor, _, _, _ in reversed(self.handles):
            with contextlib.suppress(OSError):
                os.close(descriptor)
        self.handles.clear()


class _WindowsBoundary:
    """OS KnownFolder, retained no-reparse handles, and machine-owner DACL admission."""

    def __init__(self) -> None:
        from ctypes import wintypes as w

        self.w = w
        self.kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        self.security = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
        self.shell = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=0x800)
        self.com = ctypes.WinDLL("ole32.dll", use_last_error=True, winmode=0x800)

        class GUID(ctypes.Structure):
            _fields_ = [("a", w.DWORD), ("b", w.WORD), ("c", w.WORD), ("d", ctypes.c_ubyte * 8)]

        class Info(ctypes.Structure):
            _fields_ = [("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
                        ("modified", w.FILETIME), ("volume", w.DWORD), ("size_hi", w.DWORD), ("size_lo", w.DWORD),
                        ("links", w.DWORD), ("index_hi", w.DWORD), ("index_lo", w.DWORD)]

        self.GUID, self.Info = GUID, Info
        self.kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
        self.kernel.CreateFileW.restype = w.HANDLE
        self.kernel.CloseHandle.argtypes = [w.HANDLE]
        self.kernel.CloseHandle.restype = w.BOOL
        self.kernel.GetFileInformationByHandle.argtypes = [w.HANDLE, ctypes.POINTER(Info)]
        self.kernel.GetFileInformationByHandle.restype = w.BOOL
        self.kernel.ReadFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
        self.kernel.ReadFile.restype = w.BOOL
        self.kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel.LocalFree.restype = ctypes.c_void_p
        self.kernel.GetWindowsDirectoryW.argtypes = [w.LPWSTR, w.UINT]
        self.kernel.GetWindowsDirectoryW.restype = w.UINT
        self.shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), w.DWORD, w.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        self.shell.SHGetKnownFolderPath.restype = ctypes.c_long
        self.com.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        self.com.CoTaskMemFree.restype = None
        self.security.GetSecurityInfo.argtypes = [w.HANDLE, ctypes.c_int, w.DWORD] + [ctypes.POINTER(ctypes.c_void_p)] * 5
        self.security.GetSecurityInfo.restype = w.DWORD
        self.security.GetAce.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        self.security.GetAce.restype = w.BOOL
        self.security.IsValidSid.argtypes = [ctypes.c_void_p]
        self.security.IsValidSid.restype = w.BOOL
        self.security.IsWellKnownSid.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.security.IsWellKnownSid.restype = w.BOOL
        self.security.GetLengthSid.argtypes = [ctypes.c_void_p]
        self.security.GetLengthSid.restype = w.DWORD
        self.security.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.security.EqualSid.restype = w.BOOL
        self.security.LookupAccountNameW.argtypes = [w.LPCWSTR, w.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(w.DWORD),
                                                    w.LPWSTR, ctypes.POINTER(w.DWORD), ctypes.POINTER(ctypes.c_int)]
        self.security.LookupAccountNameW.restype = w.BOOL
        self.installer = ctypes.create_string_buffer(128)
        sid_bytes, domain_bytes, kind = w.DWORD(128), w.DWORD(256), ctypes.c_int()
        domain = ctypes.create_unicode_buffer(256)
        self.has_installer = bool(self.security.LookupAccountNameW(None, "NT SERVICE\\TrustedInstaller",
            self.installer, ctypes.byref(sid_bytes), domain, ctypes.byref(domain_bytes), ctypes.byref(kind)))
        identifier = GUID.from_buffer_copy(uuid.UUID("62ab5d82-fdc1-4dc3-a9dd-070d1d495d97").bytes_le)
        output = ctypes.c_wchar_p()
        if self.shell.SHGetKnownFolderPath(ctypes.byref(identifier), 0, None, ctypes.byref(output)) != 0 or not output.value:
            raise _reject()
        try:
            self.program_data = _absolute(output.value)
        finally:
            self.com.CoTaskMemFree(ctypes.cast(output, ctypes.c_void_p))
        system = ctypes.create_unicode_buffer(32768)
        count = self.kernel.GetWindowsDirectoryW(system, len(system))
        if not count or count >= len(system):
            raise _reject()
        self.system_root = str(_absolute(system.value))

    def info(self, handle: int) -> tuple[int, ...]:
        data = self.Info()
        if not self.kernel.GetFileInformationByHandle(handle, ctypes.byref(data)) or data.attributes & 0x400:
            raise _reject()
        return (data.volume, data.index_hi << 32 | data.index_lo, data.attributes, data.links,
                data.size_hi << 32 | data.size_lo, data.modified.dwHighDateTime << 32 | data.modified.dwLowDateTime,
                data.created.dwHighDateTime << 32 | data.created.dwLowDateTime)

    def open(self, path: Path, read: bool = False) -> int:
        access = 0x20000 | 0x80 | (0x80000000 if read else 0)
        handle = self.kernel.CreateFileW(str(path), access, 7, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value or handle is None:
            raise _reject()
        return handle

    def _admin(self, sid: int) -> bool:
        return bool(sid and self.security.IsValidSid(sid) and
                    (self.security.IsWellKnownSid(sid, 26) or self.security.IsWellKnownSid(sid, 22)))

    def _installer(self, sid: int) -> bool:
        return bool(self.has_installer and sid and self.security.IsValidSid(sid) and
                    self.security.EqualSid(sid, self.installer))

    def acl(self, handle: int, ancestor: bool) -> None:
        owner, acl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        result = self.security.GetSecurityInfo(handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor))
        try:
            if result or not acl.value or not (self._admin(owner.value) or ancestor and self._installer(owner.value)):
                raise _reject()
            count = struct.unpack("<BBHHH", ctypes.string_at(acl.value, 8))[3]
            if count > 256:
                raise _reject()
            for index in range(count):
                pointer = ctypes.c_void_p()
                if not self.security.GetAce(acl, index, ctypes.byref(pointer)) or not pointer.value:
                    raise _reject()
                kind, flags, size = struct.unpack("<BBH", ctypes.string_at(pointer.value, 4))
                if flags & 0x08 or kind == 1:
                    continue
                if kind != 0 or size < 12:
                    raise _reject()
                mask = struct.unpack("<I", ctypes.string_at(pointer.value + 4, 4))[0]
                sid = pointer.value + 8
                if not self.security.IsValidSid(sid) or self.security.GetLengthSid(sid) + 8 > size:
                    raise _reject()
                if self._admin(sid) or ancestor and self._installer(sid):
                    continue
                destructive = 0x10000 | 0x40000 | 0x80000 | 0x40 | 0x40000000 | 0x10000000
                leaf_write = 0x2 | 0x4 | 0x10 | 0x100
                if mask & (destructive | (0 if ancestor else leaf_write)):
                    raise _reject()
        finally:
            if descriptor.value:
                self.kernel.LocalFree(descriptor)

    def select(self, path: Path, trusted: bool) -> "_WindowsSelection":
        return _WindowsSelection(self, path, trusted)


class _WindowsSelection:
    def __init__(self, api: _WindowsBoundary, path: Path, trusted: bool):
        self.api, self.path, self.trusted = api, path, trusted
        self.handles: list[tuple[Path, int, tuple[int, ...], bool]] = []
        try:
            current = Path(path.anchor)
            components = [current]
            for part in path.parts[1:]:
                current = current / part
                components.append(current)
            final_subtree = api.program_data / "KI"
            for index, component in enumerate(components):
                leaf = index == len(components) - 1
                handle = api.open(component, read=leaf)
                identity = api.info(handle)
                self.handles.append((component, handle, identity, leaf))
                if leaf:
                    if identity[2] & 0x10 or identity[3] != 1:
                        raise _reject()
                elif not identity[2] & 0x10:
                    raise _reject()
                if trusted:
                    api.acl(handle, not (component == final_subtree or final_subtree in component.parents))
            self.check_current()
        except BaseException:
            self.close()
            raise

    def check_current(self) -> None:
        for path, handle, admitted, leaf in self.handles:
            current = self.api.info(handle)
            other = self.api.open(path)
            try:
                visible = self.api.info(other)
            finally:
                self.api.kernel.CloseHandle(other)
            if (current != admitted or visible != admitted) if leaf else (current[:3] != admitted[:3] or visible[:3] != admitted[:3]):
                raise _reject()
            if self.trusted:
                subtree = self.api.program_data / "KI"
                self.api.acl(handle, not (path == subtree or subtree in path.parents))

    def read(self, maximum: int) -> bytes:
        _, handle, identity, _ = self.handles[-1]
        remaining = identity[4]
        if remaining > maximum:
            raise _reject()
        chunks: list[bytes] = []
        while remaining:
            block = ctypes.create_string_buffer(min(65536, remaining))
            count = self.api.w.DWORD()
            if not self.api.kernel.ReadFile(handle, block, len(block), ctypes.byref(count), None) or not count.value:
                raise _reject()
            chunks.append(block.raw[:count.value])
            remaining -= count.value
        trailing, count = ctypes.create_string_buffer(1), self.api.w.DWORD()
        if not self.api.kernel.ReadFile(handle, trailing, 1, ctypes.byref(count), None) or count.value:
            raise _reject()
        self.check_current()
        return b"".join(chunks)

    def close(self) -> None:
        for _, handle, _, _ in reversed(self.handles):
            self.api.kernel.CloseHandle(handle)
        self.handles.clear()


def _read_file(path: Path, maximum: int) -> bytes:
    selected = _WindowsBoundary().select(_absolute(path), False) if os.name == "nt" else _PosixSelection(_absolute(path), False)
    try:
        return selected.read(maximum)
    except (OSError, ValueError):
        raise _reject() from None
    finally:
        selected.close()


@contextlib.contextmanager
def _installed_helper() -> Iterator[tuple[Path, dict[str, str]]]:
    selection = None
    try:
        if os.name == "nt":
            windows = _WindowsBoundary()
            executable = windows.program_data / "KI" / "Voynich" / "bin" / "voynich-custodian.exe"
            selection = windows.select(executable, True)
            environment = {"SystemRoot": windows.system_root, "WINDIR": windows.system_root, "LANG": "C", "LC_ALL": "C"}
        elif sys.platform == "darwin":
            executable = Path("/Library/Application Support/KI/Voynich/bin/voynich-custodian")
            selection = _PosixSelection(executable, True)
            environment = {"LANG": "C", "LC_ALL": "C", "PATH": ""}
        elif sys.platform.startswith("linux"):
            executable = Path("/usr/libexec/ki/voynich-custodian")
            selection = _PosixSelection(executable, True)
            environment = {"LANG": "C", "LC_ALL": "C", "PATH": ""}
        else:
            raise _reject()
        selection.check_current()
        yield executable, environment
        selection.check_current()
    except (OSError, ValueError):
        raise _reject() from None
    finally:
        if selection is not None:
            selection.close()


def _spawn(arguments: list[str]) -> subprocess.Popen[bytes]:
    process = None
    try:
        with _installed_helper() as (executable, environment):
            process = subprocess.Popen([str(executable), *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=environment, cwd=str(executable.parent), close_fds=True,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        return process
    except BaseException:
        if process is not None:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                process.wait(timeout=2)
        raise


def _invoke(arguments: list[str], body: bytes | None = None, maximum: int = MAX_RESPONSE) -> Any:
    process = _spawn(arguments)
    try:
        output, _ = process.communicate(input=body, timeout=_SESSION_TIMEOUT)
        if process.returncode != 0:
            raise _reject()
        return _strict_json(output, maximum)
    except (OSError, subprocess.SubprocessError):
        process.kill()
        process.wait()
        raise _reject() from None


class _Lease:
    def __init__(self, arguments: list[str], initial: bytes | None = None):
        self._lock = threading.RLock()
        self._guard_depth = 0
        self._closed = False
        self._retained = False
        self._process = _spawn(arguments)
        self._replies: queue.Queue[Any] = queue.Queue(maxsize=8)
        process, replies = self._process, self._replies

        def read_replies() -> None:
            try:
                assert process.stdout is not None
                while True:
                    line = process.stdout.readline(MAX_RESPONSE + 1)
                    if not line or len(line) > MAX_RESPONSE or not line.endswith(b"\n"):
                        replies.put_nowait(_reject())
                        return
                    replies.put_nowait(_strict_json(line))
            except (OSError, ValueError, queue.Full, CustodyError):
                with contextlib.suppress(queue.Full):
                    replies.put_nowait(_reject())
                with contextlib.suppress(OSError):
                    process.kill()

        threading.Thread(target=read_replies, name="voynich-custody-response", daemon=True).start()
        if initial is not None:
            def write_initial() -> None:
                try:
                    assert process.stdin is not None
                    for offset in range(0, len(initial), 65536):
                        process.stdin.write(initial[offset:offset + 65536])
                    process.stdin.flush()
                except (OSError, ValueError):
                    with contextlib.suppress(queue.Full):
                        replies.put_nowait(_reject())
                    with contextlib.suppress(OSError):
                        process.kill()
            threading.Thread(target=write_initial, name="voynich-custody-request", daemon=True).start()
        try:
            self._summary = self._reply()
        except BaseException:
            self._terminate()
            raise

    def _reply(self) -> dict[str, Any]:
        try:
            reply = self._replies.get(timeout=_SESSION_TIMEOUT)
        except queue.Empty:
            self._terminate()
            raise _reject() from None
        if isinstance(reply, BaseException) or not isinstance(reply, dict):
            self._terminate()
            raise _reject()
        return reply

    def _rpc(self, operation: str) -> None:
        if self._closed or self._process.poll() is not None:
            raise _reject()
        try:
            assert self._process.stdin is not None
            self._process.stdin.write(canonical_bytes({"op": operation}) + b"\n")
            self._process.stdin.flush()
            reply = self._reply()
            if reply != {"ok": True, "op": operation}:
                raise _reject()
        except (OSError, ValueError):
            self._terminate()
            raise _reject() from None
        except CustodyError:
            self._terminate()
            raise

    def check_current(self) -> None:
        with self._lock:
            self._rpc("check")

    @contextlib.contextmanager
    def publication_guard(self) -> Iterator["_Lease"]:
        """Keep the native current-policy shared lock through one bounded local publication."""
        with self._lock:
            if self._retained:
                raise _reject()
            if self._guard_depth == 0:
                self._rpc("guard")
            self._guard_depth += 1
            try:
                yield self
            finally:
                self._guard_depth -= 1
                if self._guard_depth == 0:
                    self._rpc("release")

    def _terminate(self) -> None:
        self._closed = True
        process = getattr(self, "_process", None)
        if process is None:
            return
        with contextlib.suppress(OSError):
            process.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            process.wait(timeout=2)
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            if self._guard_depth:
                raise _reject()
            try:
                self._rpc("close")
            finally:
                self._terminate()

    def __enter__(self) -> "_Lease":
        self.check_current()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self._terminate()


def _statement_request(purpose: str, statement: bytes, attestation: Mapping[str, Any] | None, retained: bool) -> bytes:
    if purpose not in {"research-evidence", "corpus-checkpoint"} or type(statement) is not bytes or type(retained) is not bool:
        raise _reject()
    _strict_json(statement, MAX_STATEMENT)
    header = canonical_bytes({"schema": "ki.voynich.statement-request.v1", "version": 1,
        "purpose": purpose, "bytes": len(statement), "sha256": hashlib.sha256(statement).hexdigest(),
        "sha512": hashlib.sha512(statement).hexdigest(), "attestation": attestation, "retained": retained})
    if len(header) > MAX_RESPONSE:
        raise _reject()
    return struct.pack(">I", len(header)) + header + statement


class VerifiedStatement(_Lease):
    def __init__(self, purpose: str, statement: bytes, attestation: Mapping[str, Any], *, retained: bool = False):
        expected = hashlib.sha512(statement).hexdigest()
        super().__init__(["statement-session", purpose], _statement_request(purpose, statement, attestation, retained))
        summary = self._summary
        if summary != {"schema": "ki.voynich.statement-lease.v1", "version": 1, "purpose": purpose,
                       "statement_sha512": expected, "retained": retained}:
            self._terminate()
            raise _reject()
        self._statement_sha512 = expected
        self._retained = retained

    @property
    def statement_sha512(self) -> str:
        return self._statement_sha512

    @property
    def retained(self) -> bool:
        return self._retained


class BackendLease(_Lease):
    def __init__(self, executable: Path):
        expected = _absolute(executable)
        super().__init__(["backend-session", str(expected)])
        summary = self._summary
        if summary.get("schema") != "ki.voynich.backend-lease.v1" or summary.get("version") != 1 or \
                _absolute(summary.get("executable", "")) != expected or not _hex(summary.get("manifest_sha512"), 128):
            self._terminate()
            raise _reject()
        self._manifest_sha512 = summary["manifest_sha512"]

    @property
    def manifest_sha512(self) -> str:
        return self._manifest_sha512


def sign_statement(purpose: str, statement: bytes) -> dict[str, Any]:
    packet = _invoke(["statement-sign", purpose], _statement_request(purpose, statement, None, False))
    if not isinstance(packet, dict) or set(packet) != {"binding", "signatures"}:
        raise _reject()
    return packet


def verify_statement(purpose: str, statement: bytes, attestation: Mapping[str, Any], *, retained: bool = False) -> VerifiedStatement:
    return VerifiedStatement(purpose, statement, attestation, retained=retained)


def verify_corpus_version(manifest_path: Path, attestation_path: Path, *, expected_sha512: str) -> VerifiedStatement:
    if not _hex(expected_sha512, 128):
        raise _reject()
    statement = _read_file(_absolute(manifest_path), MAX_STATEMENT)
    if hashlib.sha512(statement).hexdigest() != expected_sha512:
        raise _reject()
    value = _strict_json(statement, MAX_STATEMENT)
    if canonical_bytes(value) != statement:
        raise _reject()
    packet = _strict_json(_read_file(_absolute(attestation_path), MAX_RESPONSE))
    if not isinstance(packet, dict):
        raise _reject()
    return verify_statement("corpus-checkpoint", statement, packet)


def preflight_backend(executable: Path) -> BackendLease:
    """Admit only the exact running executable in a current protected native installation."""
    return BackendLease(executable)


def _plan(pin: Mapping[str, str]) -> tuple[Path, bytes, dict[str, str]]:
    if not isinstance(pin, Mapping) or set(pin) != {"plan_path", "sha256", "sha512"} or \
            not _hex(pin.get("sha256"), 64) or not _hex(pin.get("sha512"), 128):
        raise _reject()
    path = _absolute(pin["plan_path"])
    contents = _read_file(path, MAX_RESPONSE)
    if hashlib.sha256(contents).hexdigest() != pin["sha256"] or hashlib.sha512(contents).hexdigest() != pin["sha512"]:
        raise _reject()
    _strict_json(contents)
    return path, contents, {"plan_path": str(path), "sha256": pin["sha256"], "sha512": pin["sha512"]}


def archive_plan_source(plan_pin: Mapping[str, str]) -> Path:
    path, _, pin = _plan(plan_pin)
    response = _invoke(["archive-plan-source", str(path)])
    if not isinstance(response, dict) or response.get("schema") != "ki.voynich.archive-plan-source.v1" or \
            response.get("version") != 1 or response.get("sha256") != pin["sha256"] or response.get("sha512") != pin["sha512"]:
        raise _reject()
    return _absolute(response["source_root"])


def archive_directory(command: str, repository: Path, plan_pin: Mapping[str, str]) -> dict[str, Any]:
    if command not in {"seal", "restore", "migrate", "verify"}:
        raise _reject()
    path, _, _ = _plan(plan_pin)
    response = _invoke(["archive", command, str(_absolute(repository)), str(path)])
    if not isinstance(response, dict):
        raise _reject()
    return response


def execute_archive(command: str, repository: Path, plan: Path) -> dict[str, Any]:
    """Current native policy independently selects the exact plan; caller paths select no keys."""
    selected = _absolute(plan)
    contents = _read_file(selected, MAX_RESPONSE)
    return archive_directory(command, repository, {"plan_path": str(selected),
        "sha256": hashlib.sha256(contents).hexdigest(), "sha512": hashlib.sha512(contents).hexdigest()})


def _portable_member(name: str) -> None:
    if not isinstance(name, str) or not name or not name.isascii() or len(name) > 1024 or name.startswith("/") or \
            any(ord(c) < 32 or c in "\\:" for c in name):
        raise _reject()
    for part in name.split("/"):
        if part in {"", ".", ".."} or part.endswith((".", " ")):
            raise _reject()
        stem = part.split(".", 1)[0].upper()
        if stem in {"CON", "PRN", "AUX", "NUL"} or len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit():
            raise _reject()
    if not name.startswith("corpus/"):
        raise _reject()


def stage_archive_members(plan_pin: Mapping[str, str], members: Mapping[str, bytes]) -> Path:
    path, _, pin = _plan(plan_pin)
    if not isinstance(members, Mapping) or not 1 <= len(members) <= MAX_STAGE_FILES:
        raise _reject()
    members = dict(members)
    rows = []
    total = 0
    spellings: set[str] = set()
    for name in sorted(members):
        _portable_member(name)
        contents = members[name]
        if type(contents) is not bytes or len(contents) > MAX_STAGE_MEMBER or name.lower() in spellings:
            raise _reject()
        spellings.add(name.lower())
        total += len(contents)
        if total > MAX_STAGE_BYTES:
            raise _reject()
        rows.append({"path": name, "bytes": len(contents), "sha256": hashlib.sha256(contents).hexdigest(),
                     "sha512": hashlib.sha512(contents).hexdigest(), "mode": "100644"})
    header = canonical_bytes({"schema": "ki.voynich.archive-stage.v1", "version": 1,
        "plan_sha256": pin["sha256"], "plan_sha512": pin["sha512"], "files": rows})
    if len(header) > 2 * 1024 * 1024:
        raise _reject()
    process = _spawn(["archive-stage", str(path)])
    errors: queue.Queue[BaseException] = queue.Queue(maxsize=1)

    def writer() -> None:
        try:
            assert process.stdin is not None
            process.stdin.write(struct.pack(">I", len(header)))
            process.stdin.write(header)
            for row in rows:
                data = members[row["path"]]
                for offset in range(0, len(data), 65536):
                    process.stdin.write(data[offset:offset + 65536])
            process.stdin.close()
        except (OSError, ValueError) as exc:
            with contextlib.suppress(queue.Full):
                errors.put_nowait(exc)
            with contextlib.suppress(OSError):
                process.kill()

    worker = threading.Thread(target=writer, name="voynich-private-archive-input", daemon=True)
    worker.start()
    try:
        assert process.stdout is not None
        result: queue.Queue[Any] = queue.Queue(maxsize=1)
        def reader() -> None:
            try:
                data = process.stdout.read(MAX_RESPONSE + 1)
                result.put_nowait(_strict_json(data))
            except (OSError, ValueError, CustodyError) as exc:
                with contextlib.suppress(queue.Full):
                    result.put_nowait(exc)
        threading.Thread(target=reader, name="voynich-private-archive-response", daemon=True).start()
        response = result.get(timeout=_SESSION_TIMEOUT)
        process.wait(timeout=_SESSION_TIMEOUT)
        worker.join(timeout=1)
        if process.returncode != 0 or isinstance(response, BaseException) or not errors.empty() or not isinstance(response, dict) or \
                response.get("schema") != "ki.voynich.archive-stage.v1" or response.get("version") != 1:
            raise _reject()
        return _absolute(response["source_root"])
    except (queue.Empty, OSError, subprocess.SubprocessError):
        raise _reject() from None
    finally:
        if process.poll() is None:
            process.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            process.wait(timeout=2)


def discard_archive_stage(plan_pin: Mapping[str, str], expected_version_sha512: str) -> None:
    if not _hex(expected_version_sha512, 128):
        raise _reject()
    path, _, _ = _plan(plan_pin)
    if _invoke(["archive-stage-discard", str(path), expected_version_sha512]) != {"discarded": True}:
        raise _reject()


def read_restored_archive_members(repository: Path, plan_pin: Mapping[str, str]) -> dict[str, bytes]:
    """Explicit owner-authorized restore into bounded process memory; no local plaintext publication."""
    path, _, pin = _plan(plan_pin)
    process = _spawn(["archive-stage-read", str(_absolute(repository)), str(path)])
    assert process.stdin is not None
    process.stdin.close()
    result: queue.Queue[Any] = queue.Queue(maxsize=1)

    def reader() -> None:
        try:
            assert process.stdout is not None

            def exact(length: int) -> bytes:
                chunks: list[bytes] = []
                remaining = length
                while remaining:
                    data = process.stdout.read(min(65536, remaining))
                    if not data:
                        raise _reject()
                    chunks.append(data)
                    remaining -= len(data)
                return b"".join(chunks)

            length = struct.unpack(">I", exact(4))[0]
            if not 0 < length <= 2 * 1024 * 1024:
                raise _reject()
            encoded = exact(length)
            header = _strict_json(encoded, 2 * 1024 * 1024)
            if not isinstance(header, dict) or set(header) != {"schema", "version", "plan_sha256", "plan_sha512", "files"} or \
                    header["schema"] != "ki.voynich.archive-stage.v1" or header["version"] != 1 or \
                    header["plan_sha256"] != pin["sha256"] or header["plan_sha512"] != pin["sha512"] or canonical_bytes(header) != encoded:
                raise _reject()
            files = header["files"]
            if not isinstance(files, list) or not 1 <= len(files) <= MAX_STAGE_FILES:
                raise _reject()
            total = 0
            previous = ""
            folded: set[str] = set()
            for row in files:
                if not isinstance(row, dict) or set(row) != {"path", "bytes", "sha256", "sha512", "mode"}:
                    raise _reject()
                _portable_member(row["path"])
                if row["path"] <= previous or row["path"].lower() in folded or row["mode"] != "100644" or \
                        type(row["bytes"]) is not int or not 0 <= row["bytes"] <= MAX_STAGE_MEMBER or \
                        not _hex(row["sha256"], 64) or not _hex(row["sha512"], 128):
                    raise _reject()
                total += row["bytes"]
                if total > MAX_STAGE_BYTES:
                    raise _reject()
                previous = row["path"]
                folded.add(previous.lower())
            members: dict[str, bytes] = {}
            for row in files:
                contents = exact(row["bytes"])
                if hashlib.sha256(contents).hexdigest() != row["sha256"] or hashlib.sha512(contents).hexdigest() != row["sha512"]:
                    raise _reject()
                members[row["path"]] = contents
            if "corpus/manifest.json" not in members or process.stdout.read(1):
                raise _reject()
            process.wait(timeout=_SESSION_TIMEOUT)
            if process.returncode != 0:
                raise _reject()
            result.put_nowait(members)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, CustodyError) as exc:
            with contextlib.suppress(queue.Full):
                result.put_nowait(exc)
            with contextlib.suppress(OSError):
                process.kill()

    threading.Thread(target=reader, name="voynich-private-archive-restore", daemon=True).start()
    try:
        members = result.get(timeout=_SESSION_TIMEOUT)
        if isinstance(members, BaseException) or not isinstance(members, dict):
            raise _reject()
        return members
    except queue.Empty:
        raise _reject() from None
    finally:
        if process.poll() is None:
            process.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            process.wait(timeout=2)
        if process.stdout is not None:
            process.stdout.close()
