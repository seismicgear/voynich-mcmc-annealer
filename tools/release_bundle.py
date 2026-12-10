#!/usr/bin/env python3
"""Stage exact release bytes and consume independently installed custody.

Preparation creates unsigned candidates. Signing and installation remain explicit
owner operations outside the compiler. No command generates keys or chooses roots.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import sys
import tomllib
import uuid
import zipfile
from typing import Any, Iterator, Mapping

ROOT = Path(os.path.abspath(Path(__file__).parent.parent))
sys.path.insert(0, str(ROOT))
from voynich import custody

FILE_LIMIT = 8 * 1024 * 1024 * 1024
BUNDLE_LIMIT = 64 * 1024 * 1024 * 1024
MEMBER_LIMIT = 16384
CONTROL_LIMIT = 16 * 1024 * 1024
IDENTITY_LIMIT = 32 * 1024 * 1024
CHUNK = 65536
BLOCKED = {".git", "__pycache__", "node_modules", ".venv", "venv", ".run-history", ".memory",
           "results", "datasets", "private-datasets", "private", "secrets", "keys", "tests", "test", "fixtures",
           "target", "dist", ".ruff_cache", ".pytest_cache", ".mypy_cache"}
ROOT_SOURCES = {"pyproject.toml", "requirements.txt", "requirements.lock", "build-requirements.lock",
                "voynich_workbench.spec", "desktop.py", "LICENSE.md", "DATA-NOTICES.md", "README.md",
                "data/corpus-manifest.json"}
CRITICAL = ("native/custody/Cargo.lock", "native/custody/rust-toolchain.toml",
            "requirements.lock", "electron/package-lock.json", "data/corpus-manifest.json")
SMOKE_SCHEMA = "ki.voynich.release-smoke.v1"
SMOKE_CHECKS = {"backend-loopback", "desktop-shell"}


class ReleaseError(RuntimeError):
    pass


def reject(message: str) -> ReleaseError:
    return ReleaseError(message)


def hex_string(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(c in "0123456789abcdef" for c in value)


def relative(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 1024 or value.startswith("/") or \
            any(ord(c) < 32 or c in "\\:<>\"|?*" for c in value):
        raise reject("Release member path is not a normalized portable relative path")
    for part in value.split("/"):
        if len(part) > 255 or part in {"", ".", ".."} or part.endswith((".", " ")) or part.lower() in BLOCKED:
            raise reject("Release member path selects an excluded location")
        stem = part.split(".", 1)[0].upper()
        if stem in {"CON", "PRN", "AUX", "NUL"} or len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit():
            raise reject("Release member path selects a reserved device name")
    return value


def source_allowed(name: str) -> bool:
    relative(name)
    path = Path(name)
    if name == "voynich/build_identity.json":
        return False
    if name in ROOT_SOURCES or name in {"voynich/corpus-manifest.json", "voynich/public_transport.mjs", "voynich/node-LICENSE.txt"}:
        return True
    if name.startswith("voynich/") and path.suffix == ".py":
        return True
    if name.startswith(("voynich/webapp/templates/", "voynich/webapp/static/")):
        return True
    if name in {"native/custody/Cargo.toml", "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml"}:
        return True
    if name.startswith("native/custody/src/") and path.suffix == ".rs":
        return True
    if name.startswith(("electron/assets/", "electron/build/")):
        return True
    if path.parent.as_posix() == "electron" and path.suffix in {".js", ".cjs", ".mjs", ".json", ".ps1"}:
        return True
    if name.startswith("tools/") and path.suffix in {".py", ".ps1", ".sh", ".js", ".mjs", ".cjs"}:
        return True
    return name in {".github/workflows/ci.yml", ".github/workflows/release.yml"}


def encoded(value: Any) -> bytes:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(data) > CONTROL_LIMIT:
        raise reject("Release control record exceeds its byte bound")
    return data


def read_json(path: Path) -> tuple[bytes, Any]:
    data = custody._read_file(path, CONTROL_LIMIT)
    return data, custody._strict_json(data, CONTROL_LIMIT)


def target() -> tuple[str, str]:
    system = {"linux": "linux", "darwin": "macos", "win32": "windows"}.get(sys.platform)
    architecture = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(platform.machine().lower())
    if not system or not architecture:
        raise reject("Release staging requires a supported native platform and architecture")
    return system, architecture


class Directory:
    """Retain each existing directory component and reject links/reparse points."""

    def __init__(self, path: Path):
        self.path = custody._absolute(path)
        self.handles: list[tuple[Path, Any, Any]] = []
        self.windows = custody._WindowsBoundary() if os.name == "nt" else None
        try:
            if self.windows is not None:
                current = Path(self.path.anchor)
                parts = [current]
                for name in self.path.parts[1:]:
                    current /= name
                    parts.append(current)
                for current in parts:
                    handle = self.windows.open(current)
                    identity = self.windows.info(handle)
                    self.handles.append((current, handle, identity))
                    if not identity[2] & 0x10:
                        raise reject("Release parent is not a directory")
                self.fd = None
            else:
                descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                current = Path("/")
                self.handles.append((current, descriptor, os.fstat(descriptor)))
                for name in self.path.parts[1:]:
                    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
                    current /= name
                    self.handles.append((current, descriptor, os.fstat(descriptor)))
                self.fd = descriptor
            self.check_current()
        except BaseException:
            self.close()
            raise

    def check_current(self) -> None:
        if self.windows is not None:
            for path, handle, admitted in self.handles:
                current = self.windows.info(handle)
                other = self.windows.open(path)
                try:
                    visible = self.windows.info(other)
                finally:
                    self.windows.kernel.CloseHandle(other)
                if current[:3] != admitted[:3] or visible[:3] != admitted[:3]:
                    raise reject("Release parent changed during staging")
        else:
            for path, handle, admitted in self.handles:
                current, visible = os.fstat(handle), os.stat(path, follow_symlinks=False)
                expected = (admitted.st_dev, admitted.st_ino, admitted.st_mode)
                if (current.st_dev, current.st_ino, current.st_mode) != expected or (visible.st_dev, visible.st_ino, visible.st_mode) != expected:
                    raise reject("Release parent changed during staging")

    def create_directory(self, name: str) -> None:
        if not name or name in {".", ".."} or len(name) > 255 or any(ord(c) < 32 or c in "/\\:<>\"|?*" for c in name):
            raise reject("Directory creation requires one portable component")
        self.check_current()
        if self.fd is not None:
            os.mkdir(name, 0o700, dir_fd=self.fd)
        else:
            os.mkdir(self.path / name, 0o700)
        self.check_current()

    def create_file(self, name: str) -> int:
        if "/" in name or relative(name) != name:
            raise reject("File creation requires one portable component")
        self.check_current()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(name if self.fd is not None else str(self.path / name), flags, 0o600, dir_fd=self.fd)
        if not stat.S_ISREG(os.fstat(descriptor).st_mode) or os.fstat(descriptor).st_nlink != 1:
            os.close(descriptor)
            raise reject("New release output is not one regular file")
        return descriptor

    def sync(self) -> None:
        self.check_current()
        if self.fd is not None:
            os.fsync(self.fd)

    def close(self) -> None:
        for _, handle, _ in reversed(self.handles):
            if self.windows is not None:
                self.windows.kernel.CloseHandle(handle)
            else:
                with contextlib.suppress(OSError):
                    os.close(handle)
        self.handles.clear()

    def __enter__(self) -> "Directory":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


@contextlib.contextmanager
def input_file(path: Path) -> Iterator[Any]:
    selection = custody._WindowsBoundary().select(custody._absolute(path), False) if os.name == "nt" else custody._PosixSelection(custody._absolute(path), False)
    try:
        yield selection
        selection.check_current()
    finally:
        selection.close()


def chunks(selection: Any) -> Iterator[bytes]:
    if os.name == "nt":
        _, handle, identity, _ = selection.handles[-1]
        size = identity[4]
    else:
        size = os.fstat(selection.fd).st_size
    if not 0 <= size <= FILE_LIMIT:
        raise reject("Release file exceeds its byte bound")
    remaining = size
    while remaining:
        if os.name == "nt":
            data = ctypes.create_string_buffer(min(CHUNK, remaining))
            count = selection.api.w.DWORD()
            if not selection.api.kernel.ReadFile(handle, data, len(data), ctypes.byref(count), None) or not count.value:
                raise reject("Release input ended before its retained length")
            block = data.raw[:count.value]
        else:
            block = os.read(selection.fd, min(CHUNK, remaining))
            if not block:
                raise reject("Release input ended before its retained length")
        remaining -= len(block)
        yield block
    if os.name == "nt":
        data, count = ctypes.create_string_buffer(1), selection.api.w.DWORD()
        if not selection.api.kernel.ReadFile(handle, data, 1, ctypes.byref(count), None) or count.value:
            raise reject("Release input grew during capture")
    elif os.read(selection.fd, 1):
        raise reject("Release input grew during capture")
    selection.check_current()


def append_bytes(descriptor: int, data: bytes) -> None:
    remaining = memoryview(data)
    while remaining:
        count = os.write(descriptor, remaining)
        if count <= 0:
            raise reject("Release write made no progress")
        remaining = remaining[count:]


class Bundle:
    def __init__(self, path: Path, *, create: bool = True):
        self.path = custody._absolute(path)
        self.records: dict[str, dict[str, Any]] = {}
        self.total = 0
        self.spellings: set[str] = set()
        if create:
            with Directory(self.path.parent) as parent:
                parent.create_directory(self.path.name)
        self.root = Directory(self.path)

    def directory(self, name: str) -> None:
        parts = relative(name).split("/")
        current = self.path
        for part in parts:
            with Directory(current) as parent:
                child = current / part
                try:
                    info = os.lstat(child)
                except FileNotFoundError:
                    parent.create_directory(part)
                else:
                    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                        raise reject("Release output directory is a link or special object")
            current = child

    def _admit(self, name: str, record: dict[str, Any]) -> None:
        relative(name)
        if len(self.records) >= MEMBER_LIMIT or name.lower() in self.spellings:
            raise reject("Release output has a duplicate name or exceeds its file bound")
        self.total += record["bytes"]
        if self.total > BUNDLE_LIMIT:
            raise reject("Release output exceeds its aggregate byte bound")
        self.spellings.add(name.lower())
        self.records[name] = record

    def write(self, name: str, contents: bytes, *, executable: bool = False, maximum: int = CONTROL_LIMIT) -> dict[str, Any]:
        relative(name)
        if len(contents) > maximum:
            raise reject("Generated release metadata exceeds its bound")
        parent, _, leaf = name.rpartition("/")
        if parent:
            self.directory(parent)
        with Directory(self.path / parent) as directory:
            descriptor = directory.create_file(leaf)
            try:
                append_bytes(descriptor, contents)
                if os.name != "nt":
                    os.fchmod(descriptor, 0o755 if executable else 0o644)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            directory.sync()
        record = {"path": name, "bytes": len(contents), "sha256": hashlib.sha256(contents).hexdigest(), "sha512": hashlib.sha512(contents).hexdigest()}
        self._admit(name, record)
        return record

    def copy(self, source: Path, name: str, expected: Mapping[str, Any] | None = None, *, executable: bool | None = None) -> dict[str, Any]:
        relative(name)
        if name.lower() in self.spellings:
            raise reject("Release output members cannot overwrite one another")
        parent, _, leaf = name.rpartition("/")
        if parent:
            self.directory(parent)
        sha256, sha512, length = hashlib.sha256(), hashlib.sha512(), 0
        with input_file(source) as selected, Directory(self.path / parent) as directory:
            if executable is None:
                executable = bool(os.fstat(selected.fd).st_mode & 0o111) if os.name != "nt" else name.lower().endswith(".exe")
            descriptor = directory.create_file(leaf)
            try:
                for block in chunks(selected):
                    length += len(block)
                    if length > FILE_LIMIT or self.total + length > BUNDLE_LIMIT:
                        raise reject("Release copy exceeds its byte bound")
                    sha256.update(block)
                    sha512.update(block)
                    append_bytes(descriptor, block)
                if os.name != "nt":
                    os.fchmod(descriptor, 0o755 if executable else 0o644)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            directory.sync()
        record = {"path": name, "bytes": length, "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}
        if expected is not None and any(record[key] != expected.get(key) for key in ("bytes", "sha256", "sha512")):
            raise reject("Release copy differs from its independently retained source record")
        self._admit(name, record)
        return record

    def recheck(self) -> None:
        self.root.check_current()
        for name, expected in self.records.items():
            sha256, sha512, length = hashlib.sha256(), hashlib.sha512(), 0
            with input_file(self.path / name) as selected:
                for block in chunks(selected):
                    length += len(block)
                    sha256.update(block)
                    sha512.update(block)
            if (length, sha256.hexdigest(), sha512.hexdigest()) != (expected["bytes"], expected["sha256"], expected["sha512"]):
                raise reject("Staged release changed before publication")
        self.root.check_current()

    def close(self) -> None:
        self.root.close()


def identity(source_revision: str, identity_path: Path | None = None) -> tuple[bytes, dict[str, Any]]:
    if not hex_string(source_revision, 40):
        raise reject("The source revision must be the complete lowercase commit identity")
    data = custody._read_file(identity_path or ROOT / "voynich/build_identity.json", IDENTITY_LIMIT)
    value = custody._strict_json(data, IDENTITY_LIMIT)
    if not isinstance(value, dict) or value.get("schema") != "ki.voynich.build-identity.v1" or value.get("version") != 1 or \
            value.get("state") != "CANDIDATE_UNATTESTED" or value.get("source_revision") != source_revision:
        raise reject("Run the existing build-identity producer for this exact source revision before packaging")
    sources, locks = value.get("sources"), value.get("locks")
    if not isinstance(sources, list) or not sources or len(sources) > 4096 or not isinstance(locks, list) or not locks:
        raise reject("The build identity has no bounded complete source and lock inventory")
    previous = ""
    for record in sources:
        if not isinstance(record, dict) or set(record) != {"path", "bytes", "sha256", "sha512"} or \
                not source_allowed(record["path"]) or record["path"] <= previous or type(record["bytes"]) is not int or \
                not 0 <= record["bytes"] <= FILE_LIMIT or not hex_string(record["sha256"], 64) or not hex_string(record["sha512"], 128):
            raise reject("The build identity contains an invalid or excluded source record")
        previous = record["path"]
    source_bytes = encoded(sources)
    total = sum(record["bytes"] for record in sources)
    if value.get("source_tree") != {"bytes": total, "file_count": len(sources),
                                   "sha256": hashlib.sha256(source_bytes).hexdigest(), "sha512": hashlib.sha512(source_bytes).hexdigest()}:
        raise reject("The build identity source-tree commitment is incomplete")
    selected = {record["path"]: record for record in sources}
    seen: set[str] = set()
    for record in locks:
        if not isinstance(record, dict) or record.get("path") not in selected or record != selected[record["path"]] or record["path"] in seen:
            raise reject("A resolved dependency lock differs from the complete source identity")
        seen.add(record["path"])
    if not set(CRITICAL).issubset(selected) or not {"requirements.lock", "build-requirements.lock", "electron/package-lock.json", "native/custody/Cargo.lock"}.issubset(seen):
        raise reject("The source identity omits a required resolved dependency or corpus record")
    return data, value



def selected_source_paths() -> set[str]:
    selected: set[str] = set()

    def admit(path: Path) -> None:
        name = path.relative_to(ROOT).as_posix()
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise reject("Source selection contains a link or reparse point")
        if not stat.S_ISREG(info.st_mode):
            raise reject("Selected source is not a regular file")
        if source_allowed(name):
            selected.add(name)
        if len(selected) > 4096:
            raise reject("Source selection exceeds its file bound")

    def visit(directory: Path, depth: int = 0) -> None:
        if depth > 48:
            raise reject("Source directory nesting exceeds its bound")
        with Directory(directory):
            for entry in sorted(os.scandir(directory), key=lambda item: item.name):
                if entry.name.lower() in BLOCKED:
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise reject("Source directory contains a link or reparse point")
                if stat.S_ISDIR(info.st_mode):
                    visit(Path(entry.path), depth + 1)
                elif stat.S_ISREG(info.st_mode):
                    admit(Path(entry.path))
                else:
                    raise reject("Source directory contains a special file")

    explicit = ROOT_SOURCES | {"voynich/corpus-manifest.json", "native/custody/Cargo.toml",
        "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"}
    for name in sorted(explicit):
        if os.path.lexists(ROOT / name):
            admit(ROOT / name)
    for name in ("voynich", "native/custody/src", "tools", "electron/assets", "electron/build"):
        if os.path.lexists(ROOT / name):
            visit(ROOT / name)
    with Directory(ROOT / "electron"):
        for entry in os.scandir(ROOT / "electron"):
            if entry.is_file(follow_symlinks=False) and Path(entry.name).suffix in {".js", ".cjs", ".mjs", ".json", ".ps1"}:
                admit(Path(entry.path))
    return selected

def copy_sources(bundle: Bundle, source_revision: str, identity_path: Path | None = None) -> tuple[dict[str, Any], list[str]]:
    identity_bytes, build = identity(source_revision, identity_path)
    selected = {record["path"]: record for record in build["sources"]}
    if selected_source_paths() != set(selected):
        raise reject("Current source selection differs from the retained build identity")
    source_files: list[str] = []
    for record in build["sources"]:
        destination = "research-source/" + record["path"]
        bundle.copy(ROOT / record["path"], destination, record)
        source_files.append(destination)
    bundle.write("research-source/voynich/build_identity.json", identity_bytes, maximum=IDENTITY_LIMIT)
    source_files.append("research-source/voynich/build_identity.json")
    for name in CRITICAL:
        bundle.copy(ROOT / name, name, selected[name])
        source_files.append(name)
    for name in ("LICENSE.md", "DATA-NOTICES.md"):
        if name not in selected:
            raise reject("The source identity omits required publication notices")
        bundle.copy(ROOT / name, name, selected[name])
        source_files.append(name)
    channel = tomllib.loads(custody._read_file(ROOT / "native/custody/rust-toolchain.toml", 65536).decode("utf-8"))["toolchain"]["channel"]
    if not isinstance(channel, str):
        raise reject("The native toolchain pin is missing")
    if selected_source_paths() != set(selected):
        raise reject("Source selection changed while the release was staged")
    build["_rust_channel"] = channel
    return build, sorted(source_files)


def allowed_output(path: Path, kind: str) -> Path:
    path = custody._absolute(path)
    if kind == "backend" and path != ROOT / "dist/backend":
        raise reject("The inner backend output must be dist/backend")
    if kind == "installers" and (path.parent != ROOT / "release" or not path.name.startswith("candidate-")):
        raise reject("Installer candidates belong under release/candidate-PLATFORM")
    if kind == "publish" and not (path.parent in {ROOT / "out", ROOT / "release"}):
        raise reject("Final publication output must be a new child of out/ or release/")
    if not os.path.lexists(path.parent):
        if path.parent.parent != ROOT or path.parent.name not in {"dist", "out", "release"}:
            raise reject("The selected output parent is absent")
        with Directory(ROOT) as parent:
            parent.create_directory(path.parent.name)
    with Directory(path.parent):
        if os.path.lexists(path):
            raise reject("Release outputs are immutable; select a new absent output directory")
    return path


def output_input(path: Path) -> Path:
    path = custody._absolute(path)
    roots = (ROOT / "out", ROOT / "dist", ROOT / "release", ROOT / "evidence", ROOT / "artifacts", ROOT / "electron/dist-electron")
    if not any(path.is_relative_to(root) and path != root for root in roots):
        raise reject("Smoke evidence must be an explicitly selected build output file")
    return path


def copy_smoke(bundle: Bundle, paths: list[str], source_revision: str, system: str, architecture: str) -> list[str]:
    if len(paths) > 1024:
        raise reject("Smoke evidence selection exceeds its bound")
    names: list[str] = []
    observations: list[dict[str, Any]] = []
    for index, supplied in enumerate(paths):
        source = output_input(Path(supplied))
        name = "evidence/smoke/" + f"{index:04d}-" + source.name
        record = bundle.copy(source, name, executable=False)
        if record["bytes"] > CONTROL_LIMIT:
            raise reject("Raw smoke evidence exceeds its byte bound")
        observation: dict[str, Any] = {"path": name, "original_name": source.name, "bytes": record["bytes"],
            "sha256": record["sha256"], "sha512": record["sha512"], "recognized_status": None}
        if source.suffix.lower() == ".json":
            _, raw = read_json(bundle.path / name)
            if isinstance(raw, dict) and raw.get("schema") == SMOKE_SCHEMA:
                if raw.get("version") != 1 or raw.get("check") not in SMOKE_CHECKS or \
                        raw.get("status") not in {"PASSED", "FAILED", "UNRUN", "CANCELLED"} or \
                        raw.get("source_revision") != source_revision or raw.get("platform") != system or raw.get("architecture") != architecture:
                    raise reject("Smoke observation belongs to another source, target or unsupported check")
                if raw["status"] == "PASSED" and (type(raw.get("exit_code")) is not int or raw["exit_code"] != 0 or
                                                     not hex_string(raw.get("backend_manifest_sha512"), 128)):
                    raise reject("A successful smoke observation requires its actual zero exit and backend identity")
                observation["recognized_status"] = raw["status"]
                observation["check"] = raw["check"]
        observations.append(observation)
        names.append(name)
    if not observations:
        name = "evidence/smoke/unrun.json"
        bundle.write(name, encoded({"schema": SMOKE_SCHEMA, "version": 1, "check": "backend-loopback",
            "status": "UNRUN", "source_revision": source_revision, "platform": system, "architecture": architecture,
            "exit_code": None, "backend_manifest_sha512": None}))
        names.append(name)
    bundle.write("evidence/smoke/index.json", encoded({"schema": "ki.voynich.smoke-inventory.v1", "version": 1,
        "supplied": observations, "mathematical_authority": False, "qualification_promoted": False}))
    names.append("evidence/smoke/index.json")
    return names


def plan(bundle: Bundle, build: Mapping[str, Any], source_files: list[str], smoke: list[str],
         entrypoints: list[dict[str, str]], installers: list[str], system: str, architecture: str) -> None:
    bundle.directory("release")
    value = {"schema": "ki.voynich.release-plan.v1", "version": 1, "source_revision": build["source_revision"],
        "platform": system, "architecture": architecture, "rust_toolchain": build["_rust_channel"],
        "native_cargo_lock": CRITICAL[0], "native_rust_toolchain": CRITICAL[1], "python_lock": CRITICAL[2],
        "electron_lock": CRITICAL[3], "corpus_manifest": CRITICAL[4], "notices": ["LICENSE.md", "DATA-NOTICES.md"],
        "smoke_evidence": smoke, "source_identity_files": sorted(source_files), "asset_roots": ["research-source"],
        "installers": installers, "entrypoints": entrypoints}
    if (bundle.path / "admitted-backend").is_dir():
        value["asset_roots"].append("admitted-backend")
    bundle.write("release/plan.json", encoded(value))


def build_candidate(bundle: Path) -> dict[str, Any]:
    result = custody._invoke(["release-build", str(bundle), str(bundle / "release/plan.json"), str(bundle / "release/candidate.json")])
    if not isinstance(result, dict) or custody._absolute(result.get("candidate", "")) != bundle / "release/candidate.json":
        raise reject("The installed verifier did not return the selected candidate")
    return result


class NativeRelease(custody._Lease):
    def __init__(self, path: Path):
        self.bundle = custody._absolute(path)
        super().__init__(["release-session", str(self.bundle)])
        value = self._summary
        if value.get("schema") != "ki.voynich.release-verify.v1" or value.get("version") != 1 or value.get("retained") is not False or \
                custody._absolute(value.get("bundle", "")) != self.bundle or not hex_string(value.get("manifest_sha512"), 128):
            self.close()
            raise reject("The selected bundle is not a current independently authenticated release")
        self.receipt = value
        self.packet_bytes = custody._read_file(self.bundle / "release/PQC_RELEASE.json", CONTROL_LIMIT)
        if hashlib.sha256(self.packet_bytes).hexdigest() != value.get("packet_sha256") or \
                hashlib.sha512(self.packet_bytes).hexdigest() != value.get("packet_sha512"):
            self.close()
            raise reject("Release packet changed after native admission")
        packet = custody._strict_json(self.packet_bytes, CONTROL_LIMIT)
        self.manifest_bytes = packet["manifest_json"].encode("utf-8")
        if hashlib.sha256(self.manifest_bytes).hexdigest() != value.get("manifest_sha256") or \
                hashlib.sha512(self.manifest_bytes).hexdigest() != value["manifest_sha512"]:
            self.close()
            raise reject("Release manifest changed after native admission")
        self.manifest = custody._strict_json(self.manifest_bytes, CONTROL_LIMIT)
        if self.manifest.get("files") != value.get("files") or self.manifest.get("directories") != value.get("directories"):
            self.close()
            raise reject("The native receipt and complete release inventory disagree")

    def copy_into(self, destination: Bundle, prefix: str = "") -> None:
        prefix = relative(prefix) + "/" if prefix else ""
        for directory in self.manifest["directories"]:
            destination.directory(prefix + relative(directory))
        for record in self.manifest["files"]:
            destination.copy(self.bundle / relative(record["path"]), prefix + record["path"], record,
                executable=record["mode"] == "100755")
        destination.write(prefix + "release/PQC_RELEASE.json", self.packet_bytes)
        self.check_current()


def prepare_backend(arguments: argparse.Namespace) -> dict[str, Any]:
    system, architecture = target()
    expected_name = "VoynichWorkbench.exe" if system == "windows" else "VoynichWorkbench"
    executable = custody._absolute(arguments.exe)
    if executable != ROOT / "dist" / expected_name:
        raise reject("The inner release must select the original finished PyInstaller backend")
    output = allowed_output(Path(arguments.output), "backend")
    bundle = Bundle(output)
    try:
        build, sources = copy_sources(bundle, arguments.source_revision)
        bundle.copy(executable, expected_name, executable=True)
        smoke = copy_smoke(bundle, arguments.smoke_evidence, arguments.source_revision, system, architecture)
        plan(bundle, build, sources, smoke, [{"path": expected_name, "role": "backend",
            "argument_profile": "voynich-loopback-backend-v1"}], [], system, architecture)
        bundle.recheck()
    finally:
        bundle.close()
    result = {"bundle": str(output), "plan": str(output / "release/plan.json"), "state": "UNSIGNED_CANDIDATE"}
    if arguments.build_candidate:
        result.update(build_candidate(output))
    return result


def prepare_installers(arguments: argparse.Namespace) -> dict[str, Any]:
    system, architecture = target()
    directory = custody._absolute(arguments.input)
    if directory not in {ROOT / "out", ROOT / "electron/dist-electron"}:
        raise reject("Final installers must be selected from the existing installer output folders")
    output = allowed_output(Path(arguments.output), "installers")
    bundle = Bundle(output)
    try:
        # The independently admitted inner package is finite before the outer statement exists.
        with NativeRelease(custody._absolute(arguments.backend_bundle)) as backend:
            build, sources = copy_sources(bundle, arguments.source_revision,
                backend.bundle / "research-source/voynich/build_identity.json")
            inner_plan = backend.manifest["plan"]
            if inner_plan["source_revision"] != arguments.source_revision or inner_plan["platform"] != system or inner_plan["architecture"] != architecture:
                raise reject("The admitted backend belongs to another source or target")
            backend.copy_into(bundle, "admitted-backend")
            sources.append("admitted-backend/release/PQC_RELEASE.json")
        installers: list[str] = []
        with Directory(directory):
            for entry in sorted(os.scandir(directory), key=lambda item: item.name):
                if entry.is_dir(follow_symlinks=False):
                    continue
                if entry.name.startswith("."):
                    raise reject("Installer selection contains a hidden unclassified file")
                if not entry.name.startswith(("VoynichWorkbench", "Voynich Workbench")):
                    continue
                if not entry.name.lower().endswith((".tar.gz", ".dmg", ".appimage", ".exe", ".zip", ".blockmap", ".yml", ".yaml")):
                    raise reject("Installer output contains an unsupported artifact extension")
                name = "installers/" + relative(entry.name)
                bundle.copy(Path(entry.path), name, executable=entry.name.lower().endswith((".appimage", ".exe")))
                installers.append(name)
        if not installers or len(installers) > 64:
            raise reject("The final installer selection is empty or exceeds its bound")
        smoke = copy_smoke(bundle, arguments.smoke_evidence, arguments.source_revision, system, architecture)
        plan(bundle, build, sources, smoke, [], installers, system, architecture)
        bundle.recheck()
    finally:
        bundle.close()
    result = {"bundle": str(output), "plan": str(output / "release/plan.json"), "state": "UNSIGNED_CANDIDATE"}
    if arguments.build_candidate:
        result.update(build_candidate(output))
    return result


def verify_current_sources(build: Mapping[str, Any], source_revision: str) -> None:
    records = build["sources"]
    if build["source_revision"] != source_revision or selected_source_paths() != {row["path"] for row in records}:
        raise reject("The desktop source selection differs from the admitted backend source")
    for record in records:
        sha256, sha512, length = hashlib.sha256(), hashlib.sha512(), 0
        with input_file(ROOT / record["path"]) as selected:
            for block in chunks(selected):
                length += len(block)
                sha256.update(block)
                sha512.update(block)
        if (length, sha256.hexdigest(), sha512.hexdigest()) != (record["bytes"], record["sha256"], record["sha512"]):
            raise reject("The current desktop source differs from the admitted backend")
    if selected_source_paths() != {row["path"] for row in records}:
        raise reject("The desktop source selection changed while it was captured")


def publish_directory(stage: Bundle, destination: Path) -> None:
    """One same-parent NOREPLACE move; the caller holds the native policy guard."""
    if stage.path.parent != destination.parent:
        raise reject("Release publication must remain on the same selected parent")
    with Directory(destination.parent) as parent:
        stage.root.check_current()
        parent.check_current()
        if os.name == "nt":
            api = parent.windows
            assert api is not None
            api.kernel.MoveFileExW.argtypes = [api.w.LPCWSTR, api.w.LPCWSTR, api.w.DWORD]
            api.kernel.MoveFileExW.restype = api.w.BOOL
            if not api.kernel.MoveFileExW(str(stage.path), str(destination), 0x8):
                raise reject("Release publication destination exists or its atomic move was refused")
        elif sys.platform == "darwin":
            library = ctypes.CDLL(None, use_errno=True)
            operation = library.renameatx_np
            operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            operation.restype = ctypes.c_int
            if operation(parent.fd, os.fsencode(stage.path.name), parent.fd, os.fsencode(destination.name), 0x4) != 0:
                raise reject("Release publication destination exists or its atomic move was refused")
        elif sys.platform.startswith("linux"):
            library = ctypes.CDLL(None, use_errno=True)
            operation = library.renameat2
            operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            operation.restype = ctypes.c_int
            if operation(parent.fd, os.fsencode(stage.path.name), parent.fd, os.fsencode(destination.name), 0x1) != 0:
                raise reject("Release publication destination exists or its atomic move was refused")
        else:
            raise reject("This host has no supported atomic no-overwrite publication")
        parent.sync()


def stage_backend(arguments: argparse.Namespace) -> dict[str, Any]:
    output = allowed_output(Path(arguments.output), "backend")
    with NativeRelease(custody._absolute(arguments.bundle)) as backend:
        _, build = identity(arguments.source_revision, backend.bundle / "research-source/voynich/build_identity.json")
        verify_current_sources(build, arguments.source_revision)
        system, architecture = target()
        if backend.manifest["plan"]["platform"] != system or backend.manifest["plan"]["architecture"] != architecture:
            raise reject("The admitted backend targets another desktop build host")
        resolved = custody._invoke(["release-resolve", str(backend.bundle)])
        if resolved.get("manifest_sha512") != backend.receipt["manifest_sha512"]:
            raise reject("The current admitted backend has no matching protected installation")
        temporary = output.with_name(".backend-stage-" + uuid.uuid4().hex)
        stage = Bundle(temporary)
        try:
            backend.copy_into(stage)
            stage.recheck()
            verify_current_sources(build, arguments.source_revision)
            backend.check_current()
            with backend.publication_guard():
                publish_directory(stage, output)
        finally:
            stage.close()
        return {"bundle": str(output), "backend_manifest_sha512": backend.receipt["manifest_sha512"],
                "installed_bundle": resolved["installed_bundle"], "state": "CURRENT_AUTHENTICATED"}


def backend_command(arguments: argparse.Namespace) -> dict[str, Any]:
    with NativeRelease(custody._absolute(arguments.bundle)) as backend:
        entries = backend.manifest["plan"]["entrypoints"]
        if len(entries) != 1 or entries[0].get("role") != "backend" or \
                entries[0].get("argument_profile") != "voynich-loopback-backend-v1":
            raise reject("The selected release does not declare one loopback backend")
        resolved = custody._invoke(["release-resolve", str(backend.bundle)])
        if resolved.get("manifest_sha512") != backend.receipt["manifest_sha512"]:
            raise reject("The protected installed backend differs from the selected release")
        forwarded = list(arguments.backend_arguments)
        if forwarded[:1] == ["--"]:
            forwarded = forwarded[1:]
        if not forwarded:
            forwarded = ["--no-browser", "--port", "0", "--desktop-capability-stdin"]
        if len(forwarded) > 128 or sum(len(value) for value in forwarded) > 32768:
            raise reject("Backend launch argument bound exceeded")
        with custody._installed_helper() as (helper, _):
            command = [str(helper), "release-launch", str(custody._absolute(resolved["installed_bundle"])),
                       relative(entries[0]["path"]), "--", *forwarded]
            backend.check_current()
            return {"executable": command[0], "arguments": command[1:],
                    "backend_manifest_sha512": backend.receipt["manifest_sha512"]}


def required_smoke(release: NativeRelease, backend_sha512: str) -> dict[str, str]:
    plan_value = release.manifest["plan"]
    records = {record["path"]: record for record in release.manifest["files"]}
    outcomes: dict[str, str] = {}
    for name in plan_value["smoke_evidence"]:
        relative(name)
        if not name.endswith(".json"):
            continue
        data, value = read_json(release.bundle / name)
        expected = records.get(name)
        if expected is None or len(data) != expected["bytes"] or hashlib.sha256(data).hexdigest() != expected["sha256"] or \
                hashlib.sha512(data).hexdigest() != expected["sha512"]:
            raise reject("A final smoke record differs from its sealed bytes")
        if not isinstance(value, dict) or value.get("schema") != SMOKE_SCHEMA:
            continue
        check = value.get("check")
        if value.get("version") != 1 or check not in SMOKE_CHECKS or check in outcomes or \
                value.get("source_revision") != plan_value["source_revision"] or value.get("platform") != plan_value["platform"] or \
                value.get("architecture") != plan_value["architecture"] or value.get("backend_manifest_sha512") != backend_sha512:
            raise reject("The final smoke evidence has a duplicate or mismatched source/backend identity")
        if value.get("status") != "PASSED" or type(value.get("exit_code")) is not int or value["exit_code"] != 0:
            raise reject("FAILED, UNRUN, CANCELLED or incomplete smoke evidence cannot authorize production publication")
        outcomes[check] = "PASSED"
    if set(outcomes) != SMOKE_CHECKS:
        raise reject("Production publication requires both actual backend and desktop smoke observations")
    return outcomes


def custody_container(release: NativeRelease, stage: Bundle, name: str) -> dict[str, Any]:
    """Portable container of the sealed tree; no signature claims its own enclosing ZIP."""
    with Directory(stage.path) as directory:
        descriptor = directory.create_file(name)
        with os.fdopen(descriptor, "wb") as output:
            with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
                for path in release.manifest["directories"]:
                    info = zipfile.ZipInfo(relative(path) + "/", (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = (stat.S_IFDIR | 0o755) << 16
                    archive.writestr(info, b"")
                for record in release.manifest["files"]:
                    info = zipfile.ZipInfo(relative(record["path"]), (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = (stat.S_IFREG | (0o755 if record["mode"] == "100755" else 0o644)) << 16
                    info.file_size = record["bytes"]
                    sha256, sha512, length = hashlib.sha256(), hashlib.sha512(), 0
                    with input_file(release.bundle / record["path"]) as selected, archive.open(info, "w", force_zip64=True) as member:
                        for block in chunks(selected):
                            length += len(block)
                            sha256.update(block)
                            sha512.update(block)
                            member.write(block)
                    if (length, sha256.hexdigest(), sha512.hexdigest()) != (record["bytes"], record["sha256"], record["sha512"]):
                        raise reject("A sealed member changed while the portable custody container was staged")
                packet = zipfile.ZipInfo("release/PQC_RELEASE.json", (1980, 1, 1, 0, 0, 0))
                packet.create_system = 3
                packet.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(packet, release.packet_bytes)
            output.flush()
            os.fsync(output.fileno())
        directory.sync()
    sha256, sha512, length = hashlib.sha256(), hashlib.sha512(), 0
    with input_file(stage.path / name) as selected:
        for block in chunks(selected):
            length += len(block)
            sha256.update(block)
            sha512.update(block)
    record = {"path": name, "bytes": length, "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}
    stage._admit(name, record)
    return record


def finalize(arguments: argparse.Namespace) -> dict[str, Any]:
    output = allowed_output(Path(arguments.output), "publish")
    with NativeRelease(custody._absolute(arguments.bundle)) as release:
        plan_value = release.manifest["plan"]
        if plan_value["entrypoints"] or not plan_value["installers"]:
            raise reject("Finalize requires the sealed outer installer release")
        with NativeRelease(release.bundle / "admitted-backend") as backend:
            inner_plan = backend.manifest["plan"]
            if any(inner_plan[key] != plan_value[key] for key in ("source_revision", "platform", "architecture")):
                raise reject("The inner backend and final installer release do not share one source and target")
            smoke = required_smoke(release, backend.receipt["manifest_sha512"])
            temporary = output.with_name(".publish-stage-" + uuid.uuid4().hex)
            stage = Bundle(temporary)
            try:
                records = {record["path"]: record for record in release.manifest["files"]}
                names: list[str] = []
                for member in plan_value["installers"]:
                    record = records.get(member)
                    if record is None or not member.startswith("installers/") or "/" in member[len("installers/"):]:
                        raise reject("A sealed installer does not retain its original flat output name")
                    name = Path(member).name
                    stage.copy(release.bundle / member, name, record, executable=record["mode"] == "100755")
                    names.append(name)
                stage.write("PQC_RELEASE.json", release.packet_bytes)
                container = f"VoynichWorkbench-{plan_value['platform']}-{plan_value['architecture']}-custody.zip"
                custody_container(release, stage, container)
                names += ["PQC_RELEASE.json", container]
                observation = {"schema": "ki.voynich.publication.v1", "version": 1,
                    "manifest_sha512": release.receipt["manifest_sha512"], "backend_manifest_sha512": backend.receipt["manifest_sha512"],
                    "source_revision": plan_value["source_revision"], "platform": plan_value["platform"],
                    "architecture": plan_value["architecture"], "smoke": smoke,
                    "mathematical_authority": False, "files": [stage.records[name] for name in names]}
                stage.write("publication.json", encoded(observation))
                stage.recheck()
                backend.check_current()
                release.check_current()
                # Bulk reads and the complete digest comparison finish before either guard.
                with release.publication_guard():
                    publish_directory(stage, output)
            finally:
                stage.close()
            return {"published_directory": str(output), "manifest_sha512": release.receipt["manifest_sha512"],
                    "files": names + ["publication.json"], "state": "CURRENT_AUTHENTICATED"}


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("prepare-backend", "prepare-installers"):
        item = commands.add_parser(command)
        if command == "prepare-backend":
            item.add_argument("--exe", required=True)
            item.add_argument("--output", default="dist/backend")
        else:
            item.add_argument("--input", required=True)
            item.add_argument("--output", required=True)
            item.add_argument("--backend-bundle", default="dist/backend")
        item.add_argument("--source-revision", required=True)
        item.add_argument("--smoke-evidence", action="append", nargs="+", default=[])
        item.add_argument("--build-candidate", action="store_true")
    item = commands.add_parser("stage-backend")
    item.add_argument("--bundle", required=True)
    item.add_argument("--output", default="dist/backend")
    item.add_argument("--source-revision", required=True)
    item = commands.add_parser("backend-command")
    item.add_argument("bundle")
    item.add_argument("backend_arguments", nargs=argparse.REMAINDER)
    item = commands.add_parser("verify")
    item.add_argument("bundle")
    item.add_argument("--retained", action="store_true")
    item = commands.add_parser("finalize")
    item.add_argument("bundle")
    item.add_argument("--output", required=True)
    result = parser.parse_args()
    if hasattr(result, "smoke_evidence"):
        result.smoke_evidence = [path for group in result.smoke_evidence for path in group]
    return result


def main() -> int:
    arguments = parse_arguments()
    if arguments.command == "prepare-backend":
        outcome = prepare_backend(arguments)
    elif arguments.command == "prepare-installers":
        outcome = prepare_installers(arguments)
    elif arguments.command == "stage-backend":
        outcome = stage_backend(arguments)
    elif arguments.command == "backend-command":
        outcome = backend_command(arguments)
    elif arguments.command == "finalize":
        outcome = finalize(arguments)
    else:
        parameters = ["release-verify", str(custody._absolute(arguments.bundle))]
        if arguments.retained:
            parameters.append("--retained")
        outcome = custody._invoke(parameters, maximum=CONTROL_LIMIT)
    print(json.dumps(outcome, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ReleaseError, custody.CustodyError, OSError, ValueError, TypeError, KeyError, AttributeError) as failure:
        print(f"Release custody rejected: {failure}", file=sys.stderr)
        raise SystemExit(1)
