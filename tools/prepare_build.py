#!/usr/bin/env python3
"""Capture an unsigned build identity from exact local sources and pinned dependencies."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as metadata
import json
import os
import pathlib
import platform
import re
import shutil
import stat
import subprocess
import sys
import uuid

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

ROOT = pathlib.Path(__file__).absolute().parent.parent
IDENTITY_PATH = pathlib.PurePosixPath("voynich/build_identity.json")
SCHEMA = "ki.voynich.build-identity.v1"
LOCK_PATHS = ("requirements.lock", "build-requirements.lock", "electron/package-lock.json",
              "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml")
REQUIRED_SOURCES = (
    "pyproject.toml", "requirements.txt", "requirements.lock", "build-requirements.lock",
    "voynich_workbench.spec", "desktop.py", "LICENSE.md", "DATA-NOTICES.md", "README.md",
    "data/corpus-manifest.json", "voynich/corpus-manifest.json", "voynich/public_transport.mjs",
    "voynich/node-LICENSE.txt",
    "native/custody/Cargo.toml", "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml",
    "electron/package.json", "electron/package-lock.json",
    "tools/prepare_build.py", "tools/release_bundle.py",
)
OPTIONAL_SOURCES = (".github/workflows/ci.yml", ".github/workflows/release.yml")
EXCLUDED_PARTS = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv",
    "node_modules", "target", "dist", "results", ".run-history", "datasets", "private-datasets",
    "tests", "test", "fixtures",
})
MAX_SOURCE_FILES = 32768
MAX_SOURCE_BYTES = 512 * 1024 * 1024
MAX_SOURCE_FILE = 64 * 1024 * 1024
MAX_DISTRIBUTIONS = 256
MAX_DISTRIBUTION_FILES = 65536
MAX_DISTRIBUTION_BYTES = 4 * 1024 * 1024 * 1024
MAX_DISTRIBUTION_FILE = 256 * 1024 * 1024
MAX_IDENTITY_BYTES = 32 * 1024 * 1024


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate build identity field")
        result[key] = value
    return result


def _member(value: str) -> str:
    if (not isinstance(value, str) or not value or len(value) > 1024
            or "\\" in value or value.startswith("/") or value.endswith("/")):
        raise ValueError("Build identity contains an unsafe relative path")
    parts = value.split("/")
    if len(parts) > 64 or any(
            not part or part in (".", "..") or len(part) > 255 or part.endswith((".", " "))
            or any(ord(ch) < 32 or ch in ':<>"|?*' for ch in part)
            for part in parts):
        raise ValueError("Build identity contains an unsafe relative path")
    value.encode("utf-8", "strict")
    return value


def _link(info) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory(path: pathlib.Path) -> pathlib.Path:
    path = pathlib.Path(os.path.abspath(path))
    if os.name == "nt" and (len(path.drive) != 2 or path.drive[1] != ":"):
        raise ValueError("Build sources require a local disk path")
    cursor = pathlib.Path(path.anchor)
    for component in path.parts[1:]:
        cursor /= component
        info = cursor.lstat()
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Build source ancestry contains a link or non-directory")
    return path


def _digest_file(path: pathlib.Path, *, maximum: int, capture: bool = False):
    path = pathlib.Path(path)
    parent = _directory(path.parent)
    path = parent / path.name
    before = path.lstat()
    if _link(before) or not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
        raise ValueError("Build input is not a bounded regular file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0))
    try:
        opened = os.fstat(descriptor)
        if _file_identity(opened) != _file_identity(before):
            raise ValueError("Build input changed while opening")
        sha256, sha512 = hashlib.sha256(), hashlib.sha512()
        count = 0
        retained = bytearray() if capture else None
        while True:
            block = os.read(descriptor, 65536)
            if not block:
                break
            count += len(block)
            if count > maximum:
                raise ValueError("Build input exceeded its byte bound")
            sha256.update(block)
            sha512.update(block)
            if retained is not None:
                retained.extend(block)
        if (count != before.st_size or _file_identity(os.fstat(descriptor)) != _file_identity(before)
                or _file_identity(path.lstat()) != _file_identity(before)):
            raise ValueError("Build input changed while hashing")
        _directory(parent)
        record = {"bytes": count, "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}
        return record, bytes(retained) if retained is not None else None
    finally:
        os.close(descriptor)


def _read(path: pathlib.Path, maximum: int) -> bytes:
    _, raw = _digest_file(path, maximum=maximum, capture=True)
    if raw is None:
        raise ValueError("Build input capture failed")
    return raw


def _walk(root: pathlib.Path, *, suffixes: frozenset[str] | None = None):
    try:
        _directory(root)
    except FileNotFoundError:
        return
    pending = [root]
    seen = 0
    while pending:
        parent = pending.pop()
        _directory(parent)
        children = []
        with os.scandir(parent) as entries:
            for entry in entries:
                seen += 1
                if seen > MAX_SOURCE_FILES * 2:
                    raise ValueError("Build source inventory exceeds its bound")
                children.append(entry)
        for entry in sorted(children, key=lambda entry: entry.name):
            if entry.name in EXCLUDED_PARTS:
                continue
            info = entry.stat(follow_symlinks=False)
            if _link(info):
                raise ValueError("Build source tree contains a link")
            path = parent / entry.name
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                if suffixes is None or path.suffix.lower() in suffixes:
                    yield path
            else:
                raise ValueError("Build source tree contains a special file")


def selected_source_paths(root: pathlib.Path = ROOT) -> list[str]:
    root = _directory(root)
    names = set(REQUIRED_SOURCES)
    for relative in OPTIONAL_SOURCES:
        try:
            (root / relative).lstat()
        except FileNotFoundError:
            continue
        names.add(relative)
    roots = [
        (root / "voynich", frozenset({".py"})),
        (root / "voynich/webapp/templates", None),
        (root / "voynich/webapp/static", None),
        (root / "native/custody/src", frozenset({".rs"})),
        (root / "electron/assets", None),
        (root / "electron/build", None),
        (root / "tools", frozenset({".py", ".ps1", ".sh", ".js", ".mjs", ".cjs"})),
    ]
    for directory, suffixes in roots:
        for path in _walk(directory, suffixes=suffixes):
            names.add(path.relative_to(root).as_posix())
    electron = _directory(root / "electron")
    with os.scandir(electron) as entries:
        for count, entry in enumerate(entries, 1):
            if count > 8192:
                raise ValueError("Electron source inventory exceeds its bound")
            if entry.name in EXCLUDED_PARTS:
                continue
            path = electron / entry.name
            info = entry.stat(follow_symlinks=False)
            if _link(info):
                raise ValueError("Electron source contains a link")
            if stat.S_ISREG(info.st_mode) and path.suffix.lower() in {
                    ".js", ".cjs", ".mjs", ".json", ".ps1"}:
                names.add(path.relative_to(root).as_posix())
    names.discard(IDENTITY_PATH.as_posix())
    if not names or len(names) > MAX_SOURCE_FILES:
        raise ValueError("Selected build source count exceeds its bound")
    folded = set()
    for name in names:
        _member(name)
        if name.casefold() in folded:
            raise ValueError("Build source paths collide on a supported platform")
        folded.add(name.casefold())
    return sorted(names)


def capture_sources(root: pathlib.Path = ROOT) -> list[dict]:
    root = _directory(root)
    result, total = [], 0
    for relative in selected_source_paths(root):
        record, _ = _digest_file(root / relative, maximum=MAX_SOURCE_FILE)
        total += record["bytes"]
        if total > MAX_SOURCE_BYTES:
            raise ValueError("Selected build sources exceed their byte budget")
        result.append({"path": relative, **record})
    return result


def _tree(records: list[dict]) -> dict:
    raw = canonical(records)
    return {"bytes": sum(item["bytes"] for item in records), "file_count": len(records),
            "sha256": hashlib.sha256(raw).hexdigest(), "sha512": hashlib.sha512(raw).hexdigest()}


def _exact(requirement: Requirement) -> str:
    versions = list(requirement.specifier)
    if (requirement.url is not None or requirement.extras or len(versions) != 1
            or versions[0].operator != "==" or "*" in versions[0].version):
        raise ValueError("Every build dependency must have one exact version pin")
    Version(versions[0].version)
    return versions[0].version


def _lock_requirements(root: pathlib.Path):
    environment = default_environment()
    environment["extra"] = ""
    pins, active = {}, []
    for name in ("requirements.lock", "build-requirements.lock"):
        raw = _read(root / name, 1024 * 1024).decode("utf-8")
        lines = raw.splitlines()
        if len(lines) > 4096:
            raise ValueError("Dependency lock exceeds its line bound")
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("-") or " #" in line:
                raise ValueError("Dependency locks admit only explicit pinned requirements")
            requirement = Requirement(line)
            version = _exact(requirement)
            if requirement.marker is not None and not requirement.marker.evaluate(environment):
                continue
            key = canonicalize_name(requirement.name)
            if key in pins and pins[key] != version:
                raise ValueError("Active dependency lock pins conflict")
            pins[key] = version
            active.append({"name": key, "version": version, "source": name,
                           "marker": str(requirement.marker) if requirement.marker else None})
    if not pins or len(pins) > MAX_DISTRIBUTIONS:
        raise ValueError("Active dependency closure exceeds its bound")
    return pins, sorted(active, key=lambda item: (item["name"], item["source"], item["marker"] or ""))


def _declared_requirements(root: pathlib.Path, pins: dict):
    project = tomllib.loads(_read(root / "pyproject.toml", 1024 * 1024).decode("utf-8"))
    if project.get("project", {}).get("requires-python") != ">=3.10":
        raise ValueError("The supported Python minimum must remain 3.10")
    environment = default_environment()
    environment["extra"] = ""
    groups = [
        project["build-system"]["requires"],
        project["project"]["dependencies"],
        project["project"]["optional-dependencies"]["dev"],
    ]
    for group in groups:
        for text in group:
            requirement = Requirement(text)
            version = _exact(requirement)
            if requirement.marker is None or requirement.marker.evaluate(environment):
                if pins.get(canonicalize_name(requirement.name)) != version:
                    raise ValueError("Declared dependency differs from the active lock")
    requirements = _read(root / "requirements.txt", 1024 * 1024).decode("utf-8")
    significant = [line.strip() for line in requirements.splitlines()
                   if line.strip() and not line.strip().startswith("#")]
    if significant != ["-r requirements.lock"]:
        raise ValueError("requirements.txt must delegate to the complete exact lock")
    native = tomllib.loads(_read(root / "native/custody/rust-toolchain.toml", 65536).decode("utf-8"))
    channel = native.get("toolchain", {}).get("channel")
    if not isinstance(channel, str) or not re.fullmatch(r"\d+\.\d+\.\d+", channel):
        raise ValueError("Native compiler resolution must select an exact release")


def _installed(pins: dict):
    installed = {}
    for distribution in metadata.distributions():
        name = distribution.metadata.get("Name")
        if not name:
            raise ValueError("Installed distribution has no name")
        key = canonicalize_name(name)
        if key in installed:
            raise ValueError("Duplicate installed distribution identity")
        if len(installed) >= MAX_DISTRIBUTIONS:
            raise ValueError("Installed distribution count exceeds its bound")
        installed[key] = distribution
    for key, version in pins.items():
        distribution = installed.get(key)
        if distribution is None or distribution.version != version:
            raise ValueError(f"Active dependency {key} is missing or differs from its exact pin")
        python_constraint = distribution.metadata.get("Requires-Python")
        if python_constraint and Version(platform.python_version()) not in SpecifierSet(python_constraint):
            raise ValueError(f"Active dependency {key} does not support the active interpreter")
    environment = default_environment()
    extras = {name: set() for name in pins}
    pending = list(pins)
    processed = set()
    while pending:
        key = pending.pop()
        state = (key, tuple(sorted(extras[key])))
        if state in processed:
            continue
        processed.add(state)
        for raw in installed[key].requires or ():
            requirement = Requirement(raw)
            if requirement.url is not None:
                raise ValueError("An installed active dependency selects an unpinned URL")
            enabled = requirement.marker is None or any(
                requirement.marker.evaluate({**environment, "extra": extra})
                for extra in {"", *extras[key]})
            if not enabled:
                continue
            dependency = canonicalize_name(requirement.name)
            version = pins.get(dependency)
            if version is None or Version(version) not in requirement.specifier:
                raise ValueError(f"Active dependency edge {key} -> {dependency} is not satisfied by the lock")
            new_extras = set(requirement.extras) - extras[dependency]
            if new_extras:
                extras[dependency].update(new_extras)
                pending.append(dependency)
    return installed


def _distribution_record(name: str, distribution, prefix: pathlib.Path):
    listed = distribution.files
    if listed is None:
        raise ValueError("Installed distribution is missing its file inventory")
    names = {}
    for item in listed:
        text = str(item).replace("\\", "/")
        if text.endswith((".pyc", ".pyo")) or "/__pycache__/" in text:
            continue
        path = pathlib.Path(os.path.abspath(distribution.locate_file(item)))
        # Pip's script entries may traverse from site-packages to prefix/bin.
        # Normalize them, then require the same independently selected interpreter prefix.
        try:
            relative = path.relative_to(prefix).as_posix()
        except ValueError as exc:
            raise ValueError("Installed dependency file escapes the interpreter prefix") from exc
        if relative.endswith("/voynich/build_identity.json"):
            continue
        _member(relative)
        if relative in names:
            raise ValueError("Installed distribution repeats a file")
        names[relative] = path
        if len(names) > MAX_DISTRIBUTION_FILES:
            raise ValueError("Installed distribution file count exceeds its bound")
    records, total = [], 0
    metadata_record = None
    for relative, path in sorted(names.items()):
        record, _ = _digest_file(path, maximum=MAX_DISTRIBUTION_FILE)
        total += record["bytes"]
        if total > MAX_DISTRIBUTION_BYTES:
            raise ValueError("Installed distribution exceeds its byte budget")
        item = {"path": relative, **record}
        records.append(item)
        metadata_directory = path.parent.name
        metadata_stem = metadata_directory[:-len(".dist-info")] if metadata_directory.endswith(".dist-info") else ""
        metadata_name, separator, metadata_version = metadata_stem.rpartition("-")
        if (path.name == "METADATA" and separator and canonicalize_name(metadata_name) == name
                and Version(metadata_version) == Version(distribution.version)):
            if metadata_record is not None:
                raise ValueError("Installed distribution has multiple metadata roots")
            metadata_record = record
    if metadata_record is None:
        raise ValueError("Installed distribution has no exact METADATA record")
    tree = _tree(records)
    return {"name": name, "version": distribution.version,
            "metadata_sha256": metadata_record["sha256"], "metadata_sha512": metadata_record["sha512"],
            "files": records, "file_count": len(records), "total_bytes": total,
            "sha256": tree["sha256"], "sha512": tree["sha512"]}


def _node_executable() -> pathlib.Path:
    selected = shutil.which("node")
    if selected is None:
        raise ValueError("The pinned Node transport runtime is required for packaging")
    executable = pathlib.Path(os.path.realpath(selected))
    expected = "node.exe" if os.name == "nt" else "node"
    if executable.name != expected:
        raise ValueError("The transport runtime has an unexpected executable name")
    _digest_file(executable, maximum=MAX_DISTRIBUTION_FILE)
    return executable


def capture_transport() -> dict:
    executable = _node_executable()
    before, _ = _digest_file(executable, maximum=MAX_DISTRIBUTION_FILE)
    environment = {key: os.environ[key] for key in (
        "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"
    ) if key in os.environ}
    program = (
        "const tls=require('node:tls');"
        "tls.createSecureContext({minVersion:'TLSv1.3',maxVersion:'TLSv1.3',"
        "ecdhCurve:'X25519MLKEM768'});"
        "process.stdout.write(JSON.stringify({version:process.versions.node,"
        "openssl:process.versions.openssl,platform:process.platform,"
        "architecture:process.arch,shared:process.config.variables.node_shared_openssl}));"
    )
    try:
        result = subprocess.run(
            [str(executable), "--no-addons", "--input-type=commonjs", "-e", program],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=environment, cwd=str(executable.parent), timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("The pinned transport provider could not be resolved") from error
    if result.returncode != 0 or len(result.stdout) > 4096:
        raise ValueError("The installed transport provider lacks the required hybrid group")
    value = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_pairs)
    expected_arch = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64",
                     "aarch64": "arm64"}.get(platform.machine().lower())
    openssl = value.get("openssl") if isinstance(value, dict) else None
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[+\-].*)?", openssl or "")
    if (not isinstance(value, dict) or value.get("version") != "24.24.0"
            or value.get("platform") != sys.platform or value.get("architecture") != expected_arch
            or value.get("shared") is not False or match is None
            or tuple(map(int, match.groups())) < (3, 5, 0)):
        raise ValueError("The packaged transport must use the pinned native Node/OpenSSL runtime")
    after, _ = _digest_file(executable, maximum=MAX_DISTRIBUTION_FILE)
    if before != after:
        raise ValueError("The transport executable changed during build preparation")
    return {"runtime": "node", "version": value["version"], "openssl": openssl,
            "platform": value["platform"], "architecture": value["architecture"],
            "relative_path": "voynich/runtime/" + executable.name, "executable": after}


def node_executable_for(identity: dict) -> pathlib.Path:
    executable = _node_executable()
    record, _ = _digest_file(executable, maximum=MAX_DISTRIBUTION_FILE)
    transport = identity["interpreter"]["transport"]
    if (transport["relative_path"] != "voynich/runtime/" + executable.name
            or record != transport["executable"]):
        raise ValueError("The selected transport executable differs from the prepared identity")
    return executable


def capture_environment(root: pathlib.Path = ROOT):
    if sys.version_info < (3, 10):
        raise ValueError("Python 3.10 or newer is required")
    pins, active = _lock_requirements(root)
    _declared_requirements(root, pins)
    installed = _installed(pins)
    prefix = _directory(pathlib.Path(os.path.abspath(sys.prefix)))
    distributions = []
    total_files, total_bytes = 0, 0
    for name, distribution in sorted(installed.items()):
        # The project source is captured separately and excludes its generated
        # identity. A stale editable installation cannot supply source identity.
        if name == "voynich-workbench":
            continue
        item = _distribution_record(name, distribution, prefix)
        total_files += item["file_count"]
        total_bytes += item["total_bytes"]
        if total_files > MAX_DISTRIBUTION_FILES or total_bytes > MAX_DISTRIBUTION_BYTES:
            raise ValueError("Installed environment exceeds its capture budget")
        distributions.append(item)
    executable = pathlib.Path(os.path.realpath(sys.executable))
    executable_record, _ = _digest_file(executable, maximum=MAX_DISTRIBUTION_FILE)
    machine = platform.machine().lower()
    architecture = {"amd64": "x86_64", "x86_64": "x86_64",
                    "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)
    interpreter = {"implementation": sys.implementation.name, "version": platform.python_version(),
                   "cache_tag": sys.implementation.cache_tag, "platform": sys.platform,
                   "architecture": architecture, "executable": executable_record,
                   "transport": capture_transport()}
    return active, distributions, interpreter


def _load_identity(root: pathlib.Path = ROOT):
    raw = _read(root / IDENTITY_PATH, MAX_IDENTITY_BYTES)
    identity = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    if not isinstance(identity, dict) or canonical(identity) != raw:
        raise ValueError("Build identity encoding is not canonical")
    expected = {"schema", "version", "state", "source_revision", "sources", "source_tree",
                "locks", "interpreter", "distributions", "active_requirements"}
    if (set(identity) != expected or identity["schema"] != SCHEMA or identity["version"] != 1
            or identity["state"] != "CANDIDATE_UNATTESTED"
            or not isinstance(identity["source_revision"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", identity["source_revision"])):
        raise ValueError("A fresh candidate build identity is required before packaging")
    return identity


def validate_identity(root: pathlib.Path = ROOT, *, environment: bool = True):
    """Used by the actual PyInstaller spec before it admits any packaged source."""
    root = _directory(root)
    identity = _load_identity(root)
    sources = capture_sources(root)
    if identity["sources"] != sources or identity["source_tree"] != _tree(sources):
        raise ValueError("Prepared source identity changed before packaging")
    by_path = {item["path"]: item for item in sources}
    locks = [by_path[name] for name in sorted(LOCK_PATHS)]
    if identity["locks"] != locks:
        raise ValueError("Prepared lock identity changed before packaging")
    if environment:
        active, distributions, interpreter = capture_environment(root)
        if (identity["active_requirements"] != active or identity["distributions"] != distributions
                or identity["interpreter"] != interpreter):
            raise ValueError("Prepared dependency or interpreter identity changed before packaging")
    return identity


def _publish_identity(root: pathlib.Path, raw: bytes):
    if len(raw) > MAX_IDENTITY_BYTES:
        raise ValueError("Build identity exceeds its byte bound")
    directory = _directory(root / IDENTITY_PATH.parent)
    output = directory / IDENTITY_PATH.name
    try:
        previous = output.lstat()
    except FileNotFoundError:
        previous = None
    if previous is not None and (_link(previous) or not stat.S_ISREG(previous.st_mode)):
        raise ValueError("Build identity output is not a regular file")
    temporary = directory / (".build-identity-" + uuid.uuid4().hex)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view[:65536])
            if written <= 0:
                raise OSError("Build identity write did not advance")
            view = view[written:]
        os.fsync(descriptor)
        _directory(directory)
        os.replace(temporary, output)
        if os.name == "posix":
            parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    finally:
        os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def prepare(source_revision: str, root: pathlib.Path = ROOT):
    if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise ValueError("Source revision must be an exact lowercase Git commit SHA")
    root = _directory(root)
    sources = capture_sources(root)
    active, distributions, interpreter = capture_environment(root)
    # A concurrent source edit cannot be silently folded into another identity.
    if capture_sources(root) != sources:
        raise ValueError("Build source changed during identity preparation")
    by_path = {item["path"]: item for item in sources}
    identity = {"schema": SCHEMA, "version": 1, "state": "CANDIDATE_UNATTESTED",
                "source_revision": source_revision, "sources": sources, "source_tree": _tree(sources),
                "locks": [by_path[name] for name in sorted(LOCK_PATHS)],
                "interpreter": interpreter, "distributions": distributions,
                "active_requirements": active}
    raw = canonical(identity)
    _publish_identity(root, raw)
    return {"schema": "ki.voynich.build-preparation.v1", "version": 1,
            "state": "CANDIDATE_UNATTESTED", "source_revision": source_revision,
            "identity_sha256": hashlib.sha256(raw).hexdigest(),
            "identity_sha512": hashlib.sha512(raw).hexdigest(),
            "source_files": len(sources)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-revision", required=True)
    arguments = parser.parse_args()
    try:
        result = prepare(arguments.source_revision)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"Build preparation rejected: {error}\n")
    print(canonical(result).decode("utf-8"))


if __name__ == "__main__":
    main()
