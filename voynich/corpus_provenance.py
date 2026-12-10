"""Immutable local corpus versions and bounded run-local byte snapshots."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pathlib
import re
import stat
import uuid
from dataclasses import dataclass
from typing import Callable, Iterator

MAX_RAW_BYTES = 32 * 1024 * 1024
MAX_DERIVED_BYTES = 64 * 1024 * 1024
MAX_VERSION_BYTES = 128 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024
MAX_VERSION_FILES = 1023
MAX_VERSIONS = 256
_HEX512 = re.compile(r"^[0-9a-f]{128}$")
_KEY = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
             *(f"LPT{i}" for i in range(1, 10))}


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate corpus manifest field")
        result[key] = value
    return result


def parse_canonical(raw: bytes, limit: int = MAX_MANIFEST_BYTES) -> dict:
    if not raw or len(raw) > limit:
        raise ValueError("corpus manifest exceeds its byte bound")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                       parse_constant=lambda _: (_ for _ in ()).throw(
                           ValueError("nonfinite corpus manifest number")))
    if not isinstance(value, dict) or canonical(value) != raw:
        raise ValueError("corpus manifest must use its exact canonical encoding")
    return value


def digest(raw: bytes) -> dict:
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest()}


def record(name: str, raw: bytes) -> dict:
    return {"path": member_name(name), **digest(raw)}


def member_name(name: str) -> str:
    if not isinstance(name, str) or not name or len(name) > 1024 or "\\" in name:
        raise ValueError("invalid corpus member name")
    parts = name.split("/")
    if len(parts) > 32:
        raise ValueError("corpus member nesting exceeds its bound")
    for part in parts:
        if (not part or part in (".", "..") or len(part) > 255
                or part.lower() == ".git" or part.endswith((".", " "))
                or part.split(".")[0].upper() in _RESERVED
                or any(ord(c) < 32 or c in ':<>"|?*' for c in part)):
            raise ValueError("invalid corpus member name")
    return name


def dataset_key(key: str) -> str:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("invalid corpus dataset key")
    return key


def version_id(value: str) -> str:
    if not isinstance(value, str) or not _HEX512.fullmatch(value):
        raise ValueError("invalid corpus dataset version")
    return value


def _is_link(meta: os.stat_result) -> bool:
    return stat.S_ISLNK(meta.st_mode) or bool(
        getattr(meta, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _identity(meta: os.stat_result) -> tuple:
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def safe_directory(path: pathlib.Path, *, create: bool = False) -> pathlib.Path:
    path = pathlib.Path(os.path.abspath(path))
    if os.name == "nt" and (len(path.drive) != 2 or path.drive[1] != ":"
                            or not path.drive[0].isascii() or not path.drive[0].isalpha()):
        raise ValueError("corpus storage requires a local disk path")
    current = pathlib.Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if create:
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
        meta = current.lstat()
        if _is_link(meta) or not stat.S_ISDIR(meta.st_mode):
            raise ValueError("corpus path traverses a link or non-directory")
    return path


def read_regular(path: pathlib.Path, limit: int) -> bytes:
    path = pathlib.Path(path)
    parent = safe_directory(path.parent)
    path = parent / path.name
    parent_before = _identity(parent.stat())
    before = path.lstat()
    if (_is_link(before) or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1 or before.st_size > limit):
        raise ValueError("corpus input is not a bounded independent regular file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0)
                         | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(descriptor)
        if _identity(opened) != _identity(before):
            raise ValueError("corpus input changed while opening")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
        if (len(raw) > limit or len(raw) != opened.st_size
                or _identity(os.fstat(descriptor)) != _identity(opened)
                or _identity(path.lstat()) != _identity(opened)
                or _identity(parent.stat()) != parent_before):
            raise ValueError("corpus input changed while being retained")
        return raw
    finally:
        os.close(descriptor)


def _sync_directory(path: pathlib.Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                             | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _write(path: pathlib.Path, raw: bytes, *, replace: bool = False) -> None:
    parent = safe_directory(path.parent, create=True)
    path = parent / path.name
    before = _identity(parent.stat())
    temporary = parent / (".pending-" + uuid.uuid4().hex)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
                         0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if safe_directory(parent) != parent:
            raise ValueError("corpus destination changed")
        # Directory timestamp changes are expected from the exclusive creation.
        after = parent.stat()
        if (before[0], before[1]) != (after.st_dev, after.st_ino):
            raise ValueError("corpus destination directory changed")
        if replace:
            try:
                existing = path.lstat()
            except FileNotFoundError:
                existing = None
            if existing is not None and (_is_link(existing) or not stat.S_ISREG(existing.st_mode)):
                raise ValueError("corpus selection destination is not a regular file")
            os.replace(temporary, path)
        else:
            try:
                os.link(temporary, path, follow_symlinks=False)
            except FileExistsError:
                if read_regular(path, len(raw)) != raw:
                    raise ValueError("immutable corpus member already has different bytes")
        _sync_directory(parent)
    finally:
        os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        _sync_directory(parent)


@contextlib.contextmanager
def _lock(root: pathlib.Path, key: str) -> Iterator[None]:
    parent = safe_directory(root / ".locks", create=True)
    path = parent / (dataset_key(key) + ".lock")
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    locked = False
    try:
        meta = os.fstat(descriptor)
        named = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or _is_link(named)
                or (meta.st_dev, meta.st_ino) != (named.st_dev, named.st_ino)):
            raise ValueError("corpus selection lock is not a regular file")
        if os.name == "nt":
            import msvcrt
            if meta.st_size == 0:
                os.write(descriptor, b"\0")
                os.fsync(descriptor)
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
        yield
    finally:
        if locked:
            if os.name == "nt":
                import msvcrt
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def manifest_records(manifest: dict) -> list[dict]:
    if (set(manifest) != {"schema", "version", "dataset_key", "source_mode", "description",
                          "sources", "normalization", "derived", "views", "default_transcriber"}
            or manifest.get("schema") != "ki.voynich.corpus-version.v1"
            or manifest.get("version") != 1):
        raise ValueError("unsupported corpus version manifest")
    dataset_key(manifest["dataset_key"])
    if manifest["source_mode"] not in {"public-acquisition", "local-import", "legacy-local-import"}:
        raise ValueError("unsupported corpus source mode")
    if (not isinstance(manifest["description"], str) or len(manifest["description"]) > 1024
            or manifest["default_transcriber"] not in (None, "H")):
        raise ValueError("invalid corpus version description")
    sources = manifest["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 32:
        raise ValueError("corpus source count exceeds its bound")
    records = []
    for source in sources:
        if not isinstance(source, dict) or set(source) != {
                "requested_url", "resolved_url", "upstream_revision", "revision_kind",
                "content_revision", "raw", "notice", "response", "local_name"}:
            raise ValueError("invalid corpus acquisition record")
        if source["local_name"] is not None:
            member_name(source["local_name"])
            if "/" in source["local_name"]:
                raise ValueError("a local corpus name cannot select a directory")
        for field in ("requested_url", "resolved_url", "upstream_revision"):
            if source[field] is not None and (not isinstance(source[field], str)
                                             or len(source[field]) > 2048):
                raise ValueError("invalid corpus source locator")
        if source["revision_kind"] not in ("git-commit", "content-sha512", "local-sha512"):
            raise ValueError("invalid corpus source revision kind")
        if source["content_revision"] != "sha512:" + source["raw"].get("sha512", ""):
            raise ValueError("corpus source revision does not bind its raw bytes")
        notice = source["notice"]
        if (not isinstance(notice, dict) or set(notice) != {
                "scope", "license_assertion", "sha256", "sha512"}
                or notice["scope"] != "complete-original-source"
                or notice["license_assertion"] != "unasserted-retained-original"
                or notice["sha256"] != source["raw"].get("sha256")
                or notice["sha512"] != source["raw"].get("sha512")):
            raise ValueError("corpus notice identity does not bind the original source")
        response = source["response"]
        if not isinstance(response, dict) or set(response) != {"etag", "last_modified"}:
            raise ValueError("invalid corpus response identity")
        if any(value is not None and (not isinstance(value, str) or len(value) > 1024)
               for value in response.values()):
            raise ValueError("corpus response metadata exceeds its bound")
        records.append(source["raw"])
    normalization = manifest["normalization"]
    if (not isinstance(normalization, dict) or set(normalization) != {
            "schema", "version", "operation", "config", "runtime", "sources", "dependencies"}
            or normalization["schema"] != "ki.voynich.normalization.v1"
            or normalization["version"] != 1
            or normalization["operation"] not in ("normalize", "retain-raw", "retain-derived")):
        raise ValueError("invalid corpus normalization identity")
    if not isinstance(normalization["sources"], list) or not 1 <= len(normalization["sources"]) <= 4:
        raise ValueError("normalization sources exceed their bound")
    records.extend(normalization["sources"])
    if not isinstance(normalization["dependencies"], list) or len(normalization["dependencies"]) > 4:
        raise ValueError("normalization dependency count exceeds its bound")
    for dependency in normalization["dependencies"]:
        if (not isinstance(dependency, dict) or set(dependency) != {"name", "version", "files"}
                or not isinstance(dependency["name"], str) or len(dependency["name"]) > 64
                or not isinstance(dependency["version"], str) or len(dependency["version"]) > 128
                or not isinstance(dependency["files"], list)):
            raise ValueError("invalid normalization dependency identity")
        records.extend(dependency["files"])
    records.append(manifest["derived"])
    if not isinstance(manifest["views"], list) or len(manifest["views"]) > 8:
        raise ValueError("derived corpus view count exceeds its bound")
    records.extend(manifest["views"])
    if len(records) > MAX_VERSION_FILES:
        raise ValueError("corpus member count exceeds its bound")
    names = set()
    total = 0
    for item in records:
        if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256", "sha512"}:
            raise ValueError("invalid corpus member record")
        name = member_name(item["path"])
        if name in names:
            raise ValueError("duplicate corpus member")
        names.add(name)
        if (type(item["bytes"]) is not int or not 0 <= item["bytes"] <= MAX_DERIVED_BYTES
                or not isinstance(item["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise ValueError("invalid corpus member bound or digest")
        version_id(item["sha512"])
        total += item["bytes"]
    if total > MAX_VERSION_BYTES:
        raise ValueError("corpus version byte budget exceeded")
    return records


@dataclass(frozen=True)
class RetainedVersion:
    manifest: dict
    manifest_bytes: bytes
    members: dict[str, bytes]
    root: pathlib.Path
    trust: str = "LOCAL"
    attestation: bytes | None = None
    capability: object | None = None
    private: bool = False

    @property
    def id(self) -> str:
        return hashlib.sha512(self.manifest_bytes).hexdigest()

    @property
    def derived(self) -> bytes:
        return self.members[self.manifest["derived"]["path"]]

    def identity(self) -> dict:
        return {"version_id": self.id, "dataset_key": self.manifest["dataset_key"],
                "manifest_sha256": hashlib.sha256(self.manifest_bytes).hexdigest(),
                "manifest_sha512": self.id, "source_mode": self.manifest["source_mode"],
                "derived": {k: self.manifest["derived"][k] for k in ("bytes", "sha256", "sha512")},
                "normalization_sha512": hashlib.sha512(
                    canonical(self.manifest["normalization"])).hexdigest(),
                "trust": self.trust, "private": self.private}

    def check_current(self) -> None:
        if self.capability is not None:
            self.capability.check_current()

    def evidence_members(self) -> dict[str, bytes]:
        result = dict(self.members)
        result["manifest.json"] = self.manifest_bytes
        if self.attestation is not None:
            result["attestation.json"] = self.attestation
        return result


class CorpusStore:
    def __init__(self, data_root: pathlib.Path):
        self.data_root = pathlib.Path(os.path.abspath(data_root))
        self.root = self.data_root / "datasets"

    def _version_root(self, key: str, identity: str) -> pathlib.Path:
        return self.root / dataset_key(key) / version_id(identity)

    def read_version(self, key: str, identity: str, *, metadata_only: bool = False) -> RetainedVersion:
        root = self._version_root(key, identity)
        raw = read_regular(root / "manifest.json", MAX_MANIFEST_BYTES)
        if hashlib.sha512(raw).hexdigest() != identity:
            raise ValueError("corpus manifest digest does not match its selected version")
        manifest = parse_canonical(raw)
        if manifest.get("dataset_key") != key:
            raise ValueError("corpus manifest belongs to a different dataset")
        if metadata_only:
            manifest_records(manifest)
            return RetainedVersion(manifest, raw, {}, root)
        members = {}
        for item in manifest_records(manifest):
            content = read_regular(root / item["path"], item["bytes"])
            if digest(content) != {k: item[k] for k in ("bytes", "sha256", "sha512")}:
                raise ValueError("immutable corpus member digest changed")
            members[item["path"]] = content
        return RetainedVersion(manifest, raw, members, root)

    def publish(self, manifest: dict, members: dict[str, bytes]) -> RetainedVersion:
        records = manifest_records(manifest)
        if set(members) != {item["path"] for item in records}:
            raise ValueError("corpus version members differ from its manifest")
        for item in records:
            if digest(members[item["path"]]) != {k: item[k] for k in ("bytes", "sha256", "sha512")}:
                raise ValueError("corpus version member digest mismatch")
        raw = canonical(manifest)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ValueError("corpus manifest exceeds its byte bound")
        key = dataset_key(manifest["dataset_key"])
        identity = hashlib.sha512(raw).hexdigest()
        root = self._version_root(key, identity)
        with _lock(self.root, key):
            parent = safe_directory(root.parent, create=True)
            count = 0
            for candidate in parent.iterdir():
                if _HEX512.fullmatch(candidate.name):
                    count += 1
            if count >= MAX_VERSIONS and not root.exists():
                raise ValueError("retained corpus version count exceeds its bound")
            safe_directory(root, create=True)
            for name, content in sorted(members.items()):
                _write(root / member_name(name), content)
            # This marker is published only after every complete exact member.
            _write(root / "manifest.json", raw)
        return self.read_version(key, identity)

    def retain_acquisition(self, key: str, raw: bytes, metadata: dict) -> None:
        """Keep each complete downloaded source even if a later source fails."""
        if len(raw) > MAX_RAW_BYTES:
            raise ValueError("corpus acquisition exceeds its byte bound")
        description = canonical({"schema": "ki.voynich.raw-acquisition.v1", "version": 1,
                                 "dataset_key": dataset_key(key), "source": metadata,
                                 "raw": record("source.bin", raw)})
        identity = hashlib.sha512(description).hexdigest()
        parent = self.root / "acquisitions" / key
        target = parent / identity
        with _lock(self.root, key):
            safe_directory(parent, create=True)
            if not target.exists():
                count, total = 0, 0
                for entry in parent.iterdir():
                    if not _HEX512.fullmatch(entry.name):
                        raise ValueError("unexpected corpus acquisition cache member")
                    safe_directory(entry)
                    count += 1
                    try:
                        item = (entry / "source.bin").lstat()
                    except FileNotFoundError:
                        continue
                    if _is_link(item) or not stat.S_ISREG(item.st_mode) or item.st_nlink != 1:
                        raise ValueError("corpus acquisition cache member is not regular")
                    total += item.st_size
                if count >= 1024 or total + len(raw) > 1024 * 1024 * 1024:
                    raise ValueError("retained corpus acquisition cache is full")
            safe_directory(target, create=True)
            _write(target / "source.bin", raw)
            _write(target / "record.json", description)

    def versions(self, key: str) -> list[dict]:
        parent = self.root / dataset_key(key)
        try:
            safe_directory(parent)
        except FileNotFoundError:
            return []
        names = []
        for item in parent.iterdir():
            if _HEX512.fullmatch(item.name):
                names.append(item.name)
                if len(names) > MAX_VERSIONS:
                    raise ValueError("retained corpus version count exceeds its bound")
        result = []
        for name in sorted(names):
            try:
                retained = self.read_version(key, name, metadata_only=True)
            except FileNotFoundError:
                continue  # An interrupted unpublished version has no complete marker.
            result.append(retained.identity())
        return result

    def _selection(self, key: str) -> dict | None:
        path = self.root / "selections" / (dataset_key(key) + ".json")
        try:
            raw = read_regular(path, 8192)
        except FileNotFoundError:
            return None
        value = parse_canonical(raw, 8192)
        if (set(value) != {"schema", "version", "dataset_key", "version_id", "trust", "attestation"}
                or value["schema"] != "ki.voynich.corpus-selection.v1"
                or value["version"] != 1 or value["dataset_key"] != key
                or value["trust"] not in ("LOCAL", "AUTHORITATIVE")):
            raise ValueError("invalid corpus selection")
        version_id(value["version_id"])
        if value["trust"] == "LOCAL":
            if value["attestation"] is not None:
                raise ValueError("local corpus selection cannot claim an attestation")
        else:
            version_id(value["attestation"])
        return value

    def selected(self, key: str, *, metadata_only: bool = False) -> RetainedVersion | None:
        selection = self._selection(key)
        if selection is None:
            return None
        return self.read_selection(key, selection, metadata_only=metadata_only)

    def read_selection(self, key: str, selection: dict, *, metadata_only: bool = False) -> RetainedVersion:
        if selection.get("dataset_key") != key or selection.get("trust") not in ("LOCAL", "AUTHORITATIVE"):
            raise ValueError("frozen corpus selection belongs to a different dataset")
        retained = self.read_version(key, selection["version_id"], metadata_only=metadata_only)
        if selection["trust"] == "LOCAL":
            return retained
        packet_path = retained.root / "attestations" / (selection["attestation"] + ".json")
        packet = read_regular(packet_path, 128 * 1024)
        if hashlib.sha512(packet).hexdigest() != selection["attestation"]:
            raise ValueError("corpus attestation digest changed")
        from .custody import verify_corpus_version
        capability = verify_corpus_version(retained.root / "manifest.json", packet_path,
                                           expected_sha512=retained.id)
        capability.check_current()
        return RetainedVersion(retained.manifest, retained.manifest_bytes, retained.members,
                               retained.root, "AUTHORITATIVE", packet, capability)

    def select(self, key: str, identity: str, *, authoritative: bool = False,
               attestation_path: pathlib.Path | None = None,
               only_if_unset: bool = False) -> RetainedVersion:
        retained = self.read_version(key, identity)
        packet_hash = None
        packet = None
        capability = None
        if authoritative:
            if attestation_path is None:
                raise ValueError("authoritative corpus selection requires its detached checkpoint")
            packet = read_regular(pathlib.Path(attestation_path), 128 * 1024)
            packet_hash = hashlib.sha512(packet).hexdigest()
            packet_target = retained.root / "attestations" / (packet_hash + ".json")
            _write(packet_target, packet)
            from .custody import verify_corpus_version
            capability = verify_corpus_version(retained.root / "manifest.json", packet_target,
                                               expected_sha512=retained.id)
        elif attestation_path is not None:
            raise ValueError("local corpus selection does not admit authority material")
        selection = {"schema": "ki.voynich.corpus-selection.v1", "version": 1,
                     "dataset_key": key, "version_id": identity,
                     "trust": "AUTHORITATIVE" if authoritative else "LOCAL",
                     "attestation": packet_hash}
        with _lock(self.root, key):
            previous = self._selection(key)
            if only_if_unset and previous is not None:
                selected = self.selected(key)
                if selected is None:
                    raise ValueError("corpus selection disappeared")
                return selected
            # Reconstruct again immediately before admission; candidate bytes
            # never supply a root, policy, epoch floor, or authority key.
            latest = self.read_version(key, identity)
            if latest.manifest_bytes != retained.manifest_bytes or latest.members != retained.members:
                raise ValueError("corpus version changed before selection")
            guard = capability.publication_guard() if capability is not None else contextlib.nullcontext()
            with guard:
                if capability is not None:
                    capability.check_current()
                _write(self.root / "selections" / (dataset_key(key) + ".json"),
                       canonical(selection), replace=True)
        return RetainedVersion(retained.manifest, retained.manifest_bytes, retained.members,
                               retained.root, selection["trust"], packet, capability)


class CorpusSnapshot:
    """Owns the exact bytes delivered to one run, independent of later selections."""
    def __init__(self, on_capture: Callable[[dict, dict[str, bytes]], None] | None = None):
        self._versions: dict[str, RetainedVersion] = {}
        self._external: dict[str, bytes] = {}
        self._extra_members: dict[str, dict[str, bytes]] = {}
        self._derivations: set[str] = set()
        self._uses: list[dict] = []
        self._total = 0
        self._on_capture = on_capture
        self._closed = False

    def _capture(self, identity: dict, members: dict[str, bytes]) -> None:
        if self._closed:
            raise RuntimeError("corpus snapshot is closed")
        size = sum(len(value) for value in members.values())
        if self._total + size > MAX_SNAPSHOT_BYTES:
            raise ValueError("run corpus snapshot exceeds its retained byte budget")
        # The caller persists inputs before they are made available to computation.
        if self._on_capture is not None:
            self._on_capture(dict(identity), dict(members))
        self._total += size
        self._uses.append(identity)

    def retain(self, key: str, provider: Callable[[], RetainedVersion]) -> RetainedVersion:
        if key not in self._versions:
            retained = provider()
            retained.check_current()
            self._capture(retained.identity(), retained.evidence_members())
            self._versions[key] = retained
        retained = self._versions[key]
        retained.check_current()
        return retained

    def external(self, path: pathlib.Path, parser_identity: dict,
                 source_members: dict[str, bytes]) -> bytes:
        # Absolute path remains process-local; evidence identifies the bytes.
        locator = os.path.abspath(path)
        if locator not in self._external:
            raw = read_regular(pathlib.Path(path), MAX_RAW_BYTES)
            binding = {"schema": "ki.voynich.external-corpus.v1", "version": 1,
                       "trust": "LOCAL", "source_mode": "local-explicit-path",
                       "raw": record("raw/input", raw), "parser": parser_identity}
            manifest = canonical(binding)
            identity = {"dataset_key": "external", "version_id": hashlib.sha512(manifest).hexdigest(),
                        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                        "manifest_sha512": hashlib.sha512(manifest).hexdigest(),
                        "source_mode": "local-explicit-path", "trust": "LOCAL",
                        "derived": digest(raw),
                        "normalization_sha512": hashlib.sha512(canonical(parser_identity)).hexdigest()}
            members = {**source_members, "raw/input": raw, "manifest.json": manifest}
            self._capture(identity, members)
            self._extra_members[identity["version_id"]] = members
            self._external[locator] = raw
        return self._external[locator]

    def derivation(self, source_sha512: str, config: dict, raw: bytes) -> None:
        binding = {"schema": "ki.voynich.corpus-view.v1", "version": 1,
                   "source_sha512": version_id(source_sha512), "config": config,
                   "derived": record("derived/view.json", raw)}
        manifest = canonical(binding)
        identity_hash = hashlib.sha512(manifest).hexdigest()
        if identity_hash not in self._derivations:
            identity = {"dataset_key": "voynich-view", "version_id": identity_hash,
                        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                        "manifest_sha512": identity_hash, "source_mode": "retained-parse",
                        "trust": "LOCAL-DERIVATION", "derived": digest(raw),
                        "normalization_sha512": hashlib.sha512(canonical(config)).hexdigest()}
            members = {"manifest.json": manifest, "derived/view.json": raw}
            self._capture(identity, members)
            self._extra_members[identity_hash] = members
            self._derivations.add(identity_hash)

    def identity(self) -> dict:
        for retained in self._versions.values():
            retained.check_current()
        return {"schema": "ki.voynich.corpus-snapshot.v1", "version": 1,
                "datasets": [dict(value) for value in self._uses], "retained_bytes": self._total}

    def export(self, destination: pathlib.Path) -> dict:
        from .evidence_crypto import LocalCustody
        from .evidence_io import Directory
        destination = pathlib.Path(os.path.abspath(destination))
        custody = LocalCustody(forbidden_roots=(destination,))
        groups = {}
        for retained in self._versions.values():
            retained.check_current()
            groups[retained.id] = retained.evidence_members()
        groups.update(self._extra_members)
        index = self.identity()
        with Directory(destination, create=True, private=True):
            for identity, members in sorted(groups.items()):
                for name, raw in sorted(members.items()):
                    storage_name = hashlib.sha512(
                        (identity + "/" + member_name(name)).encode("utf-8")).hexdigest() + ".pqc"
                    custody.put(destination, storage_name, raw, namespace="voynich-corpus-snapshot-v1",
                                record_id=identity)
            binding = hashlib.sha512(canonical(index)).hexdigest()
            custody.put(destination, "snapshot.pqc", canonical(index),
                        namespace="voynich-corpus-snapshot-v1", record_id=binding)
        return {**index, "storage": "OWNER_ENCRYPTED", "snapshot_sha512": binding}

    def close(self) -> None:
        self._closed = True
        self._versions.clear()
        self._external.clear()
        self._extra_members.clear()
        self._derivations.clear()


class PrivateCorpusStore:
    """The owner-local encrypted store; no private corpus member is stored as plaintext."""
    def __init__(self, data_root: pathlib.Path):
        self.data_root = pathlib.Path(os.path.abspath(data_root))
        self.root = self.data_root / "private-datasets"
        self._custody_instance = None

    @property
    def custody(self):
        if self._custody_instance is None:
            from .evidence_crypto import LocalCustody
            from .paths import default_results_dir
            self._custody_instance = LocalCustody(
                forbidden_roots=(self.data_root, pathlib.Path(default_results_dir())))
        return self._custody_instance

    def _root(self, key: str, identity: str) -> pathlib.Path:
        return self.root / dataset_key(key) / version_id(identity)

    @staticmethod
    def _member(name: str) -> str:
        return "member-" + hashlib.sha512(member_name(name).encode("utf-8")).hexdigest() + ".pqc"

    def _get(self, directory: pathlib.Path, name: str, identity: str) -> bytes:
        return self.custody.get(directory, name, namespace="voynich-private-corpus-v1",
                                record_id=identity)

    def _put(self, directory: pathlib.Path, name: str, raw: bytes, identity: str) -> None:
        self.custody.put(directory, name, raw, namespace="voynich-private-corpus-v1",
                         record_id=identity)

    def read_version(self, key: str, identity: str, *, metadata_only: bool = False) -> RetainedVersion:
        root = self._root(key, identity)
        read_regular(root / "manifest.pqc", 4 * MAX_MANIFEST_BYTES)
        raw = self._get(root, "manifest.pqc", identity)
        if hashlib.sha512(raw).hexdigest() != identity:
            raise ValueError("private corpus manifest differs from its selected version")
        manifest = parse_canonical(raw)
        if manifest.get("dataset_key") != key or manifest.get("source_mode") not in (
                "local-import", "legacy-local-import"):
            raise ValueError("private corpus manifest belongs to a different dataset")
        if metadata_only:
            manifest_records(manifest)
            return RetainedVersion(manifest, raw, {}, root, private=True)
        members = {}
        for item in manifest_records(manifest):
            content = self._get(root, self._member(item["path"]), identity)
            if digest(content) != {name: item[name] for name in ("bytes", "sha256", "sha512")}:
                raise ValueError("private corpus member integrity changed")
            members[item["path"]] = content
        return RetainedVersion(manifest, raw, members, root, private=True)

    def publish(self, manifest: dict, members: dict[str, bytes]) -> RetainedVersion:
        records = manifest_records(manifest)
        if manifest["source_mode"] not in ("local-import", "legacy-local-import"):
            raise ValueError("private corpus publishing requires an explicit local import")
        if set(members) != {item["path"] for item in records}:
            raise ValueError("private corpus members differ from their manifest")
        for item in records:
            if digest(members[item["path"]]) != {name: item[name] for name in ("bytes", "sha256", "sha512")}:
                raise ValueError("private corpus member digest mismatch")
        raw = canonical(manifest)
        if len(raw) > MAX_MANIFEST_BYTES or sum(map(len, members.values())) + len(raw) > MAX_VERSION_BYTES:
            raise ValueError("private corpus exceeds its retained byte budget")
        identity = hashlib.sha512(raw).hexdigest()
        key = dataset_key(manifest["dataset_key"])
        root = self._root(key, identity)
        from .evidence_io import Directory
        with Directory(self.root, create=True, private=True):
            pass
        with _lock(self.root, key):
            with Directory(root.parent, create=True, private=True) as parent:
                names = [name for name in parent.names(maximum=MAX_VERSIONS + 1)
                         if _HEX512.fullmatch(name)]
                if len(names) >= MAX_VERSIONS and identity not in names:
                    raise ValueError("retained private corpus version count exceeds its bound")
            for name, content in sorted(members.items()):
                self._put(root, self._member(name), content, identity)
            self._put(root, "manifest.pqc", raw, identity)
        return self.read_version(key, identity)

    def versions(self, key: str) -> list[dict]:
        parent = self.root / dataset_key(key)
        try:
            safe_directory(parent)
        except FileNotFoundError:
            return []
        names = []
        for entry in parent.iterdir():
            if _HEX512.fullmatch(entry.name):
                names.append(entry.name)
                if len(names) > MAX_VERSIONS:
                    raise ValueError("private corpus version count exceeds its bound")
        result = []
        for identity in sorted(names):
            try:
                result.append(self.read_version(key, identity, metadata_only=True).identity())
            except FileNotFoundError:
                continue
        return result

    def _selection_identity(self, key: str) -> str:
        return hashlib.sha512(("voynich-private-selection-v1:" + dataset_key(key)).encode("ascii")).hexdigest()

    def _selection(self, key: str) -> dict | None:
        name = dataset_key(key) + ".pqc"
        directory = self.root / "selections"
        try:
            read_regular(directory / name, 512 * 1024)
        except FileNotFoundError:
            return None
        value = parse_canonical(self._get(directory, name, self._selection_identity(key)), 256 * 1024)
        if (set(value) != {"schema", "version", "dataset_key", "selection"}
                or value["schema"] != "ki.voynich.private-selection.v1"
                or value["version"] != 1 or value["dataset_key"] != key):
            raise ValueError("invalid private corpus selection")
        selection = value["selection"]
        if selection is None:
            return None
        if (not isinstance(selection, dict)
                or set(selection) != {"dataset_key", "version_id", "trust", "attestation"}
                or selection["dataset_key"] != key
                or selection["trust"] not in ("LOCAL", "AUTHORITATIVE")):
            raise ValueError("invalid private corpus selection")
        version_id(selection["version_id"])
        if selection["trust"] == "LOCAL" and selection["attestation"] is not None:
            raise ValueError("local private corpus cannot assert an attestation")
        if selection["trust"] == "AUTHORITATIVE":
            version_id(selection["attestation"])
        return selection

    def selected(self, key: str, *, metadata_only: bool = False) -> RetainedVersion | None:
        selection = self._selection(key)
        return None if selection is None else self.read_selection(key, selection, metadata_only=metadata_only)

    def read_selection(self, key: str, selection: dict, *, metadata_only: bool = False) -> RetainedVersion:
        retained = self.read_version(key, selection["version_id"], metadata_only=metadata_only)
        if selection["trust"] == "LOCAL":
            return retained
        packet_hash = version_id(selection["attestation"])
        packet = self._get(retained.root, "attestation-" + packet_hash + ".pqc", retained.id)
        if len(packet) > 128 * 1024 or hashlib.sha512(packet).hexdigest() != packet_hash:
            raise ValueError("private corpus checkpoint identity changed")
        from .custody import verify_statement
        capability = verify_statement("corpus-checkpoint", retained.manifest_bytes,
                                      json.loads(packet.decode("utf-8")), retained=False)
        if capability.statement_sha512 != retained.id:
            raise ValueError("private corpus checkpoint binds different bytes")
        capability.check_current()
        return RetainedVersion(retained.manifest, retained.manifest_bytes, retained.members,
                               retained.root, "AUTHORITATIVE", packet, capability, True)

    def select(self, key: str, identity: str, *, authoritative: bool = False,
               attestation_path: pathlib.Path | None = None,
               only_if_unset: bool = False) -> RetainedVersion:
        retained = self.read_version(key, identity)
        packet = None
        packet_hash = None
        capability = None
        if authoritative:
            if attestation_path is None:
                raise ValueError("authoritative private corpus requires its detached checkpoint")
            packet = read_regular(pathlib.Path(attestation_path), 128 * 1024)
            packet_hash = hashlib.sha512(packet).hexdigest()
            from .custody import verify_statement
            capability = verify_statement("corpus-checkpoint", retained.manifest_bytes,
                                          json.loads(packet.decode("utf-8")), retained=False)
            if capability.statement_sha512 != retained.id:
                raise ValueError("private corpus checkpoint binds different bytes")
            self._put(retained.root, "attestation-" + packet_hash + ".pqc", packet, retained.id)
        elif attestation_path is not None:
            raise ValueError("local private corpus selection does not admit authority material")
        selection = {"dataset_key": key, "version_id": identity,
                     "trust": "AUTHORITATIVE" if authoritative else "LOCAL",
                     "attestation": packet_hash}
        with _lock(self.root, key):
            if only_if_unset and self._selection(key) is not None:
                selected = self.selected(key)
                if selected is None:
                    raise ValueError("private corpus selection disappeared")
                return selected
            guard = capability.publication_guard() if capability is not None else contextlib.nullcontext()
            with guard:
                if capability is not None:
                    capability.check_current()
                self._put(self.root / "selections", dataset_key(key) + ".pqc",
                          canonical({"schema": "ki.voynich.private-selection.v1", "version": 1,
                                     "dataset_key": key, "selection": selection}),
                          self._selection_identity(key))
        return RetainedVersion(retained.manifest, retained.manifest_bytes, retained.members,
                               retained.root, selection["trust"], packet, capability, True)

    def deactivate(self, key: str) -> None:
        if self._selection(key) is None:
            return
        with _lock(self.root, key):
            self._put(self.root / "selections", dataset_key(key) + ".pqc",
                      canonical({"schema": "ki.voynich.private-selection.v1", "version": 1,
                                 "dataset_key": key, "selection": None}),
                      self._selection_identity(key))
