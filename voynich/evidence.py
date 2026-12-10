"""Exact, bounded research evidence; scientific outcomes never imply authority."""
from __future__ import annotations

import base64
import hashlib
import json
import struct
from collections.abc import Mapping
import contextvars
import dataclasses
from datetime import datetime, timezone
import importlib.metadata
import io
import marshal
import os
from pathlib import Path
import random
import sys
import threading
import time
import zipfile

from . import evidence_io as storage
from .evidence_crypto import LocalCustody

SCHEMA = "ki.voynich.run-evidence.v1"
VERSION = 1
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_NODES = 2_000_000
MAX_DEPTH = 64
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_RUN_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_EXPERIMENT_BYTES = 128 * 1024 * 1024
MAX_EVENT_BYTES = 1024 * 1024
MAX_EVENT_COUNT = 131072
MAX_JOURNAL_BYTES = 64 * 1024 * 1024
JOURNAL_SEGMENT_BYTES = 1024 * 1024
MAX_JOURNAL_SEGMENTS = MAX_JOURNAL_BYTES // JOURNAL_SEGMENT_BYTES + 1
MAX_ACTIVE_RUNS = 2
MAX_RETAINED_RUNS = 512
UNSIGNED = "unsigned_user_local"


class EvidenceError(ValueError):
    """An exact retained record cannot be admitted or reproduced."""


class EvidenceLimit(EvidenceError):
    """A bounded operation was rejected without discarding retained work."""


def digests(data: bytes) -> dict:
    if not isinstance(data, bytes):
        raise TypeError("Evidence digest input must be exact bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "sha512": hashlib.sha512(data).hexdigest()}


def canonical(value) -> bytes:
    data = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("ascii")
    if len(data) > MAX_DOCUMENT_BYTES:
        raise EvidenceLimit("Research evidence document exceeds 64 MiB")
    return data


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("Duplicate evidence object field")
        result[key] = value
    return result


def parse_canonical(data: bytes):
    if not isinstance(data, bytes) or not data or len(data) > MAX_DOCUMENT_BYTES:
        raise EvidenceLimit("Evidence document is empty or exceeds its bound")
    def reject_constant(value):
        raise EvidenceError("Non-finite JSON number is not an exact evidence value")
    value = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                       parse_constant=reject_constant)
    if canonical(value) != data:
        raise EvidenceError("Evidence document differs from its canonical bytes")
    return value


def exact_value(value):
    """Encode Python scientific values without losing IEEE-754 or integer bits."""
    count = 0
    def encode(item, depth):
        nonlocal count
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise EvidenceLimit("Research value exceeds structural bounds")
        if item is None or type(item) in (bool, str):
            return item
        if type(item) is int:
            if item.bit_length() > 4096:
                raise EvidenceLimit("Research integer exceeds its bound")
            return {"type": "integer", "decimal": str(item)}
        if type(item) is float:
            return {"type": "float64", "bits": struct.pack(">d", item).hex()}
        if isinstance(item, bytes):
            return {"type": "bytes", "base64": base64.b64encode(item).decode("ascii")}
        if isinstance(item, (list, tuple)):
            return {"type": "tuple" if isinstance(item, tuple) else "list",
                    "items": [encode(entry, depth + 1) for entry in item]}
        if isinstance(item, Mapping):
            if all(isinstance(key, str) for key in item):
                return {"type": "object", "items": [
                    [key, encode(value, depth + 1)] for key, value in item.items()]}
            return {"type": "mapping", "items": [
                [encode(key, depth + 1), encode(value, depth + 1)]
                for key, value in item.items()]}
        if type(item).__module__.startswith("numpy"):
            import numpy as np
            if isinstance(item, (np.ndarray, np.generic)):
                array = np.asarray(item)
                if array.dtype.hasobject or array.dtype.fields is not None or array.dtype.kind not in "biufc":
                    raise EvidenceError("Only numeric NumPy values may enter exact research evidence")
                raw = array.tobytes(order="C")
                if len(raw) > MAX_MEMBER_BYTES or array.ndim > 16:
                    raise EvidenceLimit("NumPy research value exceeds its bound")
                return {"type": "numpy-scalar" if isinstance(item, np.generic) else "ndarray",
                        "dtype": array.dtype.str, "shape": list(array.shape),
                        "base64": base64.b64encode(raw).decode("ascii")}
        raise EvidenceError("Unsupported research value type: " + type(item).__name__)
    return encode(value, 0)


def restore_value(value):
    count = 0
    def decode(item, depth):
        nonlocal count
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise EvidenceLimit("Restored research value exceeds structural bounds")
        if item is None or type(item) in (bool, str):
            return item
        if not isinstance(item, dict) or type(item.get("type")) is not str:
            raise EvidenceError("Malformed exact research value")
        kind = item["type"]
        if kind == "integer" and set(item) == {"type", "decimal"}:
            text = item["decimal"]
            if not isinstance(text, str) or len(text) > 1235:
                raise EvidenceError("Malformed exact research integer")
            result = int(text)
            if str(result) != text or result.bit_length() > 4096:
                raise EvidenceError("Noncanonical exact research integer")
            return result
        if kind == "float64" and set(item) == {"type", "bits"}:
            text = item["bits"]
            if not isinstance(text, str) or len(text) != 16:
                raise EvidenceError("Malformed exact research float")
            raw = bytes.fromhex(text)
            if raw.hex() != text:
                raise EvidenceError("Noncanonical exact research float")
            return struct.unpack(">d", raw)[0]
        if kind == "bytes" and set(item) == {"type", "base64"}:
            text = item["base64"]
            if not isinstance(text, str):
                raise EvidenceError("Malformed exact byte value")
            raw = base64.b64decode(text, validate=True)
            if base64.b64encode(raw).decode("ascii") != text:
                raise EvidenceError("Noncanonical exact byte value")
            return raw
        if kind in ("list", "tuple") and set(item) == {"type", "items"}:
            if not isinstance(item["items"], list):
                raise EvidenceError("Malformed exact research sequence")
            result = [decode(entry, depth + 1) for entry in item["items"]]
            return tuple(result) if kind == "tuple" else result
        if kind == "object" and set(item) == {"type", "items"}:
            if not isinstance(item["items"], list):
                raise EvidenceError("Malformed exact research object")
            result = {}
            for pair in item["items"]:
                if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str):
                    raise EvidenceError("Malformed exact research object entry")
                key, value = pair
                if key in result:
                    raise EvidenceError("Duplicate exact research object field")
                result[key] = decode(value, depth + 1)
            return result
        if kind == "mapping" and set(item) == {"type", "items"}:
            if not isinstance(item["items"], list):
                raise EvidenceError("Malformed exact research mapping")
            result = {}
            for pair in item["items"]:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise EvidenceError("Malformed exact research mapping entry")
                key = decode(pair[0], depth + 1)
                if not isinstance(key, (str, int, float, bool, bytes, tuple, type(None))) or key in result:
                    raise EvidenceError("Duplicate or unsupported research mapping key")
                result[key] = decode(pair[1], depth + 1)
            return result
        if kind in ("ndarray", "numpy-scalar") and set(item) == {"type", "dtype", "shape", "base64"}:
            import numpy as np
            shape = item["shape"]
            if not isinstance(shape, list) or len(shape) > 16 or any(type(n) is not int or n < 0 for n in shape):
                raise EvidenceError("Malformed NumPy evidence shape")
            if not isinstance(item["dtype"], str) or len(item["dtype"]) > 32:
                raise EvidenceError("Malformed NumPy evidence dtype")
            dtype = np.dtype(item["dtype"])
            if dtype.hasobject or dtype.fields is not None or dtype.kind not in "biufc" or not 0 < dtype.itemsize <= 32:
                raise EvidenceError("Unsupported NumPy evidence dtype")
            size = dtype.itemsize
            for dimension in shape:
                size *= dimension
                if size > MAX_MEMBER_BYTES:
                    raise EvidenceLimit("NumPy evidence allocation exceeds its bound")
            text = item["base64"]
            if not isinstance(text, str) or len(text) > ((MAX_MEMBER_BYTES + 2) // 3) * 4:
                raise EvidenceLimit("NumPy byte encoding exceeds its bound")
            raw = base64.b64decode(text, validate=True)
            if len(raw) != size or base64.b64encode(raw).decode("ascii") != text:
                raise EvidenceError("NumPy evidence byte identity is inconsistent")
            array = np.frombuffer(raw, dtype=dtype).copy().reshape(shape)
            if kind == "numpy-scalar":
                if shape:
                    raise EvidenceError("NumPy scalar must have scalar shape")
                return array[()]
            return array
        raise EvidenceError("Unsupported exact research value encoding")
    return decode(value, 0)


_CURRENT = contextvars.ContextVar("voynich_run_evidence", default=None)
_SEARCH_FIELDS = (
    "n_states", "n_tokens", "iterations", "restarts", "t_start", "t_end",
    "p_swap", "seed", "locked_letters", "init_key", "allow_nulls", "progress_every",
    "restart", "it", "iters_done", "restarts_done", "stopped", "key", "best_key",
    "global_best_key", "score", "best_score", "global_best_score", "best_codes",
    "global_best_codes", "temp", "cooling", "movable_idx",
)


def current():
    return _CURRENT.get()


def record_value(role: str, value):
    recorder = current()
    if recorder is not None:
        return recorder.value(role, value)
    return None


def record_bytes(role: str, value: bytes, metadata: dict | None = None):
    recorder = current()
    if recorder is not None:
        reference = recorder.blob(value)
        recorder.event(role, {"member": reference, "metadata": metadata or {}})
        return reference
    return None


def numpy_rng(seed, role: str):
    import numpy as np
    generator = np.random.default_rng(seed)
    record_value("rng-initial", {"role": role, "requested_seed": seed,
        "library": "numpy", "version": np.__version__,
        "generator": type(generator.bit_generator).__name__,
        "state": generator.bit_generator.state})
    return generator


def python_rng(seed, role: str):
    generator = random.Random(seed)
    record_value("rng-initial", {"role": role, "requested_seed": seed,
        "library": "python.random", "version": sys.version,
        "generator": "Random", "state": generator.getstate()})
    return generator


def search_snapshot(role: str, values: dict):
    recorder = current()
    if recorder is None:
        return
    payload = {"role": role}
    for name in _SEARCH_FIELDS:
        if name in values:
            payload[name] = values[name]
    generator = values.get("rng")
    if generator is not None:
        payload["rng_state"] = generator.bit_generator.state
    recorder.value("search-checkpoint", payload)


def anneal_result(result):
    recorder = current()
    if recorder is not None:
        recorder.value("anneal-result", {
            "best_key": result.best_key, "best_score": result.best_score,
            "history": result.history, "iterations_done": result.iterations_done,
            "restarts_done": result.restarts_done, "stopped_early": result.stopped_early,
            "elapsed_sec": result.elapsed_sec})
    return result


def _safe_relative(value):
    if not isinstance(value, str) or not value or len(value) > 1024 or value.startswith("/"):
        raise EvidenceError("Evidence member path is invalid")
    if "\\" in value or ":" in value or "\0" in value:
        raise EvidenceError("Evidence member path is ambiguous")
    for part in value.split("/"):
        storage._name(part)
    return value


def _reference(value):
    if not isinstance(value, dict) or set(value) != {"bytes", "sha256", "sha512"}:
        raise EvidenceError("Malformed retained byte identity")
    if type(value["bytes"]) is not int or not 0 <= value["bytes"] <= MAX_MEMBER_BYTES:
        raise EvidenceLimit("Retained member exceeds its bound")
    for name, length in (("sha256", 64), ("sha512", 128)):
        text = value[name]
        if not isinstance(text, str) or len(text) != length or any(c not in "0123456789abcdef" for c in text):
            raise EvidenceError("Malformed retained member digest")
    return value


def _custody(root: Path):
    return LocalCustody(forbidden_roots=(root, root.parent))


def _read_object(root: Path, reference):
    _reference(reference)
    data = _custody(root).get(root / "objects", reference["sha512"],
                             namespace="voynich-run-objects-v1", record_id=root.name)
    if digests(data) != reference:
        raise EvidenceError("Retained research object changed")
    return data


def _parse_journal(data: bytes):
    if len(data) > MAX_JOURNAL_BYTES:
        raise EvidenceLimit("Research journal exceeds its byte bound")
    previous = None
    events = []
    for line in data.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            raise EvidenceError("Research journal ends in an interrupted record")
        if len(line) > MAX_EVENT_BYTES or len(events) >= MAX_EVENT_COUNT:
            raise EvidenceLimit("Research journal exceeds its bound")
        event = parse_canonical(line[:-1])
        if (not isinstance(event, dict)
                or set(event) != {"index", "previous_sha512", "kind", "value"}
                or type(event["index"]) is not int or event["index"] != len(events)
                or event["previous_sha512"] != previous
                or not isinstance(event["kind"], str) or not 0 < len(event["kind"]) <= 128):
            raise EvidenceError("Research event chain is incomplete or changed")
        _reference(event["value"])
        previous = hashlib.sha512(line[:-1]).hexdigest()
        events.append(event)
    return events, previous


def _journal(root: Path):
    vault = _custody(root)
    with storage.Directory(root / "journal", private=True) as directory:
        names = directory.names(maximum=MAX_JOURNAL_SEGMENTS)
    chunks = []
    for index, name in enumerate(names):
        if name != f"{index:08d}":
            raise EvidenceError("Encrypted journal segment is missing or out of order")
        chunk = vault.get(root / "journal", name,
                          namespace="voynich-run-journal-v1", record_id=root.name)
        if not chunk or len(chunk) > JOURNAL_SEGMENT_BYTES:
            raise EvidenceError("Encrypted journal segment has invalid length")
        chunks.append(chunk)
    data = b"".join(chunks)
    events, head = _parse_journal(data)
    return data, events, head, chunks


def read_state(root: Path, *, with_result=False):
    root = storage.absolute(root)
    data = _custody(root).get(root, "state.json",
                             namespace="voynich-run-state-v1", record_id=root.name)
    state = parse_canonical(data)
    if (not isinstance(state, dict)
            or set(state) != {"schema", "version", "run", "result", "journal_count", "journal_sha512"}
            or state["schema"] != "ki.voynich.run-state.v2" or state["version"] != 2
            or type(state["journal_count"]) is not int
            or not 0 <= state["journal_count"] <= MAX_EVENT_COUNT):
        raise EvidenceError("Unsupported encrypted run state")
    run = restore_value(state["run"])
    if not isinstance(run, dict):
        raise EvidenceError("Retained run is not an object")
    run["result_ref"] = state["result"]
    run["result"] = None
    if state["result"] is not None:
        _reference(state["result"])
        if with_result:
            run["result"] = restore_value(parse_canonical(_read_object(root, state["result"])))
    return run, state


class Recorder:
    def __init__(self, root: Path, *, create=False):
        self.root = storage.absolute(root)
        self.lock = threading.RLock()
        self._context_token = None
        self._owner = None
        self._vault = _custody(self.root)
        try:
            with storage.Directory(self.root, create=create, private=True) as directory:
                self._owner = storage.FileLock(directory, "owner.lock", blocking=False)
            with storage.Directory(self.root / "journal", create=create, private=True):
                pass
            with storage.Directory(self.root / "objects", create=create, private=True) as directory:
                names = directory.names(maximum=MAX_MEMBERS + 1)
            self._objects = {}
            self._total = 0
            for name in names:
                if len(name) != 128 or any(c not in "0123456789abcdef" for c in name):
                    raise EvidenceError("Unexpected retained research object")
                data = self._vault.get(self.root / "objects", name,
                    namespace="voynich-run-objects-v1", record_id=self.root.name)
                if hashlib.sha512(data).hexdigest() != name:
                    raise EvidenceError("Encrypted immutable research object changed")
                self._objects[name] = len(data)
                self._total += len(data)
            if len(self._objects) > MAX_MEMBERS or self._total > MAX_RUN_BYTES:
                raise EvidenceLimit("Retained run already exceeds its storage bound")
            data, events, self._head, chunks = _journal(self.root)
            self._sequence = len(events)
            self._journal_bytes = len(data)
            self._journal_segments = len(chunks)
            self._journal_tail = chunks[-1] if chunks else b""
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        if self._context_token is not None:
            raise EvidenceError("Evidence context cannot be entered twice")
        self._context_token = _CURRENT.set(self)
        return self

    def __exit__(self, *_):
        if self._context_token is not None:
            _CURRENT.reset(self._context_token)
            self._context_token = None

    def close(self):
        with self.lock:
            if self._owner is not None:
                self._owner.close()
                self._owner = None

    def blob(self, data: bytes):
        if not isinstance(data, bytes) or len(data) > MAX_MEMBER_BYTES:
            raise EvidenceLimit("Research member exceeds 64 MiB")
        reference = digests(data)
        with self.lock:
            if reference["sha512"] in self._objects:
                existing = _read_object(self.root, reference)
                if existing != data:
                    raise EvidenceError("An immutable research object changed")
            else:
                if len(self._objects) >= MAX_MEMBERS or self._total + len(data) > MAX_RUN_BYTES:
                    raise EvidenceLimit("Run storage is full; all prior research remains retained")
                encrypted = self._vault.seal(data, namespace="voynich-run-objects-v1",
                    record_id=self.root.name, path=reference["sha512"])
                with storage.Directory(self.root / "objects", private=True) as directory:
                    directory.write_new(reference["sha512"], encrypted)
                self._objects[reference["sha512"]] = len(data)
                self._total += len(data)
        return reference

    def event(self, kind: str, value):
        if not isinstance(kind, str) or not kind or len(kind) > 128:
            raise EvidenceError("Invalid research event kind")
        with self.lock:
            reference = self.blob(canonical(exact_value(value)))
            body = {"index": self._sequence, "previous_sha512": self._head,
                    "kind": kind, "value": reference}
            encoded = canonical(body)
            line = encoded + b"\n"
            if (len(line) > MAX_EVENT_BYTES or self._sequence >= MAX_EVENT_COUNT
                    or self._journal_bytes + len(line) > MAX_JOURNAL_BYTES):
                raise EvidenceLimit("Research journal capacity has been reached")
            if not self._journal_segments or len(self._journal_tail) + len(line) > JOURNAL_SEGMENT_BYTES:
                index = self._journal_segments
                segment = line
                new_segment = True
            else:
                index = self._journal_segments - 1
                segment = self._journal_tail + line
                new_segment = False
            if index >= MAX_JOURNAL_SEGMENTS:
                raise EvidenceLimit("Research journal segment capacity has been reached")
            self._vault.put(self.root / "journal", f"{index:08d}", segment,
                namespace="voynich-run-journal-v1", record_id=self.root.name)
            self._journal_segments += int(new_segment)
            self._journal_tail = segment
            self._journal_bytes += len(line)
            self._sequence += 1
            self._head = hashlib.sha512(encoded).hexdigest()
            return reference

    def value(self, role: str, value):
        return self.event(role, value)

    def capture_corpus(self, identity: dict, members: dict[str, bytes]):
        if not isinstance(identity, dict) or not isinstance(members, dict) or len(members) > 128:
            raise EvidenceLimit("Corpus capture exceeds its member bound")
        captured = []
        with self.lock:
            for name, data in members.items():
                _safe_relative(name)
                captured.append({"name": name, **self.blob(data)})
            self.event("corpus-input", {"identity": identity, "members": captured})

    def prepare_state(self, run: dict):
        with self.lock:
            payload = {key: value for key, value in run.items()
                       if not key.startswith("_")
                       and key not in {"stop_event", "thread", "recorder", "result", "result_ref"}}
            result_ref = run.get("result_ref")
            if run.get("result") is not None:
                result_ref = self.blob(canonical(exact_value(run["result"])))
                run["result_ref"] = result_ref
            state = {"schema": "ki.voynich.run-state.v2", "version": 2,
                     "run": exact_value(payload), "result": result_ref,
                     "journal_count": self._sequence, "journal_sha512": self._head}
            return self._vault.seal(canonical(state), namespace="voynich-run-state-v1",
                record_id=self.root.name, path="state.json")

    def commit_state(self, encrypted: bytes):
        with self.lock, storage.Directory(self.root, private=True) as directory:
            directory.replace("state.json", encrypted)

    def persist(self, run: dict):
        with self.lock:
            self.commit_state(self.prepare_state(run))

    def capture_build(self):
        source = (Path(sys._MEIPASS) / "research-source"
                  if getattr(sys, "frozen", False) else Path(__file__).absolute().parent.parent)
        package = source / "voynich"
        files = []
        missing = []
        for folder in (package, package / "webapp"):
            try:
                with storage.Directory(folder) as directory:
                    names = directory.names(maximum=512)
            except (OSError, ValueError) as error:
                missing.append({"path": str(folder.relative_to(source)), "reason": type(error).__name__})
                continue
            for name in names:
                if name.endswith(".py"):
                    path = folder / name
                    raw = storage.read_regular(path, MAX_MEMBER_BYTES)
                    files.append({"path": path.relative_to(source).as_posix(), **self.blob(raw)})
        required = ("pyproject.toml", "requirements.txt", "requirements.lock",
                    "build-requirements.lock", "electron/package-lock.json",
                    "native/custody/Cargo.lock", "native/custody/rust-toolchain.toml",
                    "data/corpus-manifest.json", "voynich/corpus-manifest.json",
                    "voynich/build_identity.json", "voynich/public_transport.mjs")
        for relative in required:
            try:
                raw = storage.read_regular(source / relative, MAX_MEMBER_BYTES)
                files.append({"path": relative, **self.blob(raw)})
            except (OSError, ValueError) as error:
                missing.append({"path": relative, "reason": type(error).__name__})
        code = []
        for name, module in sorted(tuple(sys.modules.items())):
            if name == "voynich" or name.startswith("voynich."):
                for attribute, value in sorted(vars(module).items()):
                    if callable(value) and getattr(value, "__module__", None) == name:
                        compiled = getattr(value, "__code__", None)
                        if compiled is not None:
                            code.append({"name": name + "." + attribute,
                                         **self.blob(marshal.dumps(compiled))})
        versions = {}
        for distribution in ("numpy", "Flask", "Werkzeug", "waitress", "pyinstaller", "cryptography", "cffi"):
            try:
                versions[distribution] = importlib.metadata.version(distribution)
            except importlib.metadata.PackageNotFoundError:
                versions[distribution] = None
        runtime = {"python": sys.version, "implementation": sys.implementation.name,
                   "cache_tag": sys.implementation.cache_tag, "platform": sys.platform,
                   "frozen": bool(getattr(sys, "frozen", False)), "packages": versions}
        executable = Path(os.path.realpath(sys.executable))
        try:
            with storage.Directory(executable.parent) as directory:
                fd = directory.open(executable.name)
                try:
                    before = storage.identity(os.fstat(fd))
                    if before[2] > MAX_RUN_BYTES:
                        raise EvidenceLimit("Runtime binary identity exceeds its byte bound")
                    sha256, sha512 = hashlib.sha256(), hashlib.sha512()
                    length = 0
                    while True:
                        block = os.read(fd, 1024 * 1024)
                        if not block:
                            break
                        length += len(block)
                        if length > before[2]:
                            raise EvidenceError("Runtime file grew during identity capture")
                        sha256.update(block)
                        sha512.update(block)
                    if storage.identity(os.fstat(fd)) != before or length != before[2]:
                        raise EvidenceError("Runtime file changed during identity capture")
                finally:
                    os.close(fd)
            runtime["on_disk_binary"] = {"name": executable.name, "bytes": length,
                "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest(),
                "object_retained": False, "scope": "retained installed binary identity; not a claim of a measured packaged workflow"}
        except (OSError, ValueError) as error:
            runtime["binary_identity_error"] = type(error).__name__
        self.event("build-source", {"source_files": files, "loaded_code": code,
            "runtime": runtime, "missing": missing, "complete": not missing,
            "authority": UNSIGNED})


def retain_struct(role: str, value):
    if current() is None:
        return None
    if dataclasses.is_dataclass(value):
        fields = {field.name: getattr(value, field.name) for field in dataclasses.fields(value)}
    elif hasattr(value, "__dict__"):
        fields = dict(vars(value))
    else:
        raise EvidenceError("Scientific input structure has no retainable data fields")
    return record_value(role, {"class": type(value).__module__ + "." + type(value).__name__,
                               "fields": fields})


_TERMINAL = frozenset(("done", "stopped", "error", "interrupted", "cancelled", "rejected"))
_KINDS = frozenset(("solve", "benchmark", "sweep", "diagnostics"))
_FLAT_RESERVED = frozenset(("manifest.json", "attestation.json"))


def _validated_state(data):
    state = parse_canonical(data)
    if (not isinstance(state, dict)
            or set(state) != {"schema", "version", "run", "result", "journal_count", "journal_sha512"}
            or state["schema"] != "ki.voynich.run-state.v2" or state["version"] != 2
            or type(state["journal_count"]) is not int
            or not 0 <= state["journal_count"] <= MAX_EVENT_COUNT):
        raise EvidenceError("Unsupported retained run state")
    run = restore_value(state["run"])
    if (not isinstance(run, dict) or type(run.get("id")) is not int
            or not 0 < run["id"] < 2**53 or run.get("kind") not in _KINDS
            or run.get("status") not in _TERMINAL | {"running"}
            or not isinstance(run.get("config"), dict)
            or not isinstance(run.get("progress"), dict)
            or not isinstance(run.get("history"), list)
            or not isinstance(run.get("started"), str)
            or not isinstance(run.get("error"), (str, type(None)))):
        raise EvidenceError("Run state has invalid identity, scope or outcome")
    if state["result"] is not None:
        _reference(state["result"])
    return run, state


def _verify_references(value, inventory):
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise EvidenceLimit("Research reference graph exceeds its bound")
        if isinstance(item, dict):
            if {"bytes", "sha256", "sha512"} <= set(item) and item.get("object_retained") is not False:
                ref = _reference({key: item[key] for key in ("bytes", "sha256", "sha512")})
                if inventory.get("objects/" + ref["sha512"]) != ref:
                    raise EvidenceError("Evidence refers to an omitted or changed retained byte object")
            pending.extend((value, depth + 1) for value in item.values())
        elif isinstance(item, (tuple, list)):
            pending.extend((value, depth + 1) for value in item)


def _reconstruct(records, reader):
    if not isinstance(records, list) or not 2 <= len(records) <= MAX_MEMBERS + 2:
        raise EvidenceLimit("Evidence inventory exceeds its member bound")
    inventory = {}
    total = 0
    names = []
    for row in records:
        if not isinstance(row, dict) or set(row) != {"path", "bytes", "sha256", "sha512"}:
            raise EvidenceError("Malformed evidence inventory entry")
        path = _safe_relative(row["path"])
        if path not in {"state.json", "events.jsonl"}:
            pieces = path.split("/")
            if (len(pieces) != 2 or pieces[0] != "objects"
                    or len(pieces[1]) != 128 or any(c not in "0123456789abcdef" for c in pieces[1])):
                raise EvidenceError("Unknown plaintext evidence member")
        if path in inventory:
            raise EvidenceError("Duplicate evidence inventory path")
        reference = _reference({key: row[key] for key in ("bytes", "sha256", "sha512")})
        if path.startswith("objects/") and path.split("/")[1] != reference["sha512"]:
            raise EvidenceError("Research object name does not identify its exact bytes")
        total += reference["bytes"]
        if total > MAX_RUN_BYTES + MAX_JOURNAL_BYTES + MAX_DOCUMENT_BYTES:
            raise EvidenceLimit("Portable experiment exceeds its total plaintext bound")
        inventory[path] = reference
        names.append(path)
    if names != sorted(names) or not {"state.json", "events.jsonl"} <= inventory.keys():
        raise EvidenceError("Evidence inventory is noncanonical or missing its run state")
    for path in names:
        data = reader(path)
        if digests(data) != inventory[path]:
            raise EvidenceError("Portable experiment member differs from its retained identity")
    state_bytes = reader("state.json")
    run, state = _validated_state(state_bytes)
    events_bytes = reader("events.jsonl")
    events, head = _parse_journal(events_bytes)
    if state["journal_count"] != len(events) or state["journal_sha512"] != head:
        raise EvidenceError("Run state does not bind the complete retained event journal")
    if state["result"] is not None and inventory.get("objects/" + state["result"]["sha512"]) != state["result"]:
        raise EvidenceError("Run result is absent from the complete retained inventory")
    kinds = {}
    build = []
    corpus_inputs = []
    held_out = []
    random_sources = []
    raw_outcomes = []
    build_complete = False
    for event in events:
        path = "objects/" + event["value"]["sha512"]
        if inventory.get(path) != event["value"]:
            raise EvidenceError("Journal refers to an absent event value")
        value = restore_value(parse_canonical(reader(path)))
        _verify_references(value, inventory)
        kind = event["kind"]
        kinds[kind] = kinds.get(kind, 0) + 1
        if kind == "build-source":
            build.append(event["index"])
            if isinstance(value, dict):
                build_complete = bool(value.get("complete") and not value.get("missing")
                    and isinstance(value.get("runtime"), dict)
                    and "on_disk_binary" in value["runtime"])
        if kind == "corpus-input":
            corpus_inputs.append(event["index"])
        if "split" in kind or "held-out" in kind or "heldout" in kind:
            held_out.append(event["index"])
        if kind == "rng-initial":
            random_sources.append(event["index"])
        if kind.endswith("outcome") or kind == "anneal-result" or "raw-result" in kind:
            raw_outcomes.append(event["index"])
    result_scope = "partial_or_failed" if run["status"] != "done" else "completed_requested_run"
    return {
        "schema": SCHEMA, "version": VERSION,
        "run_id": run["id"], "kind": run["kind"], "status": run["status"],
        "started": run["started"], "closed": run.get("closed"),
        "origin": run.get("origin"), "provenance_scope": run.get("provenance_scope", "captured"),
        "configuration": exact_value(run["config"]),
        "requested_status_scope": result_scope,
        "scientific_validity": False,
        "authority_scope": "Signatures authenticate exact retained research bytes; scientific criteria remain in the recorded outcomes.",
        "journal": {"count": len(events), "head_sha512": head, **digests(events_bytes)},
        "result": state["result"],
        "capture": {"build_events": build, "corpus_events": corpus_inputs,
                    "held_out_events": held_out, "rng_events": random_sources,
                    "raw_outcome_events": raw_outcomes, "event_kind_counts": kinds,
                    "source_capture_complete": build_complete},
        "members": records,
    }


@dataclasses.dataclass
class Snapshot:
    recorder: Recorder
    manifest: dict
    manifest_bytes: bytes
    state_bytes: bytes
    journal_bytes: bytes
    publication: dict | None

    def read(self, path: str):
        if path == "state.json":
            return self.state_bytes
        if path == "events.jsonl":
            return self.journal_bytes
        for row in self.manifest["members"]:
            if row["path"] == path:
                return _read_object(self.recorder.root, {key: row[key] for key in ("bytes", "sha256", "sha512")})
        raise EvidenceError("Requested member is outside the complete evidence inventory")

    def check_current(self):
        current = self.recorder._vault.get(self.recorder.root, "state.json",
            namespace="voynich-run-state-v1", record_id=self.recorder.root.name)
        journal, _, _, _ = _journal(self.recorder.root)
        with storage.Directory(self.recorder.root / "objects", private=True) as directory:
            names = directory.names(maximum=MAX_MEMBERS + 1)
        expected = [row["path"].split("/")[1] for row in self.manifest["members"]
                    if row["path"].startswith("objects/")]
        if current != self.state_bytes or journal != self.journal_bytes or names != expected:
            raise EvidenceError("Research evidence changed during custody")
        for row in self.manifest["members"]:
            if digests(self.read(row["path"])) != {key: row[key] for key in ("bytes", "sha256", "sha512")}:
                raise EvidenceError("Research member changed during custody")

    def result(self):
        reference = self.manifest["result"]
        return None if reference is None else restore_value(parse_canonical(self.read("objects/" + reference["sha512"])))


def snapshot(recorder: Recorder):
    with recorder.lock:
        state_bytes = recorder._vault.get(recorder.root, "state.json",
            namespace="voynich-run-state-v1", record_id=recorder.root.name)
        journal, _, _, _ = _journal(recorder.root)
        records = [{"path": "state.json", **digests(state_bytes)},
                   {"path": "events.jsonl", **digests(journal)}]
        for name in sorted(recorder._objects):
            data = recorder._vault.get(recorder.root / "objects", name,
                namespace="voynich-run-objects-v1", record_id=recorder.root.name)
            reference = digests(data)
            if reference["sha512"] != name or reference["bytes"] != recorder._objects[name]:
                raise EvidenceError("Encrypted run object identity changed")
            records.append({"path": "objects/" + name, **reference})
        records.sort(key=lambda row: row["path"])
        provisional = Snapshot(recorder, {"members": records}, b"", state_bytes, journal, None)
        manifest = _reconstruct(records, provisional.read)
        provisional.manifest = manifest
        provisional.manifest_bytes = canonical(manifest)
        try:
            publication = parse_canonical(recorder._vault.get(recorder.root, "publication.json",
                namespace="voynich-run-publication-v1", record_id=recorder.root.name))
        except FileNotFoundError:
            publication = None
        if publication is not None:
            _publication_shape(publication, provisional.manifest_bytes)
        provisional.publication = publication
        provisional.check_current()
        return provisional


def _publication_shape(publication, manifest_bytes):
    if (not isinstance(publication, dict)
            or set(publication) != {"schema", "version", "purpose", "statement", "attestation"}
            or publication["schema"] != "ki.voynich.evidence-publication.v1"
            or publication["version"] != 1 or publication["purpose"] != "research-evidence"
            or publication["statement"] != digests(manifest_bytes)
            or not isinstance(publication["attestation"], dict)):
        raise EvidenceError("Published evidence context or manifest bytes changed")


def publication_capability(manifest_bytes: bytes, publication: dict, *, retained=False):
    from .custody import verify_statement
    _publication_shape(publication, manifest_bytes)
    return verify_statement("research-evidence", manifest_bytes,
                            publication["attestation"], retained=retained)


def finalize(recorder: Recorder):
    from .custody import sign_statement
    with recorder.lock:
        captured = snapshot(recorder)
        if captured.manifest["status"] not in _TERMINAL:
            raise EvidenceError("Close or cancel the run before owner finalization")
        if (captured.manifest["provenance_scope"] != "captured"
                or not captured.manifest["capture"]["source_capture_complete"]):
            raise EvidenceError("This retained run lacks the complete captured source scope required for new publication")
        attestation = sign_statement("research-evidence", captured.manifest_bytes)
        packet = {"schema": "ki.voynich.evidence-publication.v1", "version": 1,
                  "purpose": "research-evidence", "statement": digests(captured.manifest_bytes),
                  "attestation": attestation}
        capability = publication_capability(captured.manifest_bytes, packet)
        try:
            encrypted = recorder._vault.seal(canonical(packet), namespace="voynich-run-publication-v1",
                record_id=recorder.root.name, path="publication.json")
            captured.check_current()
            with capability.publication_guard():
                with storage.Directory(recorder.root, private=True) as directory:
                    directory.replace("publication.json", encrypted)
        finally:
            capability.close()
        return {"id": captured.manifest["run_id"],
                "manifest_sha256": hashlib.sha256(captured.manifest_bytes).hexdigest(),
                "manifest_sha512": hashlib.sha512(captured.manifest_bytes).hexdigest(),
                "custody": "publisher_authenticated", "scientific_validity": False}


class _BoundedZipBuffer(io.BytesIO):
    def write(self, data):
        if self.tell() + len(data) > MAX_EXPERIMENT_BYTES:
            raise EvidenceLimit("Explicit plaintext export exceeds 128 MiB; use encrypted archive custody")
        return super().write(data)


def export_experiment(recorder: Recorder):
    with recorder.lock:
        captured = snapshot(recorder)
        output = _BoundedZipBuffer()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=6, allowZip64=False) as archive:
            values = [("manifest.json", captured.manifest_bytes)]
            if captured.publication is not None:
                values.append(("attestation.json", canonical(captured.publication)))
            for name, data in values:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100600 << 16)
                archive.writestr(info, data)
            for row in captured.manifest["members"]:
                data = captured.read(row["path"])
                if digests(data) != {key: row[key] for key in ("bytes", "sha256", "sha512")}:
                    raise EvidenceError("Export member changed during capture")
                info = zipfile.ZipInfo(row["path"], date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100600 << 16)
                archive.writestr(info, data)
        captured.check_current()
        return output.getvalue()


class ImportedExperiment:
    """Validated original bytes, with no ability to execute restored objects."""
    def __init__(self, reader, names, *, authenticate=True):
        self._reader = reader
        self.manifest_bytes = reader("manifest.json")
        manifest = parse_canonical(self.manifest_bytes)
        if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA or manifest.get("version") != VERSION:
            raise EvidenceError("Unsupported experiment evidence format")
        reconstructed = _reconstruct(manifest.get("members"), reader)
        if canonical(reconstructed) != self.manifest_bytes:
            raise EvidenceError("Experiment manifest does not reconstruct from the complete retained bytes")
        expected = {"manifest.json", *[row["path"] for row in reconstructed["members"]]}
        self.publication = None
        self.capability = None
        if "attestation.json" in names:
            self.publication = parse_canonical(reader("attestation.json"))
            _publication_shape(self.publication, self.manifest_bytes)
            if authenticate:
                self.capability = publication_capability(self.manifest_bytes, self.publication)
            expected.add("attestation.json")
        if set(names) != expected:
            if self.capability is not None:
                self.capability.close()
            raise EvidenceError("Portable experiment contains an omitted or unadmitted member")
        self.manifest = reconstructed
        self.run, self.state = _validated_state(self.read("state.json"))

    def read(self, path):
        data = self._reader(path)
        if path == "manifest.json":
            expected = digests(self.manifest_bytes)
        elif path == "attestation.json" and self.publication is not None:
            expected = digests(canonical(self.publication))
        else:
            row = next((row for row in self.manifest["members"] if row["path"] == path), None)
            if row is None:
                raise EvidenceError("Requested import member was not admitted")
            expected = {key: row[key] for key in ("bytes", "sha256", "sha512")}
        if digests(data) != expected:
            raise EvidenceError("Portable experiment changed while being restored")
        return data

    def result(self):
        reference = self.state["result"]
        return None if reference is None else restore_value(parse_canonical(self.read("objects/" + reference["sha512"])))

    def close(self):
        if self.capability is not None:
            self.capability.close()
            self.capability = None
        archive = getattr(self, "_archive", None)
        if archive is not None:
            archive.close()
            self._archive = None


def import_zip(data: bytes):
    if not isinstance(data, bytes) or not data or len(data) > MAX_EXPERIMENT_BYTES:
        raise EvidenceLimit("Portable experiment exceeds its 128 MiB transfer bound")
    archive = zipfile.ZipFile(io.BytesIO(data), "r", allowZip64=False)
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS + 4:
        archive.close()
        raise EvidenceLimit("Portable experiment contains too many members")
    names = {}
    total = 0
    for info in entries:
        name = _safe_relative(info.filename)
        if (name.casefold() in names or info.is_dir() or info.flag_bits & 1
                or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or (info.external_attr >> 16) & 0o170000 not in (0, 0o100000)
                or info.file_size > MAX_MEMBER_BYTES or info.compress_size > MAX_EXPERIMENT_BYTES):
            archive.close()
            raise EvidenceError("Portable experiment contains an unsafe or duplicate ZIP member")
        total += info.file_size
        if total > MAX_RUN_BYTES + MAX_JOURNAL_BYTES + 2 * MAX_DOCUMENT_BYTES:
            archive.close()
            raise EvidenceLimit("Portable experiment decompression exceeds its byte bound")
        names[name.casefold()] = name
    try:
        imported = ImportedExperiment(lambda path: archive.read(path), list(names.values()))
    except BaseException:
        archive.close()
        raise
    imported._archive = archive
    return imported


def import_directory(root: Path, *, authenticate=True):
    root = storage.absolute(root)
    names = []
    with storage.Directory(root, private=True) as directory:
        for name in directory.names(maximum=8):
            if name == "objects":
                with storage.Directory(root / name, private=True) as objects:
                    names.extend("objects/" + item for item in objects.names(maximum=MAX_MEMBERS))
            else:
                names.append(name)
    def reader(path):
        _safe_relative(path)
        parent, _, name = path.rpartition("/")
        with storage.Directory(root / parent, private=True) as directory:
            return directory.read(name, maximum=MAX_MEMBER_BYTES)
    return ImportedExperiment(reader, names, authenticate=authenticate)


def restore_into(recorder: Recorder, imported: ImportedExperiment, run_id: int):
    with recorder.lock:
        for row in imported.manifest["members"]:
            if row["path"].startswith("objects/"):
                reference = recorder.blob(imported.read(row["path"]))
                if reference != {key: row[key] for key in ("bytes", "sha256", "sha512")}:
                    raise EvidenceError("Restored exact object identity changed")
        original_state = recorder.blob(imported.read("state.json"))
        original_journal = recorder.blob(imported.read("events.jsonl"))
        original_manifest = recorder.blob(imported.manifest_bytes)
        original_publication = (None if imported.publication is None
            else recorder.blob(canonical(imported.publication)))
        run = dict(imported.run)
        origin = {"run_id": imported.run["id"], "status": imported.run["status"],
                  "manifest": original_manifest, "state": original_state,
                  "journal": original_journal, "publication": original_publication,
                  "custody": "publisher_authenticated" if imported.capability is not None else UNSIGNED}
        run.update({"id": run_id, "origin": origin,
                    "status": "interrupted" if imported.run["status"] == "running" else imported.run["status"],
                    "restored": datetime.now(timezone.utc).isoformat(),
                    "custody": UNSIGNED, "result": imported.result(),
                    "provenance_scope": "restored_original",
                    "error": imported.run.get("error")})
        recorder.event("restored-experiment", origin)
        prepared = recorder.prepare_state(run)
        if imported.capability is None:
            recorder.commit_state(prepared)
        else:
            imported.capability.check_current()
            with imported.capability.publication_guard():
                recorder.commit_state(prepared)
        return run


def recover_interrupted(recorder: Recorder):
    run, state = read_state(recorder.root)
    _, events, head, _ = _journal(recorder.root)
    count = state["journal_count"]
    if count > len(events):
        raise EvidenceError("Run state refers to lost journal records")
    expected = None if count == 0 else hashlib.sha512(canonical(events[count - 1])).hexdigest()
    if state["journal_sha512"] != expected:
        raise EvidenceError("Run state no longer binds its retained journal prefix")
    if run["status"] == "running" or count != len(events):
        original = recorder.blob(recorder._vault.get(recorder.root, "state.json",
            namespace="voynich-run-state-v1", record_id=recorder.root.name))
        previous_status = run["status"]
        run["status"] = "interrupted"
        run["closed"] = datetime.now(timezone.utc).isoformat()
        run["interrupted_from_status"] = previous_status
        run["error"] = run.get("error") or "The previous owner process ended before recording a complete final state."
        recorder.event("interrupted-recovery", {"prior_state": original,
            "prior_status": previous_status, "retained_journal_count": len(events),
            "retained_journal_sha512": head})
        recorder.persist(run)
    return run


def archive_source_path(recorder: Recorder):
    with recorder.lock:
        captured = snapshot(recorder)
        identity = hashlib.sha512(captured.manifest_bytes).hexdigest()
        return recorder.root.parent / "archive-staging" / f"run-{captured.manifest['run_id']}-{identity}"


def archive_experiment(recorder: Recorder, selection: dict):
    from .custody import archive_directory
    with recorder.lock:
        captured = snapshot(recorder)
        if captured.manifest["status"] not in _TERMINAL:
            raise EvidenceError("Close or cancel the run before archival custody")
        identity = hashlib.sha512(captured.manifest_bytes).hexdigest()
        stage = recorder.root.parent / "archive-staging" / f"run-{captured.manifest['run_id']}-{identity}"
        recorder._vault.check_separate([stage])
        with storage.Directory(stage, create=True, private=True):
            pass
        expected_files = ["manifest.json"] + [row["path"] for row in captured.manifest["members"]]
        expected_directories = ["objects"]
        if captured.publication is not None:
            expected_files.append("attestation.json")
        with storage.Directory(stage / "objects", create=True, private=True):
            pass
        def put(path, data):
            parts = path.split("/")
            with storage.Directory(stage.joinpath(*parts[:-1]), private=True) as directory:
                try:
                    directory.write_new(parts[-1], data)
                except FileExistsError:
                    if directory.read(parts[-1], maximum=MAX_MEMBER_BYTES) != data:
                        raise EvidenceError("Existing archive working bytes differ from this retained run")
        completed = False
        try:
            put("manifest.json", captured.manifest_bytes)
            if captured.publication is not None:
                put("attestation.json", canonical(captured.publication))
            for row in captured.manifest["members"]:
                data = captured.read(row["path"])
                if digests(data) != {key: row[key] for key in ("bytes", "sha256", "sha512")}:
                    raise EvidenceError("Archive source changed during exact plaintext restoration")
                put(row["path"], data)
            names, directories = storage.private_tree_names(stage, maximum=MAX_MEMBERS + 8)
            if names != sorted(expected_files) or directories != expected_directories:
                raise EvidenceError("Archive staging contains an unexpected retained member")
            completed = True
            captured.check_current()
            result = archive_directory("seal", stage, selection)
            captured.check_current()
            return result
        finally:
            if completed:
                storage.remove_private_tree(stage, expected_files=expected_files,
                    expected_directories=expected_directories)
            else:
                # Any completely created subset remains owned private working data.
                # Cleanup only a subset of this exact manifest; preserve surprises.
                names, directories = storage.private_tree_names(stage, maximum=MAX_MEMBERS + 8)
                if set(names) <= set(expected_files) and set(directories) <= set(expected_directories):
                    storage.remove_private_tree(stage, expected_files=names,
                        expected_directories=directories)


def clean_archive_staging(history: Path):
    history = storage.absolute(history)
    staging = history / "archive-staging"
    try:
        with storage.Directory(staging, private=True) as directory:
            names = directory.names(maximum=MAX_RETAINED_RUNS)
    except FileNotFoundError:
        return []
    preserved = []
    for name in names:
        prefix, _, digest = name.rpartition("-")
        identifier = prefix[4:] if prefix.startswith("run-") else ""
        if (not identifier.isdecimal() or str(int(identifier)) != identifier
                or not 0 < int(identifier) < 2**53 or len(digest) != 128
                or any(character not in "0123456789abcdef" for character in digest)):
            preserved.append(name)
            continue
        root = staging / name
        try:
            # The run owner retains this same lock throughout archive staging.
            # A second application instance must leave active work untouched.
            with storage.Directory(history / f"run-{identifier}.evidence", private=True) as run_directory:
                with storage.FileLock(run_directory, "owner.lock", blocking=False):
                    imported = import_directory(root, authenticate=False)
                    try:
                        if (imported.run["id"] != int(identifier)
                                or hashlib.sha512(imported.manifest_bytes).hexdigest() != digest):
                            raise EvidenceError("Archive staging identity changed")
                        files, directories = storage.private_tree_names(root, maximum=MAX_MEMBERS + 8)
                        storage.remove_private_tree(root, expected_files=files, expected_directories=directories)
                    finally:
                        imported.close()
        except (OSError, ValueError, KeyError, TypeError):
            preserved.append(name)
    return preserved
