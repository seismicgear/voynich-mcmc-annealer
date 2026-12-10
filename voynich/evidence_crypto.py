"""Owner-local encrypted records. This key never creates public authority."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import stat
from pathlib import Path
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import evidence_io as storage
from .paths import default_data_dir, default_results_dir

PREFIX = b"KIVAEAD1\n"
MAX_RECORD_BYTES = 64 * 1024 * 1024
SCHEMA = "ki.voynich.local-aead.v1"
MASTER_SCHEMA = "ki.voynich.local-master.v1"
_MASTER = "master-key.json"
_STATE = "owner-state.json"


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate local custody field")
        result[key] = value
    return result


def _parse(data):
    value = json.loads(data.decode("ascii"), object_pairs_hook=_pairs)
    if _canonical(value) != data:
        raise ValueError("Local custody metadata is not canonical")
    return value


def _key_id(key):
    return hashlib.sha256(b"KI-Voynich-local-master-v1\0" + key).hexdigest()


def _fixed_root():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        import uuid

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                        ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]
        folder = GUID.from_buffer_copy(uuid.UUID("F1B32785-6FBA-4FCF-9D55-7B8E7F157091").bytes_le)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        ole = ctypes.WinDLL("ole32", use_last_error=True)
        shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD,
                                              wintypes.HANDLE, ctypes.POINTER(wintypes.LPWSTR)]
        shell.SHGetKnownFolderPath.restype = ctypes.c_long
        ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        pointer = wintypes.LPWSTR()
        result = shell.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(pointer))
        if result != 0:
            raise OSError("The current-user custody directory is unavailable")
        try:
            base = Path(pointer.value)
        finally:
            ole.CoTaskMemFree(ctypes.cast(pointer, ctypes.c_void_p))
        return storage.absolute(base / "KI" / "VoynichLocalCustody")
    import pwd
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    base = home / "Library" / "Application Support" if sys.platform == "darwin" else home / ".local" / "share"
    return storage.absolute(base / "KI" / "VoynichLocalCustody")


def _overlap(left, right):
    return left == right or left in right.parents or right in left.parents


def _identity(namespace, record_id, path):
    for name, value, limit in (("namespace", namespace, 128), ("record id", record_id, 256), ("path", path, 1024)):
        if not isinstance(value, str) or not value or len(value) > limit or any(ord(c) < 32 for c in value):
            raise ValueError("Invalid authenticated local " + name)
    if path.startswith("/") or "\\" in path or ":" in path:
        raise ValueError("Local record path must be a normalized logical path")
    for name in path.split("/"):
        storage._name(name)
    return {"namespace": namespace, "record_id": record_id, "path": path}


def _existing_ciphertext(roots):
    visited = 0
    pending = list(roots)
    while pending:
        path = pending.pop()
        try:
            with storage.Directory(path) as directory:
                for name in directory.names(maximum=8192):
                    visited += 1
                    if visited > 65536:
                        raise OSError("Cannot initialize custody over an unbounded existing data tree")
                    child = path / name
                    info = os.lstat(child)
                    if getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(info.st_mode):
                        raise OSError("Existing custody data tree contains a link")
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(child)
                    elif stat.S_ISREG(info.st_mode):
                        fd = directory.open(name, private=False)
                        try:
                            if os.read(fd, len(PREFIX)) == PREFIX:
                                return True
                        finally:
                            os.close(fd)
                    else:
                        raise OSError("Existing custody data tree contains a nonregular member")
        except FileNotFoundError:
            continue
    return False


class LocalCustody:
    def __init__(self, forbidden_roots=()):
        self.root = _fixed_root()
        roots = [default_data_dir(), default_results_dir(), *forbidden_roots]
        self.forbidden_roots = tuple(dict.fromkeys(storage.absolute(path) for path in roots))
        self.check_separate(self.forbidden_roots)

    def check_separate(self, paths):
        for path in paths:
            if _overlap(self.root, storage.absolute(path)):
                raise ValueError("Local master custody must remain outside data, result, run and archive trees")

    def _master(self, *, initialize):
        with storage.Directory(self.root, create=initialize, private=True) as directory:
            with storage.FileLock(directory, "owner.lock", blocking=True):
                try:
                    state_bytes = directory.read(_STATE, maximum=4096)
                    state = _parse(state_bytes)
                except FileNotFoundError:
                    state = None
                try:
                    encoded = directory.read(_MASTER, maximum=4096)
                    document = _parse(encoded)
                except FileNotFoundError:
                    if not initialize or state is not None or _existing_ciphertext(self.forbidden_roots):
                        raise OSError("The original local custody key is missing; use explicit local-key-recover")
                    key = os.urandom(32)
                    document = {"schema": MASTER_SCHEMA, "version": 1,
                                "key_id": _key_id(key),
                                "master": base64.b64encode(key).decode("ascii")}
                    directory.write_new(_MASTER, _canonical(document))
                if (not isinstance(document, dict)
                        or set(document) != {"schema", "version", "key_id", "master"}
                        or document["schema"] != MASTER_SCHEMA or document["version"] != 1
                        or not isinstance(document["master"], str)):
                    raise ValueError("Unsupported local master custody record")
                key = base64.b64decode(document["master"], validate=True)
                if len(key) != 32 or _key_id(key) != document["key_id"]:
                    raise ValueError("Local master custody identity is inconsistent")
                expected = {"schema": "ki.voynich.local-owner.v1", "version": 1,
                            "key_id": document["key_id"]}
                if state is None:
                    if not initialize or _existing_ciphertext(self.forbidden_roots):
                        raise OSError("Local custody enrollment is incomplete; recover the original key explicitly")
                    directory.write_new(_STATE, _canonical(expected))
                elif state != expected:
                    raise ValueError("Local custody key does not match its retained owner identity")
                return key, document["key_id"]

    def seal(self, data: bytes, *, namespace: str, record_id: str, path: str) -> bytes:
        if not isinstance(data, bytes) or len(data) > MAX_RECORD_BYTES:
            raise ValueError("Private research record exceeds 64 MiB")
        binding = _identity(namespace, record_id, path)
        master, key_id = self._master(initialize=True)
        salt, nonce = os.urandom(32), os.urandom(12)
        header = {"schema": SCHEMA, "version": 1, "suite": "AES-256-GCM+HKDF-SHA512",
                  "key_id": key_id, **binding, "plaintext_bytes": len(data),
                  "salt": base64.b64encode(salt).decode("ascii"),
                  "nonce": base64.b64encode(nonce).decode("ascii")}
        encoded = _canonical(header)
        info = b"ki.voynich.local-record-key.v1\0" + _canonical({"version": 1, "key_id": key_id, **binding})
        key = HKDF(algorithm=hashes.SHA512(), length=32, salt=salt, info=info).derive(master)
        ciphertext = AESGCM(key).encrypt(nonce, data, PREFIX + encoded)
        return PREFIX + encoded + b"\n" + ciphertext

    def open(self, envelope: bytes, *, namespace: str, record_id: str, path: str) -> bytes:
        binding = _identity(namespace, record_id, path)
        if (not isinstance(envelope, bytes) or not envelope.startswith(PREFIX)
                or len(envelope) > MAX_RECORD_BYTES + 16384):
            raise ValueError("Unsupported private research record")
        encoded, separator, ciphertext = envelope[len(PREFIX):].partition(b"\n")
        if not separator or len(encoded) > 8192 or len(ciphertext) < 16:
            raise ValueError("Private research record is truncated")
        header = _parse(encoded)
        expected_fields = {"schema", "version", "suite", "key_id", "namespace",
                           "record_id", "path", "plaintext_bytes", "salt", "nonce"}
        if (not isinstance(header, dict) or set(header) != expected_fields
                or header["schema"] != SCHEMA or header["version"] != 1
                or header["suite"] != "AES-256-GCM+HKDF-SHA512"
                or any(header[name] != value for name, value in binding.items())
                or type(header["plaintext_bytes"]) is not int
                or not 0 <= header["plaintext_bytes"] <= MAX_RECORD_BYTES):
            raise ValueError("Private research record context changed")
        master, key_id = self._master(initialize=False)
        if header["key_id"] != key_id:
            raise ValueError("Private research record belongs to a different local custody key")
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
        if len(salt) != 32 or len(nonce) != 12:
            raise ValueError("Private research record has invalid key-derivation or nonce metadata")
        info = b"ki.voynich.local-record-key.v1\0" + _canonical({"version": 1, "key_id": key_id, **binding})
        key = HKDF(algorithm=hashes.SHA512(), length=32, salt=salt, info=info).derive(master)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, PREFIX + encoded)
        if len(plaintext) != header["plaintext_bytes"]:
            raise ValueError("Private research record length changed")
        return plaintext

    def put(self, directory: Path, name: str, data: bytes, *, namespace: str, record_id: str) -> dict:
        directory = storage.absolute(directory)
        self.check_separate([directory])
        storage._name(name)
        envelope = self.seal(data, namespace=namespace, record_id=record_id, path=name)
        with storage.Directory(directory, create=True, private=True) as held:
            held.replace(name, envelope)
        return {"schema": SCHEMA, "version": 1, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "sha512": hashlib.sha512(data).hexdigest()}

    def get(self, directory: Path, name: str, *, namespace: str, record_id: str) -> bytes:
        directory = storage.absolute(directory)
        self.check_separate([directory])
        with storage.Directory(directory, private=True) as held:
            envelope = held.read(name, maximum=MAX_RECORD_BYTES + 16384)
        return self.open(envelope, namespace=namespace, record_id=record_id, path=name)

    def backup(self, destination: Path) -> dict:
        destination = storage.absolute(destination)
        self.check_separate([destination, destination.parent])
        if any(_overlap(destination, root) for root in self.forbidden_roots):
            raise ValueError("Custody backup must be separate from data and result artifacts")
        key, key_id = self._master(initialize=False)
        backup = {"schema": "ki.voynich.local-key-backup.v1", "version": 1,
                  "key_id": key_id, "master": base64.b64encode(key).decode("ascii")}
        with storage.Directory(destination.parent, create=True, private=True) as directory:
            directory.write_new(destination.name, _canonical(backup))
        return {"schema": "ki.voynich.local-key-backup-result.v1", "version": 1,
                "path": str(destination), "key_id": key_id}

    def recover(self, source: Path) -> dict:
        source = storage.absolute(source)
        self.check_separate([source, source.parent])
        if any(_overlap(source, root) for root in self.forbidden_roots):
            raise ValueError("Custody recovery key must remain separate from research artifacts")
        with storage.Directory(source.parent, private=True) as directory:
            backup = _parse(directory.read(source.name, maximum=4096))
        if (not isinstance(backup, dict) or set(backup) != {"schema", "version", "key_id", "master"}
                or backup["schema"] != "ki.voynich.local-key-backup.v1" or backup["version"] != 1):
            raise ValueError("Unsupported local custody recovery record")
        key = base64.b64decode(backup["master"], validate=True)
        if len(key) != 32 or _key_id(key) != backup["key_id"]:
            raise ValueError("Local custody recovery identity is inconsistent")
        state = {"schema": "ki.voynich.local-owner.v1", "version": 1, "key_id": backup["key_id"]}
        master = {"schema": MASTER_SCHEMA, "version": 1,
                  "key_id": backup["key_id"], "master": backup["master"]}
        with storage.Directory(self.root, create=True, private=True) as directory:
            with storage.FileLock(directory, "owner.lock", blocking=True):
                missing = []
                for name, value in ((_MASTER, master), (_STATE, state)):
                    try:
                        current = _parse(directory.read(name, maximum=4096))
                    except FileNotFoundError:
                        missing.append((name, value))
                    else:
                        if current != value:
                            raise ValueError("Recovery cannot replace a different enrolled local custody key")
                for name, value in missing:
                    directory.write_new(name, _canonical(value))
        return {"schema": "ki.voynich.local-key-recovery-result.v1", "version": 1,
                "key_id": backup["key_id"], "recovered": True}
