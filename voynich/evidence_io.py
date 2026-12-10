"""No-follow, current-user private storage for local research bytes."""
from __future__ import annotations

import contextlib
import os
from pathlib import Path
import stat
import time
import tempfile


def absolute(path) -> Path:
    value = Path(os.path.abspath(os.fspath(path)))
    if any(part in (".", "..") for part in Path(path).parts):
        raise ValueError("Research paths must not contain dot segments")
    return value


def identity(st):
    return (st.st_dev, st.st_ino, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, getattr(st, "st_file_attributes", 0))


def object_identity(st):
    return st.st_dev, st.st_ino


def _regular(st):
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_nlink", 1) != 1:
        raise OSError("Research members must be single-link regular files")
    if getattr(st, "st_file_attributes", 0) & 0x400:
        raise OSError("Research members must not be reparse points")


def _directory(st):
    if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        raise OSError("Research directories must not be links or reparse points")


def _name(name):
    if not isinstance(name, str) or not name or len(name) > 240 or name in (".", ".."):
        raise ValueError("Invalid research member name")
    if any(c in name for c in ("/", "\\", "\0", ":")) or name.endswith((".", " ")):
        raise ValueError("Ambiguous research member name")
    return name


if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _VOID = ctypes.c_void_p
    _DWORD = wintypes.DWORD
    _HANDLE = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = [_HANDLE]
    _kernel.CloseHandle.restype = wintypes.BOOL
    _kernel.LocalFree.argtypes = [_VOID]
    _kernel.LocalFree.restype = _VOID
    _kernel.GetCurrentProcess.restype = _HANDLE
    _advapi.OpenProcessToken.argtypes = [_HANDLE, _DWORD, ctypes.POINTER(_HANDLE)]
    _advapi.OpenProcessToken.restype = wintypes.BOOL
    _advapi.GetTokenInformation.argtypes = [_HANDLE, ctypes.c_int, _VOID, _DWORD, ctypes.POINTER(_DWORD)]
    _advapi.GetTokenInformation.restype = wintypes.BOOL
    _advapi.ConvertSidToStringSidW.argtypes = [_VOID, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, _DWORD, ctypes.POINTER(_VOID), ctypes.POINTER(_DWORD)]
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi.GetSecurityInfo.argtypes = [_HANDLE, ctypes.c_int, _DWORD,
        ctypes.POINTER(_VOID), ctypes.POINTER(_VOID), ctypes.POINTER(_VOID),
        ctypes.POINTER(_VOID), ctypes.POINTER(_VOID)]
    _advapi.GetSecurityInfo.restype = _DWORD
    _advapi.GetAce.argtypes = [_VOID, _DWORD, ctypes.POINTER(_VOID)]
    _advapi.GetAce.restype = wintypes.BOOL

    class _Attributes(ctypes.Structure):
        _fields_ = [("length", _DWORD), ("descriptor", _VOID), ("inherit", wintypes.BOOL)]

    class _Acl(ctypes.Structure):
        _fields_ = [("revision", ctypes.c_ubyte), ("reserved", ctypes.c_ubyte),
                    ("size", wintypes.WORD), ("count", wintypes.WORD), ("reserved2", wintypes.WORD)]

    _kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, _DWORD, _DWORD, ctypes.POINTER(_Attributes),
                                  _DWORD, _DWORD, _HANDLE]
    _kernel.CreateFileW.restype = _HANDLE
    _kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_Attributes)]
    _kernel.CreateDirectoryW.restype = wintypes.BOOL
    _INVALID = ctypes.c_void_p(-1).value

    def _sid_string(pointer):
        text = wintypes.LPWSTR()
        if not _advapi.ConvertSidToStringSidW(pointer, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return text.value
        finally:
            _kernel.LocalFree(ctypes.cast(text, _VOID))

    def _user_sid():
        token = _HANDLE()
        if not _advapi.OpenProcessToken(_kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            size = _DWORD()
            _advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            if not 0 < size.value <= 65536:
                raise OSError("Current-user token is unavailable")
            buffer = ctypes.create_string_buffer(size.value)
            if not _advapi.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())
            return _sid_string(ctypes.cast(buffer, ctypes.POINTER(_VOID))[0])
        finally:
            _kernel.CloseHandle(token)

    @contextlib.contextmanager
    def _security(directory):
        sid = _user_sid()
        inheritance = "OICI" if directory else ""
        sddl = (f"O:{sid}D:P(A;{inheritance};FA;;;{sid})"
                f"(A;{inheritance};FA;;;SY)(A;{inheritance};FA;;;BA)")
        descriptor = _VOID()
        if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        attributes = _Attributes(ctypes.sizeof(_Attributes), descriptor, False)
        try:
            yield attributes
        finally:
            _kernel.LocalFree(descriptor)

    def _win_private(fd):
        owner = _VOID()
        acl = _VOID()
        descriptor = _VOID()
        error = _advapi.GetSecurityInfo(msvcrt.get_osfhandle(fd), 1, 0x1 | 0x4,
            ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor))
        if error:
            raise ctypes.WinError(error)
        try:
            sid = _user_sid()
            if not owner or _sid_string(owner) != sid or not acl:
                raise OSError("Research storage must be owned by the current user")
            header = ctypes.cast(acl, ctypes.POINTER(_Acl)).contents
            if header.count > 64:
                raise OSError("Research ACL exceeds its bound")
            for index in range(header.count):
                ace = _VOID()
                if not _advapi.GetAce(acl, index, ctypes.byref(ace)):
                    raise ctypes.WinError(ctypes.get_last_error())
                kind = ctypes.c_ubyte.from_address(ace.value).value
                size = ctypes.c_ushort.from_address(ace.value + 2).value
                if kind == 1:
                    continue
                if kind != 0 or size < 16:
                    raise OSError("Unsupported research ACL entry")
                allowed_sid = _sid_string(_VOID(ace.value + 8))
                if allowed_sid not in (sid, "S-1-5-18", "S-1-5-32-544"):
                    raise OSError("Research storage grants access outside its owner boundary")
        finally:
            if descriptor:
                _kernel.LocalFree(descriptor)

    def _win_open(path, *, directory=False, write=False, create=False, private=False):
        access = 0x80000000 | 0x00020000
        if write:
            access |= 0x40000000
        flags = 0x00200000 | (0x02000000 if directory else 0x08000000)
        # Denying delete sharing retains every opened ancestry component.
        if create:
            with _security(directory) as attributes:
                handle = _kernel.CreateFileW(str(path), access, (0x1 | 0x2) if directory else (0x1 | 0x2 | 0x4),
                    ctypes.byref(attributes), 1, flags, None)
        else:
            handle = _kernel.CreateFileW(str(path), access, (0x1 | 0x2) if directory else (0x1 | 0x2 | 0x4), None, 3, flags, None)
        if handle == _INVALID:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_RDWR if write else os.O_RDONLY))
        except BaseException:
            _kernel.CloseHandle(handle)
            raise
        try:
            info = os.fstat(fd)
            (_directory if directory else _regular)(info)
            if private:
                _win_private(fd)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _win_mkdir(path):
        with _security(True) as attributes:
            if not _kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
                raise ctypes.WinError(ctypes.get_last_error())


class Directory:
    """Retain no-follow ancestry handles through each local storage operation."""
    def __init__(self, path, *, create=False, private=False):
        self.path = absolute(path)
        self._fds = []
        self._paths = []
        self._identities = []
        self.private = private
        try:
            root = Path(self.path.anchor)
            if os.name == "nt":
                fd = _win_open(root, directory=True)
            else:
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self._hold(root, fd)
            for component in self.path.parts[1:]:
                _name(component)
                current = self._paths[-1] / component
                try:
                    if os.name == "nt":
                        fd = _win_open(current, directory=True)
                    else:
                        fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                     dir_fd=self.fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    if os.name == "nt":
                        _win_mkdir(current)
                        fd = _win_open(current, directory=True)
                    else:
                        os.mkdir(component, 0o700, dir_fd=self.fd)
                        fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                     dir_fd=self.fd)
                self._hold(current, fd)
            if private:
                self._check_private()
        except BaseException:
            self.close()
            raise

    def _hold(self, path, fd):
        try:
            info = os.fstat(fd)
            _directory(info)
            if len(self._fds) >= 64:
                raise OSError("Research path depth exceeds its bound")
            self._fds.append(fd)
            self._paths.append(path)
            self._identities.append(object_identity(info))
        except BaseException:
            os.close(fd)
            raise

    @property
    def fd(self):
        return self._fds[-1]

    def _check_private(self):
        if os.name == "nt":
            _win_private(self.fd)
        else:
            info = os.fstat(self.fd)
            if info.st_uid != os.getuid():
                raise OSError("Research directory belongs to another user")
            if stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(self.fd, 0o700)

    def check(self):
        for path, expected in zip(self._paths, self._identities):
            current = os.lstat(path)
            _directory(current)
            if object_identity(current) != expected:
                raise OSError("Research path ancestry changed")
        if self.private:
            self._check_private()

    def names(self, *, maximum=8192):
        self.check()
        with os.scandir(self.path if os.name == "nt" else self.fd) as entries:
            result = []
            for entry in entries:
                if len(result) >= maximum:
                    raise OSError("Research directory inventory exceeds its bound")
                result.append(_name(entry.name))
        self.check()
        return sorted(result)

    def open(self, name, *, write=False, create=False, private=None):
        _name(name)
        self.check()
        private = self.private if private is None else private
        if os.name == "nt":
            fd = _win_open(self.path / name, write=write, create=create, private=private)
        else:
            flags = (os.O_RDWR if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
            if create:
                flags |= os.O_CREAT | os.O_EXCL
            fd = os.open(name, flags, 0o600, dir_fd=self.fd)
        try:
            info = os.fstat(fd)
            _regular(info)
            if private and os.name != "nt":
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                    raise OSError("Research file is outside the current-user private boundary")
            self.check()
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(self, name, *, maximum):
        fd = self.open(name)
        try:
            before = identity(os.fstat(fd))
            if before[2] > maximum:
                raise OSError("Research file exceeds its byte bound")
            data = bytearray()
            while True:
                chunk = os.read(fd, min(1024 * 1024, maximum + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > maximum:
                    raise OSError("Research file grew beyond its bound")
            if identity(os.fstat(fd)) != before or len(data) != before[2]:
                raise OSError("Research file changed during retained read")
            fresh = self.open(name)
            try:
                if identity(os.fstat(fresh)) != before:
                    raise OSError("Research file path changed")
            finally:
                os.close(fresh)
            return bytes(data)
        finally:
            os.close(fd)

    def write_new(self, name, data):
        fd = self.open(name, write=True, create=True)
        try:
            view = memoryview(data)
            while view:
                count = os.write(fd, view[:1024 * 1024])
                if count <= 0:
                    raise OSError("Research file write did not advance")
                view = view[count:]
            os.fsync(fd)
            self.check()
        finally:
            os.close(fd)
        self.sync()

    def replace(self, name, data):
        _name(name)
        token = ".pending-" + os.urandom(16).hex()
        self.write_new(token, data)
        self.check()
        try:
            if os.name == "nt":
                os.replace(self.path / token, self.path / name)
            else:
                os.replace(token, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            self.check()
            self.sync()
        finally:
            try:
                self.remove(token)
            except FileNotFoundError:
                pass

    def remove(self, name):
        _name(name)
        self.check()
        if os.name == "nt":
            os.unlink(self.path / name)
        else:
            os.unlink(name, dir_fd=self.fd)
        self.sync()

    def sync(self):
        self.check()
        if os.name != "nt":
            os.fsync(self.fd)

    def close(self):
        while self._fds:
            os.close(self._fds.pop())

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class FileLock:
    def __init__(self, directory: Directory, name: str, *, blocking=False):
        try:
            self.fd = directory.open(name, write=True)
        except FileNotFoundError:
            try:
                directory.write_new(name, b"\0")
            except FileExistsError:
                pass
            self.fd = directory.open(name, write=True)
        try:
            deadline = time.monotonic() + (5.0 if blocking else 0.0)
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt
                        os.lseek(self.fd, 0, os.SEEK_SET)
                        msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if not blocking or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)
        except BaseException:
            os.close(self.fd)
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def read_regular(path, maximum):
    path = absolute(path)
    with Directory(path.parent) as directory:
        return directory.read(path.name, maximum=maximum)


def private_tree_names(root, *, maximum=8192):
    root = absolute(root)
    files, directories = [], []
    pending = [(root, "")]
    while pending:
        path, prefix = pending.pop()
        with Directory(path, private=True) as directory:
            for name in directory.names(maximum=maximum):
                relative = prefix + name
                info = os.lstat(path / name)
                if stat.S_ISDIR(info.st_mode):
                    _directory(info)
                    directories.append(relative)
                    pending.append((path / name, relative + "/"))
                else:
                    _regular(info)
                    files.append(relative)
                if len(files) + len(directories) > maximum:
                    raise OSError("Private working tree exceeds its member bound")
    return sorted(files), sorted(directories)


def remove_private_tree(root, *, expected_files, expected_directories):
    """Remove only an exact owner-private working tree, with no link traversal."""
    root = absolute(root)
    files, directories = private_tree_names(root, maximum=len(expected_files) + len(expected_directories) + 1)
    if files != sorted(expected_files) or directories != sorted(expected_directories):
        raise OSError("Private working tree changed; its bytes have been preserved")
    with Directory(root.parent, private=True) as parent:
        root_identity = object_identity(os.lstat(root))
        for path in files:
            parts = path.split("/")
            for part in parts:
                _name(part)
            with Directory(root.joinpath(*parts[:-1]), private=True) as directory:
                directory.remove(parts[-1])
        for path in sorted(directories, key=lambda value: value.count("/"), reverse=True):
            parts = path.split("/")
            with Directory(root.joinpath(*parts[:-1]), private=True) as directory:
                info = os.lstat(root / path)
                _directory(info)
                if os.name == "nt":
                    os.rmdir(root / path)
                else:
                    os.rmdir(parts[-1], dir_fd=directory.fd)
                directory.sync()
        info = os.lstat(root)
        _directory(info)
        if object_identity(info) != root_identity:
            raise OSError("Private working root changed before cleanup")
        if os.name == "nt":
            os.rmdir(root)
        else:
            os.rmdir(root.name, dir_fd=parent.fd)
        parent.sync()
