//! Descriptor-based filesystem and machine-owner boundaries shared by custody consumers.
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, OpenOptions};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

fn denied() -> String { "Protected native custody boundary rejected the operation".into() }

/// Stable identity plus mutable file metadata, captured from the actual open descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    volume: u64, index: u64, length: u64, modified: (i64, i64),
    changed: (i64, i64), links: u64, attributes: u32,
}
impl FileIdentity {
    pub(crate) fn same_object(&self, other: &Self) -> bool { self.volume == other.volume && self.index == other.index }
}

pub fn file_identity(file: &File) -> Result<FileIdentity, String> {
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata().map_err(|_| denied())?;
        Ok(FileIdentity { volume: m.dev(), index: m.ino(), length: m.len(),
            modified: (m.mtime(), m.mtime_nsec()), changed: (m.ctime(), m.ctime_nsec()),
            links: m.nlink(), attributes: m.mode() })
    }
    #[cfg(windows)] { win::identity(file) }
    #[cfg(not(any(unix, windows)))] { let _ = file; Err(denied()) }
}

/// Reject ambiguous roots, dot segments, alternate data streams and reparse spelling.
pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() || path.as_os_str().is_empty() { return Err(denied()); }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push(component.as_os_str()),
            #[cfg(windows)]
            Component::Prefix(prefix) => match prefix.kind() {
                std::path::Prefix::Disk(_) => normalized.push(prefix.as_os_str()),
                _ => return Err(denied()),
            },
            Component::Normal(name) => {
                #[cfg(windows)] {
                    let s = name.to_str().ok_or_else(denied)?;
                    if s.contains(':') || s.ends_with('.') || s.ends_with(' ') { return Err(denied()); }
                }
                normalized.push(name);
            }
            _ => return Err(denied()),
        }
    }
    if normalized.as_os_str() != path.as_os_str() { return Err(denied()); }
    Ok(normalized)
}

pub fn absolute_argument(path: &Path) -> Result<PathBuf, String> {
    let full = if path.is_absolute() { path.to_path_buf() } else {
        std::env::current_dir().map_err(|_| denied())?.join(path)
    };
    let mut out = PathBuf::new();
    for c in full.components() {
        match c { Component::CurDir => {}, Component::ParentDir => return Err(denied()), _ => out.push(c.as_os_str()) }
    }
    absolute_path(&out)
}

fn root_and_parts(path: &Path) -> Result<(PathBuf, Vec<std::ffi::OsString>), String> {
    let path = absolute_path(path)?;
    let mut root = PathBuf::new();
    let mut names = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => names.push(n.to_os_string()),
            Component::RootDir => root.push(c.as_os_str()),
            #[cfg(windows)]
            Component::Prefix(p) => root.push(p.as_os_str()),
            _ => return Err(denied()),
        }
    }
    Ok((root, names))
}

fn no_reparse(file: &File) -> Result<(), String> {
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if file.metadata().map_err(|_| denied())?.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(denied()); }
    }
    #[cfg(not(windows))] { let _ = file; }
    Ok(())
}

fn check_owner(file: &File, private: bool, ancestor: bool) -> Result<(), String> {
    no_reparse(file)?;
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata().map_err(|_| denied())?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || (private && !ancestor && m.mode() & 0o077 != 0) {
            return Err(denied());
        }
        Ok(())
    }
    #[cfg(windows)] { win::check_acl(file, private && !ancestor, ancestor) }
    #[cfg(not(any(unix, windows)))] { let _ = (file, private, ancestor); Err(denied()) }
}

fn walk(path: &Path, protected: bool, private: bool) -> Result<(Dir, Vec<(PathBuf, FileIdentity)>), String> {
    let (root, names) = root_and_parts(path)?;
    let mut dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).map_err(|_| denied())?;
    let mut actual = root;
    let mut held = Vec::new();
    let first = dir.try_clone().map_err(|_| denied())?.into_std_file();
    no_reparse(&first)?;
    if protected { check_owner(&first, private, !names.is_empty())?; }
    held.push((actual.clone(), file_identity(&first)?));
    for (i, name) in names.iter().enumerate() {
        dir = dir.open_dir_nofollow(name).map_err(|_| denied())?;
        actual.push(name);
        let f = dir.try_clone().map_err(|_| denied())?.into_std_file();
        no_reparse(&f)?;
        if !f.metadata().map_err(|_| denied())?.is_dir() { return Err(denied()); }
        if protected { check_owner(&f, private, i + 1 != names.len())?; }
        held.push((actual.clone(), file_identity(&f)?));
    }
    Ok((dir, held))
}

/// No-follow directory descriptor whose entire path is owned by the machine authority.
pub struct ProtectedDirectory {
    dir: Dir, path: PathBuf, private: bool, identities: Vec<(PathBuf, FileIdentity)>,
}
impl ProtectedDirectory {
    pub fn dir(&self) -> &Dir { &self.dir }
    pub fn path(&self) -> &Path { &self.path }
    pub fn check_current(&self) -> Result<(), String> {
        let (fresh, ids) = walk(&self.path, true, self.private)?;
        if ids.len() != self.identities.len() || !ids.iter().zip(&self.identities)
            .all(|((a, x), (b, y))| a == b && x.same_object(y)) { return Err(denied()); }
        let held = self.dir.try_clone().map_err(|_| denied())?.into_std_file();
        let now = fresh.into_std_file();
        if !file_identity(&held)?.same_object(&file_identity(&now)?) { return Err(denied()); }
        Ok(())
    }
}

pub fn protected_directory(path: &Path, private: bool) -> Result<ProtectedDirectory, String> {
    let path = absolute_path(path)?;
    let (dir, identities) = walk(&path, true, private)?;
    Ok(ProtectedDirectory { dir, path, private, identities })
}

/// Open an untrusted regular input without following a symlink in any component.
pub fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    let path = absolute_path(path)?;
    let (dir, _) = walk(path.parent().ok_or_else(denied)?, false, false)?;
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = dir.open_with(path.file_name().ok_or_else(denied)?, &options).map_err(|_| denied())?.into_std();
    no_reparse(&file)?;
    if !file.metadata().map_err(|_| denied())?.is_file() || file_identity(&file)?.links != 1 { return Err(denied()); }
    Ok(file)
}

pub(crate) fn open_protected_file(path: &Path, private: bool, writable: bool) -> Result<File, String> {
    let parent = protected_directory(path.parent().ok_or_else(denied)?, private)?;
    let mut options = OpenOptions::new();
    options.read(true).write(writable).follow(FollowSymlinks::No).nonblock(true);
    let file = parent.dir.open_with(path.file_name().ok_or_else(denied)?, &options).map_err(|_| denied())?.into_std();
    if !file.metadata().map_err(|_| denied())?.is_file() || file_identity(&file)?.links != 1 { return Err(denied()); }
    check_owner(&file, private, false)?;
    parent.check_current()?;
    Ok(file)
}

pub(crate) fn read_protected(path: &Path, private: bool, maximum: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut file = open_protected_file(path, private, false)?;
    let identity = file_identity(&file)?;
    if identity.length == 0 || identity.length > maximum as u64 { return Err(denied()); }
    let mut bytes = Zeroizing::new(Vec::with_capacity(identity.length as usize));
    (&mut file).take(maximum as u64 + 1).read_to_end(&mut bytes).map_err(|_| denied())?;
    if bytes.len() != identity.length as usize || file_identity(&file)? != identity { return Err(denied()); }
    let fresh = open_protected_file(path, private, false)?;
    if file_identity(&fresh)? != identity { return Err(denied()); }
    Ok(bytes)
}

pub(crate) fn require_admin() -> Result<(), String> {
    #[cfg(unix)] {
        if rustix::process::getuid().is_root() && rustix::process::geteuid().is_root() { Ok(()) } else { Err(denied()) }
    }
    #[cfg(windows)] { win::require_admin() }
    #[cfg(not(any(unix, windows)))] { Err(denied()) }
}

pub fn protect_created_file(file: &File, private: bool, executable: bool) -> Result<(), String> {
    require_admin()?;
    if !file.metadata().map_err(|_| denied())?.is_file() || file_identity(file)?.links != 1 { return Err(denied()); }
    #[cfg(unix)] {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if file.metadata().map_err(|_| denied())?.uid() != 0 { return Err(denied()); }
        let mode = if private { if executable { 0o700 } else { 0o600 } } else if executable { 0o755 } else { 0o644 };
        file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(|_| denied())?;
    }
    #[cfg(windows)] { let _ = executable; win::protect(file, private, false)?; }
    check_owner(file, private, false)
}

pub fn protect_created_directory(dir: &Dir, private: bool) -> Result<(), String> {
    require_admin()?;
    let file = dir.try_clone().map_err(|_| denied())?.into_std_file();
    if !file.metadata().map_err(|_| denied())?.is_dir() { return Err(denied()); }
    #[cfg(unix)] {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if file.metadata().map_err(|_| denied())?.uid() != 0 { return Err(denied()); }
        file.set_permissions(std::fs::Permissions::from_mode(if private { 0o700 } else { 0o755 })).map_err(|_| denied())?;
    }
    #[cfg(windows)] { win::protect(&file, private, true)?; }
    check_owner(&file, private, false)
}

pub(crate) fn single_name(name: &Path) -> Result<(), String> {
    if name.components().count() != 1 || !matches!(name.components().next(), Some(Component::Normal(_))) { return Err(denied()); }
    #[cfg(windows)] {
        let s = name.to_str().ok_or_else(denied)?;
        if s.contains(':') || s.ends_with('.') || s.ends_with(' ') { return Err(denied()); }
    }
    Ok(())
}

pub(crate) fn create_directory(parent: &ProtectedDirectory, name: &Path, private: bool) -> Result<ProtectedDirectory, String> {
    require_admin()?; single_name(name)?; parent.check_current()?;
    #[cfg(unix)] {
        use cap_std::fs::DirBuilderExt;
        let mut builder = cap_std::fs::DirBuilder::new();
        builder.mode(0o700);
        parent.dir.create_dir_with(name, &builder).map_err(|_| denied())?;
    }
    #[cfg(windows)] { win::create_directory(&parent.path.join(name), private)?; }
    #[cfg(not(any(unix, windows)))] { return Err(denied()); }
    let child = parent.dir.open_dir_nofollow(name).map_err(|_| denied())?;
    protect_created_directory(&child, private)?;
    protected_directory(&parent.path.join(name), private)
}

pub(crate) fn write_new(parent: &ProtectedDirectory, name: &Path, bytes: &[u8], private: bool, executable: bool) -> Result<(), String> {
    require_admin()?; single_name(name)?; parent.check_current()?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true).follow(FollowSymlinks::No);
    #[cfg(unix)] { use cap_std::fs::OpenOptionsExt; options.mode(0o600); }
    let mut file = parent.dir.open_with(name, &options).map_err(|_| denied())?.into_std();
    protect_created_file(&file, private, executable)?;
    file.write_all(bytes).map_err(|_| denied())?;
    file.sync_all().map_err(|_| denied())?;
    parent.check_current()
}

/// Publish only an absent destination, preserving both admitted parent descriptors.
pub fn publish_noreplace(from: &ProtectedDirectory, from_name: &Path, to: &ProtectedDirectory, to_name: &Path) -> Result<(), String> {
    single_name(from_name)?; single_name(to_name)?;
    from.check_current()?; to.check_current()?;
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))] {
        rustix::fs::renameat_with(from.dir(), from_name, to.dir(), to_name, rustix::fs::RenameFlags::NOREPLACE).map_err(|_| denied())?;
    }
    #[cfg(windows)] { win::move_path(&from.path.join(from_name), &to.path.join(to_name), false)?; }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", windows)))] { return Err(denied()); }
    sync_directory(from)?;
    if from.path != to.path { sync_directory(to)?; }
    Ok(())
}

pub(crate) fn replace_file(parent: &ProtectedDirectory, temporary: &Path, current: &Path) -> Result<(), String> {
    single_name(temporary)?; single_name(current)?; parent.check_current()?;
    #[cfg(unix)] { parent.dir.rename(temporary, parent.dir(), current).map_err(|_| denied())?; }
    #[cfg(windows)] { win::move_path(&parent.path.join(temporary), &parent.path.join(current), true)?; }
    #[cfg(not(any(unix, windows)))] { return Err(denied()); }
    sync_directory(parent)
}

pub fn sync_directory(dir: &ProtectedDirectory) -> Result<(), String> {
    dir.check_current()?;
    sync_capability_directory(dir.dir())
}

pub fn sync_capability_directory(dir: &Dir) -> Result<(), String> {
    let file = dir.try_clone().map_err(|_| denied())?.into_std_file();
    #[cfg(unix)] { file.sync_all().map_err(|_| denied()) }
    // Windows does not promise directory-handle FlushFileBuffers durability.
    // Flush the actual local volume containing this retained directory instead.
    #[cfg(windows)] { win::flush_volume(&file) }
    #[cfg(not(any(unix, windows)))] { let _ = file; Err(denied()) }
}

pub(crate) fn authority_root() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")] { Ok(PathBuf::from("/Library/Application Support/KI/Voynich")) }
    #[cfg(all(unix, not(target_os = "macos")))] { Ok(PathBuf::from("/etc/ki/voynich")) }
    #[cfg(windows)] { Ok(win::program_data()?.join("KI").join("Voynich")) }
    #[cfg(not(any(unix, windows)))] { Err(denied()) }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_ProgramData};

    fn wide(path: &Path) -> Result<Vec<u16>, String> {
        let mut result: Vec<u16> = path.as_os_str().encode_wide().collect();
        if result.is_empty() || result.contains(&0) || result.len() > 32760 { return Err(denied()); }
        result.push(0); Ok(result)
    }
    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: this allocation is returned by the Windows LocalAlloc-based security APIs.
            if !self.0.is_null() { unsafe { LocalFree(self.0); } }
        }
    }
    fn admin_sid(sid: PSID) -> bool {
        // SAFETY: callers pass a SID validated inside an OS-owned security descriptor.
        unsafe { !sid.is_null() && IsValidSid(sid) != 0
            && (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0) }
    }
    fn installer_sid(sid: PSID) -> bool {
        let account: Vec<u16> = "NT SERVICE\\TrustedInstaller\0".encode_utf16().collect();
        let mut raw = [0u32; 32];
        let mut size = std::mem::size_of_val(&raw) as u32;
        let mut domain = [0u16; 256]; let mut domain_size = domain.len() as u32; let mut kind = 0;
        // SAFETY: all output pointers refer to bounded local arrays; the system reports any insufficient buffer.
        unsafe { LookupAccountNameW(std::ptr::null(), account.as_ptr(), raw.as_mut_ptr().cast(), &mut size,
            domain.as_mut_ptr(), &mut domain_size, &mut kind) != 0 && EqualSid(sid, raw.as_mut_ptr().cast()) != 0 }
    }
    pub(super) fn identity(file: &File) -> Result<FileIdentity, String> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed live file handle and correctly sized output object remain valid throughout the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 { return Err(denied()); }
        let ticks = |t: windows_sys::Win32::Foundation::FILETIME| ((t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64) as i64;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(denied()); }
        Ok(FileIdentity { volume: info.dwVolumeSerialNumber as u64,
            index: (info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64,
            length: (info.nFileSizeHigh as u64) << 32 | info.nFileSizeLow as u64,
            modified: (ticks(info.ftLastWriteTime), 0), changed: (ticks(info.ftCreationTime), 0),
            links: info.nNumberOfLinks as u64, attributes: info.dwFileAttributes })
    }
    pub(super) fn check_acl(file: &File, private: bool, ancestor: bool) -> Result<(), String> {
        let mut owner = std::ptr::null_mut(); let mut acl = std::ptr::null_mut(); let mut descriptor = std::ptr::null_mut();
        // SAFETY: GetSecurityInfo returns one allocated descriptor; all interior pointers remain live under Descriptor.
        let result = unsafe { GetSecurityInfo(file.as_raw_handle(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(),
            &mut acl, std::ptr::null_mut(), &mut descriptor) };
        let _allocation = Descriptor(descriptor);
        if result != 0 || acl.is_null() || !(admin_sid(owner) || (ancestor && installer_sid(owner))) { return Err(denied()); }
        // SAFETY: successful GetSecurityInfo supplied a valid ACL within the retained descriptor.
        let count = unsafe { (*acl).AceCount };
        if count > 256 { return Err(denied()); }
        for index in 0..u32::from(count) {
            let mut raw = std::ptr::null_mut();
            // SAFETY: the ACL is live and index is bounded by AceCount.
            if unsafe { GetAce(acl, index, &mut raw) } == 0 || raw.is_null() { return Err(denied()); }
            // SAFETY: GetAce yields a validated ACE containing an ACE_HEADER.
            let header = unsafe { &*raw.cast::<ACE_HEADER>() };
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 { continue; }
            // Deny ACEs cannot broaden access. Unsupported conditional/object grants fail closed.
            if header.AceType == 1 { continue; }
            if header.AceType != 0 || usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() { return Err(denied()); }
            // SAFETY: size/type checked above; SidStart begins the SID stored inline in this ACE.
            let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
            // SAFETY: ACE size is checked; IsValidSid and length constrain the SID before inspection.
            if unsafe { IsValidSid(sid) } == 0 || unsafe { GetLengthSid(sid) } as usize + 8 > usize::from(header.AceSize) { return Err(denied()); }
            if admin_sid(sid) || (ancestor && installer_sid(sid)) { continue; }
            let destructive = DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD | GENERIC_WRITE | GENERIC_ALL;
            let leaf_write = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
            let confidential = FILE_READ_DATA | FILE_READ_EA | GENERIC_READ;
            if ace.Mask & (destructive | if ancestor { 0 } else { leaf_write } | if private { confidential } else { 0 }) != 0 {
                return Err(denied());
            }
        }
        Ok(())
    }
    fn descriptor(private: bool, directory: bool) -> Result<Descriptor, String> {
        let inherit = if directory { "OICI" } else { "" };
        let mut sddl = format!("O:BAG:BAD:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)");
        if !private { sddl.push_str(&format!("(A;{inherit};GRGX;;;BU)")); }
        let mut text: Vec<u16> = sddl.encode_utf16().collect(); text.push(0);
        let mut pointer = std::ptr::null_mut();
        // SAFETY: a nul-terminated immutable UTF16 buffer and valid output pointer are supplied.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1,
            &mut pointer, std::ptr::null_mut()) } == 0 { return Err(denied()); }
        Ok(Descriptor(pointer))
    }
    pub(super) fn require_admin() -> Result<(), String> {
        let mut raw = [0u32; 32]; let mut length = std::mem::size_of_val(&raw) as u32; let mut member = 0;
        // SAFETY: aligned buffer exceeds SECURITY_MAX_SID_SIZE; null token requests the effective token, including UAC filtering.
        let ok = unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), raw.as_mut_ptr().cast(), &mut length) != 0
            && CheckTokenMembership(std::ptr::null_mut(), raw.as_mut_ptr().cast(), &mut member) != 0 };
        if ok && member != 0 { Ok(()) } else { Err(denied()) }
    }
    pub(super) fn protect(file: &File, private: bool, directory: bool) -> Result<(), String> {
        let d = descriptor(private, directory)?;
        let mut owner = std::ptr::null_mut(); let mut acl = std::ptr::null_mut();
        let mut defaulted = 0; let mut present = 0;
        // SAFETY: descriptor is live; valid output pointers receive its interior owner and DACL.
        if unsafe { GetSecurityDescriptorOwner(d.0, &mut owner, &mut defaulted) } == 0
            || unsafe { GetSecurityDescriptorDacl(d.0, &mut present, &mut acl, &mut defaulted) } == 0 || present == 0 || acl.is_null() {
            return Err(denied());
        }
        // ReOpenFile addresses this same object, without a path lookup or reparse race.
        // SAFETY: the original handle is live; Windows returns a separately owned handle.
        let handle = unsafe { ReOpenFile(file.as_raw_handle(), READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 }) };
        if handle == INVALID_HANDLE_VALUE { return Err(denied()); }
        // SAFETY: this successful newly returned handle is owned exactly once by File.
        let security_file = unsafe { File::from_raw_handle(handle) };
        // SAFETY: descriptor interior pointers remain live; handle has the explicit requested security access.
        if unsafe { SetSecurityInfo(security_file.as_raw_handle(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner, std::ptr::null_mut(), acl, std::ptr::null()) } != 0 { return Err(denied()); }
        Ok(())
    }
    pub(super) fn create_directory(path: &Path, private: bool) -> Result<(), String> {
        let path = wide(path)?; let d = descriptor(private, true)?;
        let attributes = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: d.0, bInheritHandle: 0 };
        // SAFETY: live nul-terminated path and live security descriptor are held across exclusive creation.
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 { return Err(denied()); }
        Ok(())
    }
    pub(super) fn move_path(from: &Path, to: &Path, replace: bool) -> Result<(), String> {
        let from = wide(from)?; let to = wide(to)?;
        let flags = MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 };
        // SAFETY: paths are normalized under admitted machine-owned parents; no reparse components or untrusted mutation.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 { return Err(denied()); }
        Ok(())
    }
    pub(super) fn flush_volume(file: &File) -> Result<(), String> {
        let mut buffer = vec![0u16; 32768];
        // SAFETY: the retained directory handle and bounded writable UTF16 buffer are valid.
        let count = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, VOLUME_NAME_DOS) };
        if count == 0 || count as usize >= buffer.len() { return Err(denied()); }
        let path = String::from_utf16(&buffer[..count as usize]).map_err(|_| denied())?;
        let bytes = path.as_bytes();
        if !path.starts_with("\\\\?\\") || bytes.get(5) != Some(&b':') || !bytes.get(4).is_some_and(u8::is_ascii_alphabetic) {
            return Err(denied());
        }
        let volume = format!("\\\\.\\{}:", bytes[4] as char);
        use std::os::windows::fs::OpenOptionsExt;
        let volume = std::fs::OpenOptions::new().read(true).write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(volume).map_err(|_| denied())?;
        volume.sync_all().map_err(|_| denied())
    }

    fn argument_units(value: &std::ffi::OsStr) -> Result<Vec<u16>, String> {
        let units: Vec<u16> = value.encode_wide().collect();
        if units.contains(&0) || units.len() > 32760 { return Err(denied()); }
        let mut encoded = vec![b'"' as u16];
        let mut slashes = 0usize;
        for unit in units {
            if unit == b'\\' as u16 { slashes += 1; continue; }
            if unit == b'"' as u16 {
                encoded.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2 + 1));
            } else { encoded.extend(std::iter::repeat_n(b'\\' as u16, slashes)); }
            slashes = 0; encoded.push(unit);
        }
        encoded.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2)); encoded.push(b'"' as u16);
        Ok(encoded)
    }
    struct Attributes { storage: Vec<usize> }
    impl Attributes {
        fn pointer(&mut self) -> windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
            self.storage.as_mut_ptr().cast()
        }
        fn new() -> Result<Self, String> {
            use windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList;
            let mut size = 0usize;
            // SAFETY: the documented size query writes only the supplied usize.
            unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size); }
            if size == 0 || size > 65536 { return Err(denied()); }
            let words = size.div_ceil(std::mem::size_of::<usize>());
            let mut storage = vec![0usize; words];
            // SAFETY: heap buffer has pointer alignment and at least the OS-requested size.
            if unsafe { InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &mut size) } == 0 { return Err(denied()); }
            Ok(Self { storage })
        }
    }
    impl Drop for Attributes {
        fn drop(&mut self) {
            // SAFETY: constructed only after successful initialization; backing allocation is still live.
            unsafe { windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList(self.pointer()); }
        }
    }
    fn duplicate_stdio(which: u32) -> Result<std::os::windows::io::OwnedHandle, String> {
        use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
        use windows_sys::Win32::System::Console::GetStdHandle;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: queries the current process's standard handle without transferring ownership.
        let mut source = unsafe { GetStdHandle(which) };
        let fallback = if source.is_null() || source == INVALID_HANDLE_VALUE {
            let file = std::fs::OpenOptions::new().read(true).write(true).open("NUL").map_err(|_| denied())?;
            source = file.as_raw_handle(); Some(file)
        } else { None };
        let mut result = std::ptr::null_mut();
        // SAFETY: source is a live OS handle; duplication creates a distinct inheritable handle.
        let ok = unsafe { DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &mut result,
            0, 1, DUPLICATE_SAME_ACCESS) };
        drop(fallback);
        if ok == 0 || result.is_null() || result == INVALID_HANDLE_VALUE { return Err(denied()); }
        // SAFETY: this successful duplicate is owned by this value exactly once.
        Ok(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(result) })
    }
    pub(super) fn run_child(command: &std::process::Command, authority: &crate::authority::AuthorityLease) -> Result<i32, String> {
        use std::os::windows::io::OwnedHandle;
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Console::{STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
        use windows_sys::Win32::System::JobObjects::*;
        use windows_sys::Win32::System::Threading::*;
        let executable = wide(Path::new(command.get_program()))?;
        let cwd = wide(command.get_current_dir().ok_or_else(denied)?)?;
        let mut line = argument_units(command.get_program())?;
        let mut count = 0usize;
        for argument in command.get_args() {
            count += 1; if count > 128 { return Err(denied()); }
            line.push(b' ' as u16); line.extend(argument_units(argument)?);
        }
        if line.len() >= 32760 { return Err(denied()); }
        line.push(0);
        let mut rows = Vec::new();
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                let key_units: Vec<u16> = key.encode_wide().collect();
                let value_units: Vec<u16> = value.encode_wide().collect();
                if key_units.is_empty() || key_units.contains(&0) || key_units.contains(&(b'=' as u16))
                    || value_units.contains(&0) { return Err(denied()); }
                let mut row = key_units; row.push(b'=' as u16); row.extend(value_units); rows.push(row);
            }
        }
        rows.sort_by(|a, b| String::from_utf16_lossy(a).to_uppercase().cmp(&String::from_utf16_lossy(b).to_uppercase()));
        let mut environment = Vec::new();
        for row in rows { environment.extend(row); environment.push(0); }
        environment.push(0); if environment.len() == 1 { environment.push(0); }
        if environment.len() > 32760 { return Err(denied()); }

        // Job handles are deliberately non-inheritable. The OS closes the last handle on launcher death.
        // SAFETY: null security attributes and name request an unnamed, non-inheritable job.
        let raw_job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw_job.is_null() { return Err(denied()); }
        // SAFETY: successful job creation transfers one owned kernel handle.
        let job = unsafe { OwnedHandle::from_raw_handle(raw_job) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the exact documented structure and its checked size are provided.
        if unsafe { SetInformationJobObject(job.as_raw_handle(), JobObjectExtendedLimitInformation,
            std::ptr::addr_of!(limits).cast(), std::mem::size_of_val(&limits) as u32) } == 0 { return Err(denied()); }
        let stdin = duplicate_stdio(STD_INPUT_HANDLE)?;
        let stdout = duplicate_stdio(STD_OUTPUT_HANDLE)?;
        let stderr = duplicate_stdio(STD_ERROR_HANDLE)?;
        let inherited = [stdin.as_raw_handle(), stdout.as_raw_handle(), stderr.as_raw_handle()];
        let jobs = [job.as_raw_handle()];
        let mut attributes = Attributes::new()?;
        // SAFETY: both handle arrays outlive the initialized attribute list and CreateProcess call.
        if unsafe { UpdateProcThreadAttribute(attributes.pointer(), 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherited.as_ptr().cast(), std::mem::size_of_val(&inherited), std::ptr::null_mut(), std::ptr::null()) } == 0
            || unsafe { UpdateProcThreadAttribute(attributes.pointer(), 0, PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            jobs.as_ptr().cast(), std::mem::size_of_val(&jobs), std::ptr::null_mut(), std::ptr::null()) } == 0 { return Err(denied()); }
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0]; startup.StartupInfo.hStdOutput = inherited[1]; startup.StartupInfo.hStdError = inherited[2];
        startup.lpAttributeList = attributes.pointer();
        let mut process = PROCESS_INFORMATION::default();
        let guard = authority.publication_guard()?;
        // The job-list attribute makes assignment atomic with process creation, even if this launcher dies before ResumeThread.
        // SAFETY: buffers and exact startup/process structures stay live; payload runs with the unchanged ordinary caller token.
        if unsafe { CreateProcessW(executable.as_ptr(), line.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 1,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT, environment.as_ptr().cast(),
            cwd.as_ptr(), &startup.StartupInfo, &mut process) } == 0 { return Err(denied()); }
        // SAFETY: CreateProcess transferred ownership of these two distinct valid handles.
        let process_handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
        let thread_handle = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
        // SAFETY: this is the retained primary thread of the newly created suspended job member.
        if unsafe { ResumeThread(thread_handle.as_raw_handle()) } == u32::MAX { return Err(denied()); }
        drop(guard);
        loop {
            // SAFETY: process handle stays owned; the bounded wait permits current-policy checks without retaining its lock.
            match unsafe { WaitForSingleObject(process_handle.as_raw_handle(), 1000) } {
                WAIT_OBJECT_0 => break,
                WAIT_TIMEOUT => {
                    if authority.check_current().is_err() {
                        // SAFETY: this private job contains only the admitted payload and its descendants.
                        unsafe { TerminateJobObject(job.as_raw_handle(), 1); }
                        return Err("Current release authority ended; its job was stopped".into());
                    }
                }
                _ => return Err(denied()),
            }
        }
        let mut exit_code = 1u32;
        if unsafe { GetExitCodeProcess(process_handle.as_raw_handle(), &mut exit_code) } == 0 { return Err(denied()); }
        drop(job); // also removes any remaining descendants after the admitted process exits.
        Ok(exit_code as i32)
    }

    pub(super) fn program_data() -> Result<PathBuf, String> { known_folder(&FOLDERID_ProgramData) }
    pub(super) fn require_ordinary_token() -> Result<(), String> {
        for kind in [WinBuiltinAdministratorsSid, WinLocalSystemSid] {
            let mut raw = [0u32; 32]; let mut length = std::mem::size_of_val(&raw) as u32; let mut member = 0;
            // SAFETY: bounded SID buffer and effective-token membership query, as in require_admin.
            let ok = unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), raw.as_mut_ptr().cast(), &mut length) != 0
                && CheckTokenMembership(std::ptr::null_mut(), raw.as_mut_ptr().cast(), &mut member) != 0 };
            if !ok || member != 0 { return Err(denied()); }
        }
        Ok(())
    }
    pub(super) fn known_folder(folder: &windows_sys::core::GUID) -> Result<PathBuf, String> {
        let mut text = std::ptr::null_mut();
        // SAFETY: requests the machine known folder, never an environment-supplied path.
        if unsafe { SHGetKnownFolderPath(folder, 0, std::ptr::null_mut(), &mut text) } < 0 || text.is_null() { return Err(denied()); }
        let mut length = 0usize;
        // SAFETY: SHGetKnownFolderPath provides a nul-terminated allocation; bound path scanning to the Windows path limit.
        while length < 32768 && unsafe { *text.add(length) } != 0 { length += 1; }
        let result = if length == 32768 { Err(denied()) } else {
            // SAFETY: scanned range is within the returned nul-terminated allocation.
            let units = unsafe { std::slice::from_raw_parts(text, length) };
            Ok(PathBuf::from(std::ffi::OsString::from_wide(units)))
        };
        // SAFETY: SHGetKnownFolderPath uses the COM task allocator.
        unsafe { CoTaskMemFree(text.cast()); }
        result
    }
}


/// Imported payloads run only with the ordinary caller token, never with custody privileges.
pub fn require_unprivileged() -> Result<(), String> {
    #[cfg(unix)] {
        if rustix::process::getuid().is_root() || rustix::process::geteuid().is_root()
            || rustix::process::getuid() != rustix::process::geteuid()
            || rustix::process::getgid() != rustix::process::getegid() { return Err(denied()); }
        Ok(())
    }
    #[cfg(windows)] {
        win::require_ordinary_token()
    }
    #[cfg(not(any(unix, windows)))] { Err(denied()) }
}

#[cfg(windows)]
pub(crate) fn windows_directory() -> Result<PathBuf, String> {
    win::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Windows)
}


/// Created only by the installed custodian's detached Unix supervision route.
pub struct ParentWatch { parent: u32 }
impl ParentWatch {
    #[cfg(unix)]
    fn current(&self) -> bool {
        rustix::process::getppid().map(|pid| pid.as_raw() as u32) == Some(self.parent)
    }
}
pub fn begin_supervision(expected_parent: u32) -> Result<ParentWatch, String> {
    require_unprivileged()?;
    #[cfg(unix)] {
        if expected_parent < 2 || std::env::current_exe().map_err(|_| denied())? != crate::authority::verified_custodian_path()? {
            return Err(denied());
        }
        let watch = ParentWatch { parent: expected_parent };
        if !watch.current() { return Err(denied()); }
        // A distinct session keeps terminal Ctrl+C from killing the cleanup supervisor.
        // The inherited UART descriptors remain open; no controlling terminal is acquired.
        rustix::process::setsid().map_err(|_| denied())?;
        if !watch.current() { return Err(denied()); }
        Ok(watch)
    }
    #[cfg(not(unix))] { let _ = expected_parent; Err(denied()) }
}

/// Launch the pinned custodian supervisor before any imported payload is created.
pub fn launch_supervisor(bundle: &Path, entry: &str, arguments: &[std::ffi::OsString]) -> Result<i32, String> {
    require_unprivileged()?;
    #[cfg(unix)] {
        let executable = crate::authority::verified_custodian_path()?;
        let mut child = std::process::Command::new(executable)
            .arg("__release-supervise").arg(std::process::id().to_string()).arg(bundle).arg(entry).arg("--")
            .args(arguments).env_clear().current_dir(bundle)
            .stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit())
            .spawn().map_err(|_| denied())?;
        let status = child.wait().map_err(|_| denied())?;
        use std::os::unix::process::ExitStatusExt;
        Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
    }
    #[cfg(not(unix))] { let _ = (bundle, entry, arguments); Err(denied()) }
}

#[cfg(unix)]
fn finish_group(child: &mut std::process::Child, group: rustix::process::Pid) {
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
    // Cleanup is bounded even when the payload or one of its descendants ignores TERM.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    let reap_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while std::time::Instant::now() < reap_deadline {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// Run only with an ordinary token and retain the authority fence through actual process creation.
pub fn run_child(mut command: std::process::Command, authority: &crate::authority::AuthorityLease,
    parent: Option<&ParentWatch>) -> Result<i32, String> {
    require_unprivileged()?;
    absolute_path(Path::new(command.get_program()))?;
    let explicit_environment: Vec<(std::ffi::OsString, std::ffi::OsString)> = command.get_envs()
        .filter_map(|(key, value)| value.map(|v| (key.to_os_string(), v.to_os_string()))).collect();
    command.env_clear();
    for (key, value) in explicit_environment { command.env(key, value); }
    command.stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit());
    #[cfg(unix)] {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let parent = parent.ok_or_else(denied)?;
        if !parent.current() { return Err(denied()); }
        command.process_group(0);
        let guard = authority.publication_guard()?;
        if !parent.current() { return Err(denied()); }
        let mut child = command.spawn().map_err(|_| denied())?;
        let group = rustix::process::Pid::from_child(&child);
        drop(guard);
        let mut next_authority_check = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if std::time::Instant::now() >= next_authority_check {
                if authority.check_current().is_err() {
                    finish_group(&mut child, group);
                    return Err("Current release authority ended; its process group was stopped".into());
                }
                next_authority_check = std::time::Instant::now() + std::time::Duration::from_secs(1);
            }
            if !parent.current() {
                finish_group(&mut child, group);
                return Err("Release launcher ended; its process group was stopped".into());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    // A completed leader cannot leave daemonized members of its admitted process group.
                    finish_group(&mut child, group);
                    return Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(_) => { finish_group(&mut child, group); return Err(denied()); }
            }
        }
    }
    #[cfg(windows)] {
        if parent.is_some() { return Err(denied()); }
        win::run_child(&command, authority)
    }
    #[cfg(not(any(unix, windows)))] { let _ = (command, authority, parent); Err(denied()) }
}
