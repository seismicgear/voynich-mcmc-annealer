//! Capability-relative archive storage. No path resolution follows a symlink.
use super::{archive_member_path, hexadecimal, random, ArchiveError, FileRecord, TreeManifest, MAX_ARTIFACTS, MAX_ARTIFACT_BYTES, ARCHIVE_CHUNK_BYTES};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt as PortableMetadataExt, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use zeroize::Zeroizing;

pub(super) fn absolute_dir(path: &Path) -> Result<Dir, ArchiveError> {
    if !path.is_absolute() { return Err(ArchiveError::InvalidPath); }
    #[cfg(unix)]
    let (mut directory, consumed) =
        (Dir::open_ambient_dir("/", cap_std::ambient_authority())?, 1usize);
    #[cfg(windows)]
    let (mut directory, consumed) = {
        use std::path::Prefix;
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(ArchiveError::InvalidPath);
        };
        let Prefix::Disk(drive) = prefix.kind() else { return Err(ArchiveError::InvalidPath); };
        if components.next() != Some(Component::RootDir) { return Err(ArchiveError::InvalidPath); }
        let drive_root = format!("{}:\\", char::from(drive));
        (Dir::open_ambient_dir(drive_root, cap_std::ambient_authority())?, 2usize)
    };
    #[cfg(not(any(unix, windows)))]
    return Err(ArchiveError::InvalidPath);
    #[cfg(any(unix, windows))]
    {
        for component in path.components().skip(consumed) {
            let Component::Normal(name) = component else { return Err(ArchiveError::InvalidPath); };
            directory = directory.open_dir_nofollow(name)?;
        }
        Ok(directory)
    }
}

pub(super) fn directory(
    root: &Dir, relative: &str, create: bool,
) -> Result<Dir, ArchiveError> {
    let path = archive_member_path(relative)?;
    let mut directory = root.try_clone()?;
    for component in path.components() {
        let Component::Normal(name) = component else { return Err(ArchiveError::InvalidPath); };
        let mut created = false;
        if create {
            match directory.create_dir(name) {
                Ok(()) => { created = true; }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        directory = directory.open_dir_nofollow(name)?;
        if created {
            crate::native::protect_created_directory(&directory, true)
                .map_err(|_| ArchiveError::Authority)?;
        }
    }
    Ok(directory)
}

fn parent(root: &Dir, relative: &str, create: bool) -> Result<(Dir, String), ArchiveError> {
    archive_member_path(relative)?;
    if let Some((parents, name)) = relative.rsplit_once('/') {
        Ok((directory(root, parents, create)?, name.to_owned()))
    } else {
        Ok((root.try_clone()?, relative.to_owned()))
    }
}

pub(super) fn exists(root: &Dir, relative: &str) -> Result<bool, ArchiveError> {
    let path = archive_member_path(relative)?;
    let parts: Vec<_> = path.components().collect();
    let mut directory = root.try_clone()?;
    for (index, component) in parts.iter().enumerate() {
        let Component::Normal(name) = component else { return Err(ArchiveError::InvalidPath); };
        if index + 1 == parts.len() {
            return match directory.symlink_metadata(name) {
                Ok(metadata) if metadata.file_type().is_symlink() => Err(ArchiveError::InvalidPath),
                Ok(_) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error.into()),
            };
        }
        directory = match directory.open_dir_nofollow(name) {
            Ok(next) => next,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
    }
    Err(ArchiveError::InvalidPath)
}

pub(super) fn open(
    root: &Dir, relative: &str, writable: bool, create_new: bool,
) -> Result<File, ArchiveError> {
    let (directory, name) = parent(root, relative, create_new)?;
    let mut options = OpenOptions::new();
    options.read(true).write(writable).create_new(create_new).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = directory.open_with(name, &options).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists { ArchiveError::Exists }
        else { ArchiveError::Io }
    })?;
    if create_new {
        crate::native::protect_created_file(&file.try_clone()?.into_std(), true, false)
            .map_err(|_| ArchiveError::Authority)?;
    }
    let metadata = file.metadata()?;
    if !metadata.is_file() { return Err(ArchiveError::InvalidPath); }
    if PortableMetadataExt::nlink(&metadata) != 1 {
        return Err(ArchiveError::InvalidPath);
    }
    Ok(file)
}

pub(super) fn open_or_create(root: &Dir, relative: &str) -> Result<File, ArchiveError> {
    match open(root, relative, true, true) {
        Ok(file) => Ok(file),
        Err(ArchiveError::Exists) => open(root, relative, true, false),
        Err(error) => Err(error),
    }
}

pub(super) fn read_small(root: &Dir, relative: &str, maximum: usize) -> Result<Vec<u8>, ArchiveError> {
    let mut file = open(root, relative, false, false)?;
    let size = file.metadata()?.len();
    if size > maximum as u64 { return Err(ArchiveError::TooLarge); }
    let mut bytes = Vec::with_capacity(size as usize);
    Read::by_ref(&mut file).take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size { return Err(ArchiveError::Integrity); }
    Ok(bytes)
}

pub(super) fn sync_dir(directory: &Dir) -> Result<(), ArchiveError> {
    crate::native::sync_capability_directory(directory).map_err(|_| ArchiveError::Io)
}

pub(super) fn recover_publications(
    directory: &Dir, authority: &crate::authority::AuthorityLease,
) -> Result<(), ArchiveError> {
    let mut removed = 0usize;
    for entry in directory.entries()? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| ArchiveError::InvalidPath)?;
        let Some(suffix) = name.strip_prefix(".ki-publish-") else { continue; };
        if suffix.len() != 32 || super::decode_hex::<16>(suffix).is_err() || !entry.file_type()?.is_file() {
            return Err(ArchiveError::Integrity);
        }
        removed += 1;
        if removed > 32 { return Err(ArchiveError::TooLarge); }
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        directory.remove_file(name)?;
        sync_dir(directory)?;
    }
    Ok(())
}

pub(super) fn publish_new(root: &Dir, relative: &str, bytes: &[u8]) -> Result<(), ArchiveError> {
    let (directory, name) = parent(root, relative, true)?;
    let temporary = format!(".ki-publish-{}", hexadecimal(random::<16>()?.as_ref()));
    let mut file = open(&directory, &temporary, true, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // hard_link creates the destination atomically and never replaces it.
    directory.hard_link(&temporary, &directory, &name).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists { ArchiveError::Exists }
        else { ArchiveError::Io }
    })?;
    directory.remove_file(&temporary)?;
    sync_dir(&directory)
}

pub(super) fn publish_exact(root: &Dir, relative: &str, bytes: &[u8]) -> Result<(), ArchiveError> {
    if exists(root, relative)? {
        if read_small(root, relative, bytes.len())? != bytes { return Err(ArchiveError::Integrity); }
        return Ok(());
    }
    publish_new(root, relative, bytes)
}

pub(super) fn lock(directory: &Dir) -> Result<std::fs::File, ArchiveError> {
    let file = open_or_create(directory, "operation.lock")?.into_std();
    file.try_lock().map_err(|_| ArchiveError::Interrupted)?;
    Ok(file)
}

/// Resume only matching plaintext prefixes. Existing bytes are never rewritten.
pub(super) fn append_plaintext(
    root: &Dir, relative: &str, offset: u64, bytes: &[u8], total: u64,
) -> Result<bool, ArchiveError> {
    let file_exists = exists(root, relative)?;
    let mut file = open_or_create(root, relative)?;
    let size = file.metadata()?.len();
    let end = offset.checked_add(bytes.len() as u64).ok_or(ArchiveError::TooLarge)?;
    if size > total || size < offset || end > total { return Err(ArchiveError::Integrity); }
    let overlap = std::cmp::min(size - offset, bytes.len() as u64) as usize;
    let mut retained = zeroize::Zeroizing::new(vec![0; overlap]);
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut retained)?;
    if retained.as_slice() != &bytes[..overlap] { return Err(ArchiveError::Integrity); }
    if overlap < bytes.len() {
        file.seek(SeekFrom::Start(size))?;
        file.write_all(&bytes[overlap..])?;
        file.sync_all()?;
    }
    Ok(!file_exists || overlap < bytes.len())
}

pub(super) fn set_mode(root: &Dir, relative: &str, mode: u32) -> Result<(), ArchiveError> {
    if !matches!(mode, 0o100644 | 0o100755) { return Err(ArchiveError::Format); }
    let file = open(root, relative, false, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.into_std().set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    Ok(())
}

pub(super) fn publish_directory(
    source: &crate::native::ProtectedDirectory, source_name: &str,
    destination: &crate::native::ProtectedDirectory, destination_name: &str,
) -> Result<(), ArchiveError> {
    archive_member_path(source_name)?;
    archive_member_path(destination_name)?;
    if source_name.contains('/') { return Err(ArchiveError::InvalidPath); }
    source.check_current().map_err(|_| ArchiveError::Authority)?;
    destination.check_current().map_err(|_| ArchiveError::Authority)?;
    let (parent_relative, leaf) = destination_name.rsplit_once('/')
        .map(|(parent, leaf)| (Some(parent), leaf)).unwrap_or((None, destination_name));
    let target_parent = if let Some(relative) = parent_relative {
        directory(destination.dir(), relative, true)?;
        destination.path().join(relative)
    } else { destination.path().to_owned() };
    let target = crate::native::protected_directory(&target_parent, true)
        .map_err(|_| ArchiveError::Authority)?;
    crate::native::publish_noreplace(source, Path::new(source_name), &target, Path::new(leaf))
        .map_err(|_| ArchiveError::Io)?;
    crate::native::sync_directory(source).map_err(|_| ArchiveError::Io)?;
    crate::native::sync_directory(&target).map_err(|_| ArchiveError::Io)
}

pub(super) fn paths_overlap(first: &Path, second: &Path) -> Result<bool, ArchiveError> {
    fn inside(root: &Path, candidate: &Path) -> Result<bool, ArchiveError> {
        let root = directory_identity(&absolute_dir(root)?)?;
        let mut count = 0usize;
        for ancestor in candidate.ancestors() {
            if !ancestor.is_absolute() { break; }
            count += 1;
            if count > 256 { return Err(ArchiveError::InvalidPath); }
            let item = directory_identity(&absolute_dir(ancestor)?)?;
            if item.device == root.device && item.inode == root.inode { return Ok(true); }
        }
        Ok(false)
    }
    Ok(inside(first, second)? || inside(second, first)?)
}

pub(super) fn file_inside(file: &Path, root: &Path) -> Result<bool, ArchiveError> {
    let parent = file.parent().ok_or(ArchiveError::InvalidPath)?;
    let root_id = directory_identity(&absolute_dir(root)?)?;
    let mut count = 0usize;
    for ancestor in parent.ancestors() {
        if !ancestor.is_absolute() { break; }
        count += 1;
        if count > 256 { return Err(ArchiveError::InvalidPath); }
        let item = directory_identity(&absolute_dir(ancestor)?)?;
        if item.device == root_id.device && item.inode == root_id.inode { return Ok(true); }
    }
    Ok(false)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    bytes: u64,
    modified: cap_std::time::SystemTime,
    mode: u32,
    links: u64,
    #[cfg(unix)]
    changed_seconds: i64,
    #[cfg(unix)]
    changed_nanos: i64,
}

fn file_identity(file: &File) -> Result<Identity, ArchiveError> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || PortableMetadataExt::nlink(&metadata) != 1 {
        return Err(ArchiveError::InvalidPath);
    }
    identity(&metadata)
}

fn identity(metadata: &cap_std::fs::Metadata) -> Result<Identity, ArchiveError> {
    #[cfg(unix)]
    use cap_std::fs::MetadataExt;
    #[cfg(unix)]
    let mode = if MetadataExt::mode(metadata) & 0o111 == 0 { 0o100644 } else { 0o100755 };
    #[cfg(not(unix))]
    let mode = 0o100644;
    Ok(Identity {
        device: PortableMetadataExt::dev(metadata),
        inode: PortableMetadataExt::ino(metadata),
        bytes: metadata.len(), modified: metadata.modified()?, mode,
        links: PortableMetadataExt::nlink(metadata),
        #[cfg(unix)]
        changed_seconds: MetadataExt::ctime(metadata),
        #[cfg(unix)]
        changed_nanos: MetadataExt::ctime_nsec(metadata),
    })
}

fn directory_identity(directory: &Dir) -> Result<Identity, ArchiveError> {
    identity(&directory.dir_metadata()?)
}

struct RetainedRoot {
    directory: Dir,
    path: PathBuf,
    root_identity: Identity,
    directories: BTreeMap<String, Identity>,
}

impl RetainedRoot {
    fn check_root(&self) -> Result<(), ArchiveError> {
        if directory_identity(&absolute_dir(&self.path)?)? != self.root_identity
            || directory_identity(&self.directory)? != self.root_identity {
            return Err(ArchiveError::Integrity);
        }
        Ok(())
    }
    fn check_ancestors(&self, relative: &str) -> Result<(), ArchiveError> {
        self.check_root()?;
        for parent in Path::new(relative).ancestors().skip(1) {
            if parent.as_os_str().is_empty() { break; }
            let text = parent.to_str().ok_or(ArchiveError::InvalidPath)?;
            let captured = self.directories.get(text).ok_or(ArchiveError::Integrity)?;
            if directory_identity(&directory(&self.directory, text, false)?)? != *captured {
                return Err(ArchiveError::Integrity);
            }
        }
        Ok(())
    }
}

pub(super) struct RetainedFile {
    root: Rc<RetainedRoot>,
    relative: String,
    identity: Identity,
    record: FileRecord,
}

impl RetainedFile {
    pub(super) fn record(&self) -> &FileRecord { &self.record }
    pub(super) fn check_current(&self) -> Result<(), ArchiveError> {
        self.root.check_ancestors(&self.relative)?;
        if file_identity(&open(&self.root.directory, &self.relative, false, false)?)? != self.identity {
            return Err(ArchiveError::Integrity);
        }
        Ok(())
    }
    pub(super) fn read_chunk(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, ArchiveError> {
        if out.len() > ARCHIVE_CHUNK_BYTES
            || offset.checked_add(out.len() as u64).ok_or(ArchiveError::TooLarge)? > self.record.bytes {
            return Err(ArchiveError::TooLarge);
        }
        self.root.check_ancestors(&self.relative)?;
        let mut file = open(&self.root.directory, &self.relative, false, false)?;
        if file_identity(&file)? != self.identity { return Err(ArchiveError::Integrity); }
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(out)?;
        if file_identity(&file)? != self.identity { return Err(ArchiveError::Integrity); }
        self.root.check_ancestors(&self.relative)?;
        Ok(out.len())
    }
}

pub(super) struct RetainedTree {
    root: Rc<RetainedRoot>,
    manifest: TreeManifest,
    canonical: Zeroizing<Vec<u8>>,
    sha256: String,
    sha512: String,
    files: Vec<RetainedFile>,
}

impl RetainedTree {
    pub(super) fn retained(&self) -> &Self { self }
    pub(super) fn retained_mut(&mut self) -> &mut Self { self }
    pub(super) fn members(&self) -> &[RetainedFile] { &self.files }
    pub(super) fn members_mut(&mut self) -> &mut [RetainedFile] { &mut self.files }
    pub(super) fn canonical_bytes(&self) -> &[u8] { &self.canonical }
    pub(super) fn sha256(&self) -> &str { &self.sha256 }
    pub(super) fn sha512(&self) -> &str { &self.sha512 }
    pub(super) fn manifest(&self) -> &TreeManifest { &self.manifest }
    pub(super) fn check_current(&self) -> Result<(), ArchiveError> {
        self.root.check_root()?;
        let (current_files, current_directories) = inventory(&self.root.directory)?;
        let expected_files: BTreeSet<_> = self.files.iter().map(|f| f.relative.clone()).collect();
        let expected_directories: BTreeSet<_> = self.root.directories.keys().cloned().collect();
        if current_files != expected_files || current_directories != expected_directories {
            return Err(ArchiveError::Integrity);
        }
        for (path, captured) in &self.root.directories {
            if directory_identity(&directory(&self.root.directory, path, false)?)? != *captured {
                return Err(ArchiveError::Integrity);
            }
        }
        for file in &self.files { file.check_current()?; }
        self.root.check_root()
    }
}

pub(super) fn inventory(root: &Dir) -> Result<(BTreeSet<String>, BTreeSet<String>), ArchiveError> {
    fn visit(
        root: &Dir, prefix: &str, depth: usize, count: &mut usize,
        files: &mut BTreeSet<String>, directories: &mut BTreeSet<String>,
        portable: &mut BTreeSet<String>,
    ) -> Result<(), ArchiveError> {
        if depth > 32 { return Err(ArchiveError::TooLarge); }
        for entry in root.entries()? {
            let entry = entry?;
            *count = count.checked_add(1).ok_or(ArchiveError::TooLarge)?;
            if *count > MAX_ARTIFACTS * 2 { return Err(ArchiveError::TooLarge); }
            let name = entry.file_name().into_string().map_err(|_| ArchiveError::InvalidPath)?;
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            archive_member_path(&path)?;
            if !portable.insert(path.to_lowercase()) { return Err(ArchiveError::InvalidPath); }
            let kind = entry.file_type()?;
            if kind.is_symlink() { return Err(ArchiveError::InvalidPath); }
            if kind.is_file() {
                if files.len() == MAX_ARTIFACTS { return Err(ArchiveError::TooLarge); }
                files.insert(path);
            } else if kind.is_dir() {
                if directories.len() == MAX_ARTIFACTS { return Err(ArchiveError::TooLarge); }
                directories.insert(path.clone());
                visit(&root.open_dir_nofollow(name)?, &path, depth + 1, count, files, directories, portable)?;
            } else { return Err(ArchiveError::InvalidPath); }
        }
        Ok(())
    }
    let mut files = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let mut count = 0usize;
    let mut portable = BTreeSet::new();
    visit(root, "", 0, &mut count, &mut files, &mut directories, &mut portable)?;
    Ok((files, directories))
}

pub(super) fn capture(
    source: &Path, source_id: &str, authority: &crate::authority::AuthorityLease,
) -> Result<RetainedTree, ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    if source_id.is_empty() || source_id.len() > 128 || source_id.chars().any(char::is_control) {
        return Err(ArchiveError::InvalidPlan);
    }
    let directory = absolute_dir(source)?;
    let root_identity = directory_identity(&directory)?;
    let (file_names, directory_names) = inventory(&directory)?;
    let mut captured_directories = BTreeMap::new();
    for path in &directory_names {
        captured_directories.insert(path.clone(), directory_identity(&self::directory(&directory, path, false)?)?);
    }
    let root = Rc::new(RetainedRoot {
        directory, path: source.to_owned(), root_identity, directories: captured_directories,
    });
    let mut files = Vec::with_capacity(file_names.len());
    let mut records = Vec::with_capacity(file_names.len());
    let mut total = 0u64;
    let mut buffer = Zeroizing::new(vec![0; ARCHIVE_CHUNK_BYTES]);
    for path in file_names {
        authority.check_current().map_err(|_| ArchiveError::Authority)?;
        root.check_ancestors(&path)?;
        let mut file = open(&root.directory, &path, false, false)?;
        let captured = file_identity(&file)?;
        if captured.bytes <= 4096 {
            let mut prefix = Zeroizing::new(vec![0; captured.bytes as usize]);
            file.read_exact(&mut prefix)?;
            super::reject_local_custody_record(&prefix)?;
            file.seek(SeekFrom::Start(0))?;
        }
        total = total.checked_add(captured.bytes).ok_or(ArchiveError::TooLarge)?;
        if total > MAX_ARTIFACT_BYTES { return Err(ArchiveError::TooLarge); }
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        let mut bytes = 0u64;
        loop {
            let length = file.read(&mut buffer)?;
            if length == 0 { break; }
            bytes = bytes.checked_add(length as u64).ok_or(ArchiveError::TooLarge)?;
            if bytes > captured.bytes { return Err(ArchiveError::Integrity); }
            sha256.update(&buffer[..length]);
            sha512.update(&buffer[..length]);
            authority.check_current().map_err(|_| ArchiveError::Authority)?;
        }
        if bytes != captured.bytes || file_identity(&file)? != captured {
            return Err(ArchiveError::Integrity);
        }
        let archived_path = format!("data/{path}");
        archive_member_path(&archived_path)?;
        let record = FileRecord {
            path: archived_path, bytes, mode: captured.mode,
            sha256: hexadecimal(&sha256.finalize()), sha512: hexadecimal(&sha512.finalize()),
        };
        records.push(record.clone());
        files.push(RetainedFile { root: root.clone(), relative: path, identity: captured, record });
    }
    let mut directories = vec!["data".to_owned()];
    directories.extend(directory_names.into_iter().map(|path| format!("data/{path}")));
    directories.sort();
    for path in &directories { archive_member_path(path)?; }
    let manifest = TreeManifest {
        schema: "ki.voynich.archive-tree.v1".into(), version: 1, source_id: source_id.into(),
        files: records, directories, total_bytes: total,
    };
    let canonical = Zeroizing::new(super::json_bytes(&manifest, super::MAX_MANIFEST_BYTES as usize)?);
    let hashes = super::digests(&canonical);
    let tree = RetainedTree { root, manifest, canonical, sha256: hashes.sha256, sha512: hashes.sha512, files };
    tree.check_current()?;
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok(tree)
}
