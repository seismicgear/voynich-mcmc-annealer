//! Complete release custody and independently authorized native execution.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};
use crate::{wire, authority, native};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, OpenOptions};
use std::fs::File;
use std::io::{Read, Write};


const PLAN_SCHEMA: &str = "ki.voynich.release-plan.v1";
const CANDIDATE_SCHEMA: &str = "ki.voynich.release-candidate.v1";
const RELEASE_SCHEMA: &str = "ki.voynich.release.v1";
const INVENTORY_LIMIT: usize = 65_536;
const BUNDLE_BYTES_LIMIT: u64 = 64 * 1024 * 1024 * 1024;
const FILE_BYTES_LIMIT: u64 = 8 * 1024 * 1024 * 1024;
const CONTROL_BYTES_LIMIT: usize = 16 * 1024 * 1024;
const RELEASE_FILE: &str = "release/PQC_RELEASE.json";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReleasePlan {
    schema: String, version: u32, source_revision: String, platform: String, architecture: String,
    rust_toolchain: String, native_cargo_lock: String, native_rust_toolchain: String,
    python_lock: String, electron_lock: String, corpus_manifest: String,
    notices: Vec<String>, smoke_evidence: Vec<String>, source_identity_files: Vec<String>,
    asset_roots: Vec<String>, installers: Vec<String>, entrypoints: Vec<EntryPoint>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EntryPoint { path: String, role: String, argument_profile: String }

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Member {
    path: String,
    mode: String,
    bytes: u64,
    sha256: String,
    sha512: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SourceIdentity {
    path: String,
    bytes: u64,
    sha256: String,
    sha512: String,
}

#[derive(Serialize)]
pub struct InstallOutcome {
    pub schema: &'static str,
    pub version: u32,
    pub installed_bundle: PathBuf,
    pub manifest_sha512: String,
}
#[derive(Serialize)]
pub struct ReleaseOutcome {
    pub schema: &'static str,
    pub version: u32,
    pub bundle: PathBuf,
    pub manifest_sha256: String,
    pub manifest_sha512: String,
    pub packet_sha256: String,
    pub packet_sha512: String,
    pub files: Vec<Member>,
    pub directories: Vec<String>,
    pub source_revision: String,
    pub platform: String,
    pub architecture: String,
    pub members: usize,
    pub bytes: u64,
    pub retained: bool,
}

fn relative_path(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 1024 || value.starts_with('/') || value.ends_with('/')
        || value.chars().any(|c| c.is_control() || c == '\\' || c == ':') {
        return Err("Release paths must be bounded normalized relative paths".into());
    }
    for part in value.split('/') {
        if part.is_empty() || matches!(part, "." | "..") || part.ends_with(' ') || part.ends_with('.') {
            return Err("Release paths must not contain ambiguous components".into());
        }
        let stem = part.split('.').next().ok_or("Empty path component")?.to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit()) {
            return Err("Release paths must not use native device names".into());
        }
    }
    Ok(())
}
fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn under(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory).is_some_and(|tail| tail.starts_with('/'))
}
impl ReleasePlan {
    fn critical(&self) -> [&str; 5] {
        [&self.native_cargo_lock, &self.native_rust_toolchain, &self.python_lock, &self.electron_lock, &self.corpus_manifest]
    }
    fn validate(&self) -> Result<(), String> {
        if self.schema != PLAN_SCHEMA || self.version != 1 || !is_hex(&self.source_revision, 40)
            || self.rust_toolchain.is_empty() || self.rust_toolchain.len() > 128
            || !self.rust_toolchain.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'.'|b'-'|b'_'))
            || !matches!(self.platform.as_str(),"linux"|"windows"|"macos")
            || !matches!(self.architecture.as_str(),"x86_64"|"aarch64")
            || (self.entrypoints.is_empty() && self.installers.is_empty()) || self.entrypoints.len() > 16
            || self.installers.len() > 64 || self.source_identity_files.is_empty() || self.source_identity_files.len() > 4096
            || self.notices.is_empty() || self.notices.len() > 128 || self.smoke_evidence.is_empty()
            || self.smoke_evidence.len() > 1024 || self.asset_roots.len() > 128 {
            return Err("Voynich release plan has an unsupported identity, target or bound".into());
        }
        let mut critical = BTreeSet::new();
        for path in self.critical() {
            relative_path(path)?;
            if !critical.insert(path) { return Err("Release source roles must select distinct files".into()); }
        }
        for collection in [&self.notices,&self.smoke_evidence,&self.source_identity_files,&self.asset_roots,&self.installers] {
            let mut seen = BTreeSet::new();
            for path in collection {
                relative_path(path)?;
                if !seen.insert(path) { return Err("Release source selection is duplicated".into()); }
            }
        }
        let mut entries = BTreeSet::new();
        for entry in &self.entrypoints {
            relative_path(&entry.path)?;
            if entry.role != "backend" || entry.argument_profile != "voynich-loopback-backend-v1" || !entries.insert(&entry.path) {
                return Err("Only the signed loopback backend is an executable release entry".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Candidate {
    schema: String,
    version: u32,
    scope: authority::Scope,
    epochs: authority::Epochs,
    plan: ReleasePlan,
    candidate_output: Option<String>,
    directories: Vec<String>,
    files: Vec<Member>,
    source_identity: Vec<SourceIdentity>,
    total_bytes: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasePacket {
    schema: String,
    version: u32,
    manifest_json: String,
    manifest_sha256: String,
    manifest_sha512: String,
    attestation_json: String,
}

struct InputDirectory {
    path: PathBuf,
    dir: Dir,
    chain: Vec<(PathBuf, native::FileIdentity)>,
}
impl InputDirectory {
    fn open(path: &Path) -> Result<Self, String> {
        use std::path::Component;
        let path = native::absolute_path(path)?;
        let mut base = PathBuf::new();
        let mut names = Vec::new();
        for part in path.components() {
            match part {
                Component::RootDir => base.push(part.as_os_str()),
                #[cfg(windows)]
                Component::Prefix(_) => base.push(part.as_os_str()),
                Component::Normal(name) => names.push(name.to_os_string()),
                _ => return Err("Ambiguous release directory".into()),
            }
        }
        let mut dir = Dir::open_ambient_dir(&base, cap_std::ambient_authority()).map_err(|e| e.to_string())?;
        let mut chain = vec![(base.clone(), native::file_identity(&dir.try_clone().map_err(|e| e.to_string())?.into_std_file())?)];
        for name in names {
            dir = dir.open_dir_nofollow(&name).map_err(|e| e.to_string())?;
            base.push(name);
            let f = dir.try_clone().map_err(|e| e.to_string())?.into_std_file();
            if !f.metadata().map_err(|e| e.to_string())?.is_dir() { return Err("Release ancestor is not a directory".into()); }
            #[cfg(windows)] {
                use std::os::windows::fs::MetadataExt;
                if f.metadata().map_err(|e| e.to_string())?.file_attributes() & 0x400 != 0 {
                    return Err("Release directory cannot traverse a reparse point".into());
                }
            }
            chain.push((base.clone(), native::file_identity(&f)?));
        }
        Ok(Self { path, dir, chain })
    }
    fn check_current(&self) -> Result<(), String> {
        let fresh = Self::open(&self.path)?;
        if self.chain.len() != fresh.chain.len()
            || !self.chain.iter().zip(&fresh.chain).all(|((a,x),(b,y))| a == b && x.same_object(y)) {
            return Err("Release directory ancestry changed".into());
        }
        let held = native::file_identity(&self.dir.try_clone().map_err(|e| e.to_string())?.into_std_file())?;
        let current = native::file_identity(&fresh.dir.into_std_file())?;
        if !held.same_object(&current) { return Err("Release root changed".into()); }
        Ok(())
    }
}

struct Snapshot {
    root: InputDirectory,
    directories: Vec<String>,
    files: Vec<Member>,
    identities: BTreeMap<String, native::FileIdentity>,
    total_bytes: u64,
}
fn hash_file(path: &Path, relative: &str, plan: &ReleasePlan, protected: bool,
    lease: &authority::AuthorityLease) -> Result<(Member, native::FileIdentity), String> {
    let mut file = if protected { native::open_protected_file(path, false, false)? }
        else { native::open_regular_nofollow(path)? };
    let before = native::file_identity(&file)?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if metadata.len() > FILE_BYTES_LIMIT { return Err("Release member exceeds its byte bound".into()); }
    let mode = member_mode(&file, relative, plan)?;
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut length = 0u64;
    loop {
        let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        length = length.checked_add(count as u64).ok_or("Release member size overflow")?;
        if length > metadata.len() || length > FILE_BYTES_LIMIT { return Err("Release member grew during capture".into()); }
        sha256.update(&buffer[..count]); sha512.update(&buffer[..count]);
        if length % (8 * 1024 * 1024) == 0 { lease.check_current()?; }
    }
    let fresh = if protected { native::open_protected_file(path, false, false)? }
        else { native::open_regular_nofollow(path)? };
    if length != metadata.len() || native::file_identity(&file)? != before
        || native::file_identity(&fresh)? != before {
        return Err("Release member changed while its exact bytes were captured".into());
    }
    Ok((Member { path: relative.into(), mode, bytes: length,
        sha256: hex(&sha256.finalize()), sha512: hex(&sha512.finalize()) }, before))
}
fn member_mode(file: &File, path: &str, plan: &ReleasePlan) -> Result<String, String> {
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        let mode = file.metadata().map_err(|e| e.to_string())?.mode();
        if mode & 0o6000 != 0 { return Err("Release members must not carry set-id permissions".into()); }
        let _ = (path, plan);
        Ok(if mode & 0o111 != 0 { "100755" } else { "100644" }.into())
    }
    #[cfg(windows)] {
        let _ = file;
        let executable = plan.entrypoints.iter().any(|entry| entry.path == path
            ) || path.to_ascii_lowercase().ends_with(".exe");
        Ok(if executable { "100755" } else { "100644" }.into())
    }
    #[cfg(not(any(unix, windows)))] { let _ = (file,path,plan); Err("Unsupported release filesystem".into()) }
}
fn walk_bundle(dir: &Dir, root: &Path, prefix: &str, plan: &ReleasePlan, candidate: Option<&str>,
    protected: bool, lease: &authority::AuthorityLease, snapshot: &mut Snapshot, depth: usize) -> Result<(), String> {
    if depth > 48 { return Err("Release directory nesting exceeds its bound".into()); }
    let directory_file = dir.try_clone().map_err(|e| e.to_string())?.into_std_file();
    let before = native::file_identity(&directory_file)?;
    #[cfg(windows)] {
        use std::os::windows::fs::MetadataExt;
        if directory_file.metadata().map_err(|e|e.to_string())?.file_attributes() & 0x400 != 0 {
            return Err("Release directory cannot be a reparse point".into());
        }
    }
    let mut names = Vec::new();
    for entry in dir.entries().map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "Release paths must be UTF-8")?;
        if names.len() >= INVENTORY_LIMIT { return Err("Release directory entry count exceeds its bound".into()); }
        names.push(name);
    }
    names.sort();
    for name in names {
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        relative_path(&path)?;
        if path == "PQC_RELEASE.json" { return Err("Root-level legacy release authority is not accepted".into()); }
        let metadata = dir.symlink_metadata(&name).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink() { return Err("Release inventory contains a symlink".into()); }
        if path == RELEASE_FILE || candidate == Some(path.as_str()) {
            if !metadata.is_file() { return Err("Release control path is not a regular file".into()); }
            let _ = native::open_regular_nofollow(&root.join(&path))?;
            continue;
        }
        if snapshot.files.len() + snapshot.directories.len() >= INVENTORY_LIMIT {
            return Err("Complete release inventory exceeds its entry bound".into());
        }
        if metadata.is_dir() {
            if protected { native::protected_directory(&root.join(&path), false)?; }
            snapshot.directories.push(path.clone());
            let child = dir.open_dir_nofollow(&name).map_err(|e| e.to_string())?;
            walk_bundle(&child, root, &path, plan, candidate, protected, lease, snapshot, depth + 1)?;
        } else if metadata.is_file() {
            let (member, identity) = hash_file(&root.join(&path), &path, plan, protected, lease)?;
            snapshot.total_bytes = snapshot.total_bytes.checked_add(member.bytes).ok_or("Release total size overflow")?;
            if snapshot.total_bytes > BUNDLE_BYTES_LIMIT { return Err("Complete release exceeds its byte bound".into()); }
            snapshot.identities.insert(path, identity);
            snapshot.files.push(member);
        } else { return Err("Release inventory contains a nonregular member".into()); }
        if (snapshot.files.len() + snapshot.directories.len()) % 64 == 0 { lease.check_current()?; }
    }
    if native::file_identity(&directory_file)? != before {
        return Err("Release directory changed during enumeration".into());
    }
    Ok(())
}
impl Snapshot {
    fn capture(path: &Path, plan: &ReleasePlan, candidate: Option<&str>, protected: bool,
        lease: &authority::AuthorityLease) -> Result<Self, String> {
        if protected { native::protected_directory(path, false)?; }
        let root = InputDirectory::open(path)?;
        let walk_root = root.dir.try_clone().map_err(|e| e.to_string())?;
        let root_path = root.path.clone();
        let mut snapshot = Self { root, directories: Vec::new(), files: Vec::new(),
            identities: BTreeMap::new(), total_bytes: 0 };
        walk_bundle(&walk_root, &root_path, "", plan, candidate, protected, lease, &mut snapshot, 0)?;
        snapshot.files.sort_by(|a,b| a.path.cmp(&b.path));
        snapshot.directories.sort();
        let mut spellings = BTreeSet::new();
        for path in snapshot.files.iter().map(|f| &f.path).chain(snapshot.directories.iter()) {
            let normalized = if plan.platform == "windows" { path.to_lowercase() } else { path.clone() };
            if !spellings.insert(normalized) { return Err("Release has duplicate or case-colliding paths".into()); }
        }
        snapshot.root.check_current()?;
        lease.check_current()?;
        Ok(snapshot)
    }
    fn open_member(&self, member: &Member, protected: bool) -> Result<File, String> {
        self.root.check_current()?;
        let path = self.root.path.join(&member.path);
        let file = if protected { native::open_protected_file(&path, false, false)? }
            else { native::open_regular_nofollow(&path)? };
        if self.identities.get(&member.path) != Some(&native::file_identity(&file)?) {
            return Err("Retained release member changed".into());
        }
        Ok(file)
    }
    fn read_small(&self, path: &str, maximum: usize) -> Result<Vec<u8>, String> {
        let member = self.files.iter().find(|file| file.path == path).ok_or("Required release source is absent")?;
        if member.bytes > maximum as u64 { return Err("Release source metadata exceeds its bound".into()); }
        let mut file = self.open_member(member, false)?;
        let before = native::file_identity(&file)?;
        let mut bytes = Vec::with_capacity(member.bytes as usize);
        (&mut file).take(maximum as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() as u64 != member.bytes || native::file_identity(&file)? != before
            || authority::sha256(&bytes) != member.sha256 || authority::sha512(&bytes) != member.sha512 {
            return Err("Release source metadata differs from its retained identity".into());
        }
        let fresh = self.open_member(member, false)?;
        if native::file_identity(&fresh)? != before { return Err("Release source metadata changed".into()); }
        Ok(bytes)
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8;16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes { output.push(char::from(DIGITS[usize::from(byte >> 4)])); output.push(char::from(DIGITS[usize::from(byte & 15)])); }
    output
}
fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let bytes = authority::canonical(value)?;
    if bytes.is_empty() || bytes.len() > CONTROL_BYTES_LIMIT { return Err("Release control document exceeds its bound".into()); }
    Ok(bytes)
}
fn decode_canonical<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, String> {
    if bytes.is_empty() || bytes.len() > CONTROL_BYTES_LIMIT { return Err("Release control document exceeds its bound".into()); }
    // Equality to the one complete typed encoding rejects duplicate keys, hidden
    // fields, alternate number encodings and trailing data.
    let value: T = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if canonical(&value)? != bytes { return Err("Release control document is not its exact canonical encoding".into()); }
    Ok(value)
}
fn read_control(path: &Path) -> Result<Vec<u8>, String> {
    authority::read_input(path, CONTROL_BYTES_LIMIT)
}
fn candidate_relative(bundle: &Path, output: &Path) -> Result<Option<String>, String> {
    let Ok(relative) = output.strip_prefix(bundle) else { return Ok(None); };
    let value = relative.to_str().ok_or("Candidate output path must be UTF-8")?.replace('\\', "/");
    relative_path(&value)?;
    if value == RELEASE_FILE || value == "PQC_RELEASE.json" || !value.ends_with(".json") {
        return Err("Candidate output cannot replace release authority or executable content".into());
    }
    Ok(Some(value))
}
fn validate_control_exclusion(plan: &ReleasePlan, candidate: Option<&str>) -> Result<(), String> {
    if let Some(path) = candidate {
        relative_path(path)?;
        if path == RELEASE_FILE || path == "PQC_RELEASE.json" || !path.ends_with(".json")
            || plan.critical().contains(&path)
            || plan.source_identity_files.iter().chain(&plan.notices).chain(&plan.smoke_evidence).chain(&plan.installers).any(|p|p == path)
            || plan.asset_roots.iter().any(|root|path == root || under(path,root))
            || plan.entrypoints.iter().any(|entry|entry.path == path) {
            return Err("Candidate control bytes cannot replace retained research or executable content".into());
        }
    }
    Ok(())
}
fn source_identity(plan: &ReleasePlan, files: &[Member]) -> Result<Vec<SourceIdentity>, String> {
    let mut selected: BTreeSet<&str> = plan.source_identity_files.iter().chain(&plan.notices)
        .chain(&plan.smoke_evidence).chain(&plan.installers).map(String::as_str).collect();
    selected.extend(plan.critical());
    selected.into_iter().map(|path| {
        let member = files.iter().find(|member|member.path == path).ok_or("Selected release source is missing")?;
        Ok(SourceIdentity {path:member.path.clone(),bytes:member.bytes,sha256:member.sha256.clone(),sha512:member.sha512.clone()})
    }).collect()
}
fn validate_shape(candidate: &Candidate) -> Result<(), String> {
    candidate.plan.validate()?;
    validate_control_exclusion(&candidate.plan,candidate.candidate_output.as_deref())?;
    if candidate.schema != CANDIDATE_SCHEMA || candidate.version != 1 || candidate.epochs.policy == 0
        || candidate.epochs.trust == 0 || candidate.epochs.key == 0 || candidate.files.is_empty()
        || candidate.files.len()+candidate.directories.len()>INVENTORY_LIMIT || candidate.total_bytes>BUNDLE_BYTES_LIMIT {
        return Err("Release manifest has an invalid epoch or inventory bound".into());
    }
    let mut spellings=BTreeSet::new(); let mut prior=""; let mut total=0u64;
    for member in &candidate.files {
        relative_path(&member.path)?;
        if member.path.as_str()<=prior || member.path==RELEASE_FILE || member.path=="PQC_RELEASE.json"
            || candidate.candidate_output.as_deref()==Some(member.path.as_str())
            || !matches!(member.mode.as_str(),"100644"|"100755") || member.bytes>FILE_BYTES_LIMIT
            || !is_hex(&member.sha256,64) || !is_hex(&member.sha512,128) { return Err("Release member identity is invalid".into()); }
        prior=&member.path;
        let name=if candidate.plan.platform=="windows" {member.path.to_lowercase()} else {member.path.clone()};
        if !spellings.insert(name) { return Err("Release member spelling is ambiguous".into()); }
        total=total.checked_add(member.bytes).ok_or("Release byte count overflow")?;
    }
    prior="";
    for directory in &candidate.directories {
        relative_path(directory)?;
        if directory.as_str()<=prior { return Err("Release directory inventory is unsorted or duplicated".into()); }
        prior=directory;
        let name=if candidate.plan.platform=="windows" {directory.to_lowercase()} else {directory.clone()};
        if !spellings.insert(name) { return Err("Release member names collide".into()); }
    }
    if total!=candidate.total_bytes || !candidate.directories.iter().any(|path|path=="release")
        || source_identity(&candidate.plan,&candidate.files)?!=candidate.source_identity {
        return Err("Release manifest does not bind its complete source and directory inventory".into());
    }
    for path in candidate.files.iter().map(|f|f.path.as_str()).chain(candidate.directories.iter().map(String::as_str)) {
        if let Some((parent,_))=path.rsplit_once('/') {
            if !candidate.directories.iter().any(|dir|dir==parent) { return Err("Release inventory omits a parent directory".into()); }
        }
    }
    for root in &candidate.plan.asset_roots {
        if !candidate.directories.contains(root) { return Err("Release asset directory is missing".into()); }
    }
    for entry in &candidate.plan.entrypoints {
        let file=candidate.files.iter().find(|file|file.path==entry.path).ok_or("Release backend is missing")?;
        if file.mode!="100755" || file.bytes==0 { return Err("Release backend is not an executable member".into()); }
    }
    for installer in &candidate.plan.installers {
        if !candidate.files.iter().any(|file|&file.path==installer && file.bytes>0) { return Err("Final installer is missing or empty".into()); }
    }
    Ok(())
}
fn validate_source_metadata(snapshot:&Snapshot,candidate:&Candidate)->Result<(),String> {
    let bytes=snapshot.read_small(&candidate.plan.native_rust_toolchain,64*1024)?;
    let toolchain:toml::Value=toml::from_str(std::str::from_utf8(&bytes).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    if toolchain.get("toolchain").and_then(|v|v.get("channel")).and_then(toml::Value::as_str)!=Some(candidate.plan.rust_toolchain.as_str()) {
        return Err("Native custody toolchain differs from its retained pin".into());
    }
    let bytes=snapshot.read_small(&candidate.plan.native_cargo_lock,CONTROL_BYTES_LIMIT)?;
    let lock:toml::Value=toml::from_str(std::str::from_utf8(&bytes).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    if !matches!(lock.get("version").and_then(toml::Value::as_integer),Some(3|4))
        || !lock.get("package").and_then(toml::Value::as_array).is_some_and(|p|!p.is_empty()) {
        return Err("Native custody dependency resolution is incomplete".into());
    }
    let bytes=snapshot.read_small(&candidate.plan.python_lock,CONTROL_BYTES_LIMIT)?;
    let text=std::str::from_utf8(&bytes).map_err(|e|e.to_string())?;
    let lines:Vec<&str>=text.lines().map(str::trim).filter(|line|!line.is_empty()&&!line.starts_with('#')).collect();
    if lines.is_empty() || !lines.iter().any(|line|line.contains("--hash=sha256:"))
        || lines.iter().any(|line|line.contains(">=")||line.contains("<=")||line.contains("~=")||line.contains("git+")
            || line.starts_with("-e ")||line.starts_with("--editable")) {
        return Err("Python resolution must retain exact hashed dependency records".into());
    }
    let bytes=snapshot.read_small(&candidate.plan.electron_lock,CONTROL_BYTES_LIMIT)?;
    let lock=wire::parse_json(&bytes)?;
    if lock.get("lockfileVersion").and_then(Value::as_u64)!=Some(3)
        || !lock.get("packages").and_then(Value::as_object).is_some_and(|packages|!packages.is_empty()) {
        return Err("Electron resolution must retain its complete package-lock v3 inventory".into());
    }
    let bytes=snapshot.read_small(&candidate.plan.corpus_manifest,CONTROL_BYTES_LIMIT)?;
    if !wire::parse_json(&bytes)?.is_object() { return Err("Corpus acquisition manifest must be retained as a complete object".into()); }
    // Notices and raw smoke outcomes are byte-bound. Their presence never changes a failed, partial or unrun result.
    Ok(())
}
fn validate_native_headers(snapshot: &Snapshot, candidate: &Candidate) -> Result<(), String> {
    for entry in &candidate.plan.entrypoints {
        let member = candidate.files.iter().find(|file|file.path == entry.path).ok_or("Release entrypoint is missing")?;
        let mut file = snapshot.open_member(member,false)?;
        let identity = native::file_identity(&file)?;
        let mut head = Vec::new();
        (&mut file).take(64*1024).read_to_end(&mut head).map_err(|e|e.to_string())?;
        if native::file_identity(&file)? != identity { return Err("Executable header changed during admission".into()); }
        if candidate.plan.platform == "windows" {
            if head.get(..2) != Some(b"MZ") || head.len() < 64 { return Err("Windows entrypoint is not a native PE executable".into()); }
            let offset = u32::from_le_bytes(head[60..64].try_into().map_err(|_|"Missing PE offset")?) as usize;
            let end = offset.checked_add(6).ok_or("PE header overflow")?;
            if end > head.len() || head.get(offset..offset+4) != Some(b"PE\0\0") { return Err("Windows PE header exceeds its bound".into()); }
            let machine = u16::from_le_bytes(head[offset+4..end].try_into().map_err(|_|"Missing PE architecture")?);
            let expected = if candidate.plan.architecture == "x86_64" {0x8664} else {0xaa64};
            if machine != expected { return Err("Windows executable architecture differs from its signed target".into()); }
        } else if candidate.plan.platform == "linux" {
            if head.len() < 64 || head.get(..4) != Some(b"\x7fELF") || head[4] != 2 || head[5] != 1 {
                return Err("Linux entrypoint is not a supported native ELF executable".into());
            }
            let machine = u16::from_le_bytes([head[18],head[19]]);
            let expected = if candidate.plan.architecture == "x86_64" {62} else {183};
            if machine != expected { return Err("Linux executable architecture differs from its signed target".into()); }
        } else if candidate.plan.platform == "macos" {
            if head.len() < 12 || head[..4] != [0xcf,0xfa,0xed,0xfe] {
                return Err("macOS entrypoint must be a target-specific native Mach-O executable".into());
            }
            let cpu = u32::from_le_bytes(head[4..8].try_into().map_err(|_|"Missing Mach-O architecture")?);
            let expected = if candidate.plan.architecture == "x86_64" {0x0100_0007} else {0x0100_000c};
            if cpu != expected { return Err("macOS executable architecture differs from its signed target".into()); }
        }
    }
    snapshot.root.check_current()
}
fn check_epochs(candidate: &Candidate, lease: &authority::AuthorityLease, retained: bool) -> Result<(), String> {
    let current = lease.epochs();
    let floor = lease.minimum_release_epochs();
    if &candidate.scope != lease.scope()
        || candidate.epochs.policy > current.policy || candidate.epochs.trust > current.trust || candidate.epochs.key > current.key
        || (!retained && (candidate.epochs.policy < floor.policy || candidate.epochs.trust < floor.trust || candidate.epochs.key < floor.key)) {
        return Err("Release source or trust epochs are outside independently installed authority".into());
    }
    lease.check_current()
}
fn match_snapshot(snapshot: &Snapshot, candidate: &Candidate) -> Result<(), String> {
    if snapshot.files != candidate.files || snapshot.directories != candidate.directories || snapshot.total_bytes != candidate.total_bytes {
        return Err("Release bytes, executable modes or complete directory inventory changed".into());
    }
    Ok(())
}
fn check_excluded_candidate(bundle: &Path, candidate: &Candidate, bytes: &[u8]) -> Result<(), String> {
    if let Some(relative) = &candidate.candidate_output {
        let path = bundle.join(relative);
        match native::open_regular_nofollow(&path) {
            Ok(_) => if read_control(&path)? != bytes { return Err("Excluded candidate file differs from the signed manifest".into()); },
            Err(error) => {
                let root = InputDirectory::open(bundle)?;
                match root.dir.symlink_metadata(relative) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                    _ => return Err(error),
                }
            }
        }
    }
    Ok(())
}
fn write_control_new(path: &Path, bytes: &[u8], public: bool) -> Result<PathBuf,String> {
    let path = native::absolute_path(path)?;
    let directory = InputDirectory::open(path.parent().ok_or("Control output needs a parent directory")?)?;
    let name = path.file_name().ok_or("Control output needs a file name")?;
    native::single_name(Path::new(name))?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true).follow(FollowSymlinks::No).nonblock(true);
    #[cfg(unix)] { use cap_std::fs::OpenOptionsExt; options.mode(if public {0o644} else {0o600}); }
    let mut file = match directory.dir.open_with(name,&options) {
        Ok(file) => file.into_std(),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if read_control(&path)? == bytes { directory.check_current()?; return Ok(path); }
            return Err("Control output already exists with different immutable bytes".into());
        }
        Err(e) => return Err(e.to_string()),
    };
    file.write_all(bytes).map_err(|e|e.to_string())?;
    file.sync_all().map_err(|e|e.to_string())?;
    directory.check_current()?;
    let identity = native::file_identity(&file)?;
    if native::file_identity(&native::open_regular_nofollow(&path)?)? != identity {
        return Err("Control output path changed during publication".into());
    }
    native::sync_capability_directory(&directory.dir)?;
    Ok(path)
}
pub fn build_candidate(bundle: &Path, plan_path: &Path, output: &Path) -> Result<PathBuf,String> {
    let bundle = native::absolute_path(bundle)?;
    let output = native::absolute_path(output)?;
    let plan_bytes = read_control(plan_path)?;
    let value = wire::parse_json(&plan_bytes)?;
    let plan: ReleasePlan = serde_json::from_value(value).map_err(|e|e.to_string())?;
    plan.validate()?;
    let exclusion = candidate_relative(&bundle,&output)?;
    validate_control_exclusion(&plan,exclusion.as_deref())?;
    let root = InputDirectory::open(&bundle)?;
    if root.dir.symlink_metadata(RELEASE_FILE).is_ok() {
        return Err("A sealed release must not be rebuilt in place".into());
    }
    let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
    let snapshot = Snapshot::capture(&bundle,&plan,exclusion.as_deref(),false,&lease)?;
    let identities = source_identity(&plan,&snapshot.files)?;
    let candidate = Candidate { schema:CANDIDATE_SCHEMA.into(),version:1,
        scope:lease.scope().clone(),epochs:lease.epochs(),plan,
        candidate_output:exclusion, directories:snapshot.directories.clone(),
        files:snapshot.files.clone(),source_identity:identities,
        total_bytes:snapshot.total_bytes };
    validate_shape(&candidate)?;
    check_epochs(&candidate,&lease,false)?;
    validate_source_metadata(&snapshot,&candidate)?;
    validate_native_headers(&snapshot,&candidate)?;
    let bytes = canonical(&candidate)?;
    let fresh = Snapshot::capture(&bundle,&candidate.plan,candidate.candidate_output.as_deref(),false,&lease)?;
    match_snapshot(&fresh,&candidate)?;
    root.check_current()?;
    let _guard = lease.publication_guard()?;
    write_control_new(&output,&bytes,false)
}

struct VerifiedRelease {
    candidate: Candidate,
    manifest_bytes: Vec<u8>,
    packet_bytes: Vec<u8>,
    packet: ReleasePacket,
    snapshot: Snapshot,
}
impl VerifiedRelease {
    fn outcome(&self, retained: bool) -> ReleaseOutcome {
        ReleaseOutcome { schema:"ki.voynich.release-verify.v1",version:1,
            bundle:self.snapshot.root.path.clone(),
            manifest_sha256:self.packet.manifest_sha256.clone(),manifest_sha512:self.packet.manifest_sha512.clone(),
            packet_sha256:authority::sha256(&self.packet_bytes),packet_sha512:authority::sha512(&self.packet_bytes),
            files:self.candidate.files.clone(),directories:self.candidate.directories.clone(),
            source_revision:self.candidate.plan.source_revision.clone(),
            platform:self.candidate.plan.platform.clone(),architecture:self.candidate.plan.architecture.clone(),
            members:self.candidate.files.len(),bytes:self.candidate.total_bytes,retained }
    }
    fn check_control_current(&self) -> Result<(),String> {
        self.snapshot.root.check_current()?;
        if read_control(&self.snapshot.root.path.join(RELEASE_FILE))? != self.packet_bytes {
            return Err("Release packet changed after admission".into());
        }
        check_excluded_candidate(&self.snapshot.root.path,&self.candidate,&self.manifest_bytes)
    }
}
fn load_verified(bundle: &Path, lease: &authority::AuthorityLease, retained: bool,
    protected: bool) -> Result<VerifiedRelease,String> {
    let bundle = native::absolute_path(bundle)?;
    if protected { native::protected_directory(&bundle,false)?; }
    let packet_bytes = read_control(&bundle.join(RELEASE_FILE))?;
    let packet: ReleasePacket = decode_canonical(&packet_bytes)?;
    if packet.schema != RELEASE_SCHEMA || packet.version != 1
        || !is_hex(&packet.manifest_sha256,64) || !is_hex(&packet.manifest_sha512,128)
        || authority::sha256(packet.manifest_json.as_bytes()) != packet.manifest_sha256
        || authority::sha512(packet.manifest_json.as_bytes()) != packet.manifest_sha512 {
        return Err("Release packet does not bind its exact complete manifest".into());
    }
    let manifest_bytes = packet.manifest_json.as_bytes().to_vec();
    let candidate: Candidate = decode_canonical(&manifest_bytes)?;
    validate_shape(&candidate)?;
    check_epochs(&candidate,lease,retained)?;
    let attestation: Value = decode_canonical(packet.attestation_json.as_bytes())?;
    if retained { lease.verify_release_retained(&manifest_bytes,&attestation)?; }
    else { lease.verify_release(&manifest_bytes,&attestation)?; }
    let snapshot = Snapshot::capture(&bundle,&candidate.plan,candidate.candidate_output.as_deref(),protected,lease)?;
    match_snapshot(&snapshot,&candidate)?;
    validate_source_metadata(&snapshot,&candidate)?;
    validate_native_headers(&snapshot,&candidate)?;
    let verified = VerifiedRelease {candidate,manifest_bytes,packet_bytes,packet,snapshot};
    verified.check_control_current()?;
    lease.check_current()?;
    Ok(verified)
}
pub fn seal(bundle: &Path, candidate_path: &Path) -> Result<PathBuf,String> {
    let bundle = native::absolute_path(bundle)?;
    let candidate_bytes = read_control(candidate_path)?;
    let candidate: Candidate = decode_canonical(&candidate_bytes)?;
    validate_shape(&candidate)?;
    let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
    check_epochs(&candidate,&lease,false)?;
    lease.approve_release_candidate(&candidate_bytes)?;
    let snapshot = Snapshot::capture(&bundle,&candidate.plan,candidate.candidate_output.as_deref(),false,&lease)?;
    match_snapshot(&snapshot,&candidate)?;
    check_excluded_candidate(&bundle,&candidate,&candidate_bytes)?;
    validate_source_metadata(&snapshot,&candidate)?;
    validate_native_headers(&snapshot,&candidate)?;
    let output = bundle.join(RELEASE_FILE);
    match snapshot.root.dir.symlink_metadata(RELEASE_FILE) {
        Ok(_) => {
            let existing = load_verified(&bundle,&lease,false,false)?;
            if existing.manifest_bytes != candidate_bytes {
                return Err("A different sealed release already occupies this immutable bundle".into());
            }
            let _guard = lease.publication_guard()?;
            existing.check_control_current()?;
            return Ok(output);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e.to_string()),
    }
    let attestation = lease.sign_release(&candidate_bytes)?;
    lease.verify_release(&candidate_bytes,&attestation)?;
    let packet = ReleasePacket { schema:RELEASE_SCHEMA.into(),version:1,
        manifest_json:String::from_utf8(candidate_bytes.clone()).map_err(|e|e.to_string())?,
        manifest_sha256:authority::sha256(&candidate_bytes),manifest_sha512:authority::sha512(&candidate_bytes),
        attestation_json:String::from_utf8(canonical(&attestation)?).map_err(|e|e.to_string())? };
    let encoded = canonical(&packet)?;
    let fresh = Snapshot::capture(&bundle,&candidate.plan,candidate.candidate_output.as_deref(),false,&lease)?;
    match_snapshot(&fresh,&candidate)?;
    snapshot.root.check_current()?;
    let guard = lease.publication_guard()?;
    write_control_new(&output,&encoded,true)?;
    drop(guard);
    let verified = load_verified(&bundle,&lease,false,false)?;
    if verified.manifest_bytes != candidate_bytes { return Err("Sealed release changed during publication".into()); }
    Ok(output)
}
pub fn verify(bundle: &Path, retained: bool) -> Result<ReleaseOutcome,String> {
    let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
    let verified = load_verified(bundle,&lease,retained,false)?;
    let outcome = verified.outcome(retained);
    let _guard = lease.publication_guard()?;
    verified.check_control_current()?;
    Ok(outcome)
}
fn target_matches(plan: &ReleasePlan) -> Result<(),String> {
    if plan.platform != std::env::consts::OS || plan.architecture != std::env::consts::ARCH {
        return Err("Installed release targets a different operating system or architecture".into());
    }
    Ok(())
}
fn open_install_lock(root:&native::ProtectedDirectory, digest:&str) -> Result<File,String> {
    let name = format!(".install-{digest}.lock");
    let path = root.path().join(&name);
    match root.dir().symlink_metadata(&name) {
        Ok(_) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match native::write_new(root,Path::new(&name),&[],false,false) {
                Ok(()) => {},
                Err(error) => if root.dir().symlink_metadata(&name).is_err() { return Err(error); },
            }
        }
        Err(e) => return Err(e.to_string()),
    }
    let lock = native::open_protected_file(&path,false,true)?;
    lock.try_lock().map_err(|_|"This exact release is already being installed")?;
    root.check_current()?;
    Ok(lock)
}
fn prepare_stage(root:&native::ProtectedDirectory, name:&str) -> Result<native::ProtectedDirectory,String> {
    match root.dir().symlink_metadata(name) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() =>
            native::protected_directory(&root.path().join(name),false),
        Ok(_) => Err("Release staging path is not a protected directory".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => native::create_directory(root,Path::new(name),false),
        Err(e) => Err(e.to_string()),
    }
}
fn stage_directories(stage:&native::ProtectedDirectory, directories:&[String]) -> Result<(),String> {
    for relative in directories {
        relative_path(relative)?;
        let (parent,name) = match relative.rsplit_once('/') {
            Some((parent,name)) => (stage.path().join(parent),name),
            None => (stage.path().to_path_buf(),relative.as_str()),
        };
        let parent = native::protected_directory(&parent,false)?;
        match parent.dir().symlink_metadata(name) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                native::protected_directory(&parent.path().join(name),false)?;
            }
            Ok(_) => return Err("Protected staging directory collides with an existing object".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                native::create_directory(&parent,Path::new(name),false)?;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    stage.check_current()
}
fn remove_staged_file(parent:&native::ProtectedDirectory,name:&Path) -> Result<(),String> {
    let path = parent.path().join(name);
    let file = native::open_protected_file(&path,false,false)?;
    let identity = native::file_identity(&file)?;
    let fresh = native::open_protected_file(&path,false,false)?;
    if native::file_identity(&fresh)? != identity { return Err("Partial installation changed while being repaired".into()); }
    parent.check_current()?;
    parent.dir().remove_file(name).map_err(|e|e.to_string())?;
    native::sync_directory(parent)
}
fn copy_member(source:&Snapshot, member:&Member, stage:&native::ProtectedDirectory,
    plan:&ReleasePlan, lease:&authority::AuthorityLease) -> Result<(),String> {
    let target = stage.path().join(&member.path);
    let parent = native::protected_directory(target.parent().ok_or("Staged file has no parent")?,false)?;
    let name = target.file_name().ok_or("Staged file has no name")?;
    match parent.dir().symlink_metadata(name) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            let existing = hash_file(&target,&member.path,plan,true,lease)?;
            if existing.0 == *member { return Ok(()); }
            // Only the protected, unpublished, per-manifest staging tree is repaired.
            remove_staged_file(&parent,Path::new(name))?;
        }
        Ok(_) => return Err("Staged member is not a regular protected file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e.to_string()),
    }
    let mut input = source.open_member(member,false)?;
    let before = native::file_identity(&input)?;
    let mut options=OpenOptions::new();
    options.read(true).write(true).create_new(true).follow(FollowSymlinks::No).nonblock(true);
    #[cfg(unix)] { use cap_std::fs::OpenOptionsExt; options.mode(0o600); }
    let mut output=parent.dir().open_with(name,&options).map_err(|e|e.to_string())?.into_std();
    native::protect_created_file(&output,true,false)?;
    let mut sha256=Sha256::new(); let mut sha512=Sha512::new();
    let mut buffer=vec![0u8;1024*1024]; let mut length=0u64;
    loop {
        lease.check_current()?;
        let count=input.read(&mut buffer).map_err(|e|e.to_string())?;
        if count==0 { break; }
        length=length.checked_add(count as u64).ok_or("Staged file size overflow")?;
        if length>member.bytes { return Err("Source grew during protected installation".into()); }
        sha256.update(&buffer[..count]); sha512.update(&buffer[..count]);
        output.write_all(&buffer[..count]).map_err(|e|e.to_string())?;
        if native::file_identity(&input)? != before { return Err("Source changed during protected installation".into()); }
    }
    let current=source.open_member(member,false)?;
    if length!=member.bytes || native::file_identity(&input)?!=before || native::file_identity(&current)?!=before
        || hex(&sha256.finalize())!=member.sha256 || hex(&sha512.finalize())!=member.sha512 {
        return Err("Protected installation did not reproduce the signed exact source bytes".into());
    }
    output.sync_all().map_err(|e|e.to_string())?;
    native::protect_created_file(&output,false,member.mode=="100755")?;
    output.sync_all().map_err(|e|e.to_string())?;
    parent.check_current()?;
    let staged=hash_file(&target,&member.path,plan,true,lease)?.0;
    if staged!=*member { return Err("Installed member differs from the independently authenticated inventory".into()); }
    native::sync_directory(&parent)
}
fn write_staged_packet(stage:&native::ProtectedDirectory,bytes:&[u8]) -> Result<(),String> {
    let path=stage.path().join(RELEASE_FILE);
    let parent=native::protected_directory(path.parent().ok_or("Release packet has no parent")?,false)?;
    let name=path.file_name().ok_or("Release packet has no name")?;
    match parent.dir().symlink_metadata(name) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            let _=native::open_protected_file(&path,false,false)?;
            if read_control(&path).is_ok_and(|existing|existing==bytes) { return Ok(()); }
            remove_staged_file(&parent,Path::new(name))?;
        }
        Ok(_) => return Err("Staged authority packet path is occupied".into()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e.to_string()),
    }
    native::write_new(&parent,Path::new(name),bytes,false,false)?;
    native::sync_directory(&parent)
}
pub fn install(bundle:&Path)->Result<InstallOutcome,String> {
    native::require_admin()?;
    let lease=authority::AuthorityLease::acquire(authority::AuthorityMode::Admin)?;
    lease.check_current()?;
    let source=load_verified(bundle,&lease,false,false)?;
    target_matches(&source.candidate.plan)?;
    let root=native::protected_directory(lease.release_install_root(),false)?;
    let digest=source.packet.manifest_sha512.clone();
    let _lock=open_install_lock(&root,&digest)?;
    let destination=root.path().join(&digest);
    match root.dir().symlink_metadata(&digest) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let installed=load_verified(&destination,&lease,false,true)?;
            if installed.manifest_bytes!=source.manifest_bytes || installed.packet_bytes!=source.packet_bytes {
                return Err("Immutable installation path already contains a different release".into());
            }
            let _guard=lease.publication_guard()?;
            installed.check_control_current()?;
            return Ok(InstallOutcome{schema:"ki.voynich.release-install.v1",version:1,installed_bundle:destination,manifest_sha512:digest});
        }
        Ok(_) => return Err("Immutable release installation path is occupied".into()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e.to_string()),
    }
    let stage_name=format!(".pending-{digest}");
    let stage=prepare_stage(&root,&stage_name)?;
    stage_directories(&stage,&source.candidate.directories)?;
    for member in &source.candidate.files {
        copy_member(&source.snapshot,member,&stage,&source.candidate.plan,&lease)?;
    }
    write_staged_packet(&stage,&source.packet_bytes)?;
    let staged=load_verified(stage.path(),&lease,false,true)?;
    if staged.manifest_bytes!=source.manifest_bytes || staged.packet_bytes!=source.packet_bytes {
        return Err("Protected staging does not reproduce the complete authenticated release".into());
    }
    source.check_control_current()?;
    root.check_current()?; stage.check_current()?;
    let guard=lease.publication_guard()?;
    native::publish_noreplace(&root,Path::new(&stage_name),&root,Path::new(&digest))?;
    drop(guard);
    let installed=load_verified(&destination,&lease,false,true)?;
    if installed.manifest_bytes!=source.manifest_bytes { return Err("Published release identity changed".into()); }
    Ok(InstallOutcome{schema:"ki.voynich.release-install.v1",version:1,installed_bundle:destination,manifest_sha512:digest})
}

fn command_arguments(arguments:&[OsString])->Result<Vec<String>,String> {
    if arguments.len()>128 { return Err("Release launch argument count exceeds its bound".into()); }
    let mut total=0usize; let mut result=Vec::with_capacity(arguments.len());
    for value in arguments {
        let value=value.to_str().ok_or("Native release arguments must be UTF-8")?;
        total=total.checked_add(value.len()).ok_or("Release argument size overflow")?;
        if value.len()>4096 || total>32*1024 || value.chars().any(char::is_control) {
            return Err("Release launch argument bytes exceed the fixed profile".into());
        }
        result.push(value.to_owned());
    }
    Ok(result)
}
fn backend_arguments(arguments:&[String])->Result<Vec<OsString>,String> {
    let mut port=0u16; let mut seen=BTreeSet::new(); let mut capability=false; let mut no_browser=false; let mut index=0;
    while index<arguments.len() {
        let flag=arguments[index].as_str();
        if !seen.insert(flag) { return Err("Backend launch flags must be unique".into()); }
        match flag {
            "--no-browser" => { no_browser=true; index+=1; }
            "--desktop-capability-stdin" => { capability=true; index+=1; }
            "--port" => {
                let value=arguments.get(index+1).ok_or("Backend port is missing")?;
                if value.is_empty() || !value.bytes().all(|b|b.is_ascii_digit()) { return Err("Backend port must be decimal".into()); }
                port=value.parse().map_err(|_|"Backend port is outside its range")?;
                if port!=0 && port<1024 { return Err("Backend port must be zero or an ordinary user port".into()); }
                index+=2;
            }
            "--host" => {
                if arguments.get(index+1).map(String::as_str)!=Some("127.0.0.1") { return Err("Packaged backend must remain on IPv4 loopback".into()); }
                index+=2;
            }
            _=>return Err("Unsupported packaged backend argument".into()),
        }
    }
    if !capability || !no_browser { return Err("Packaged backend requires the private stdin capability and managed browser launch".into()); }
    Ok(["--no-browser".into(),"--host".into(),"127.0.0.1".into(),"--port".into(),port.to_string(),
        "--desktop-capability-stdin".into()].into_iter().map(OsString::from).collect())
}
fn release_command(bundle:&Path,entry:&EntryPoint,arguments:&[OsString])->Result<std::process::Command,String> {
    if entry.role!="backend" { return Err("Only the signed backend can be launched".into()); }
    let mut command=std::process::Command::new(bundle.join(&entry.path));
    command.args(backend_arguments(&command_arguments(arguments)?)?).env_clear()
        .env("PATH","").env("LANG","C").env("LC_ALL","C").env("PYINSTALLER_RESET_ENVIRONMENT","1").current_dir(bundle);
    #[cfg(windows)] {
        let windows=native::windows_directory()?;
        command.env("SystemRoot",&windows).env("WINDIR",&windows);
    }
    Ok(command)
}
fn launch_inner(bundle:&Path,entry:&str,arguments:&[OsString],parent:Option<&native::ParentWatch>)->Result<i32,String> {
    native::require_unprivileged()?;
    relative_path(entry)?;
    let lease=authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
    let root=native::protected_directory(lease.release_install_root(),false)?;
    let verified=load_verified(bundle,&lease,false,true)?;
    target_matches(&verified.candidate.plan)?;
    let expected=root.path().join(&verified.packet.manifest_sha512);
    if verified.snapshot.root.path!=expected {
        return Err("Execution requires the immutable release in its independently selected protected install root".into());
    }
    let selected=verified.candidate.plan.entrypoints.iter().find(|point|point.path==entry)
        .ok_or("Executable is not a signed release entrypoint")?;
    let command=release_command(&expected,selected,arguments)?;
    verified.check_control_current()?;
    root.check_current()?;
    // Native supervision fences actual creation, clears inherited environment,
    // and owns cancellation/parent-death cleanup for the entire process group/job.
    native::run_child(command,&lease,parent)
}
pub fn launch(bundle:&Path,entry:&str,arguments:&[OsString])->Result<i32,String> {
    native::require_unprivileged()?;
    let bundle=native::absolute_path(bundle)?;
    relative_path(entry)?;
    let _=command_arguments(arguments)?;
    #[cfg(unix)] { native::launch_supervisor(&bundle,entry,arguments) }
    #[cfg(windows)] { launch_inner(&bundle,entry,arguments,None) }
    #[cfg(not(any(unix,windows)))] { let _=(bundle,entry,arguments); Err("Unsupported release process boundary".into()) }
}
pub fn launch_supervised(bundle:&Path,entry:&str,arguments:&[OsString],parent:&native::ParentWatch)->Result<i32,String> {
    #[cfg(unix)] { launch_inner(bundle,entry,arguments,Some(parent)) }
    #[cfg(not(unix))] { let _=(bundle,entry,arguments,parent); Err("Supervisor entry is available only on supported Unix hosts".into()) }
}


/// Resolve an already installed immutable copy without installing or executing candidate bytes.
pub fn resolve(bundle: &Path) -> Result<InstallOutcome, String> {
    let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
    let source = load_verified(bundle, &lease, false, false)?;
    target_matches(&source.candidate.plan)?;
    let root = native::protected_directory(lease.release_install_root(), false)?;
    let destination = root.path().join(&source.packet.manifest_sha512);
    let installed = load_verified(&destination, &lease, false, true)?;
    if source.manifest_bytes != installed.manifest_bytes || source.packet_bytes != installed.packet_bytes {
        return Err("The protected installed release differs from the selected current release".into());
    }
    let _guard = lease.publication_guard()?;
    root.check_current()?;
    source.check_control_current()?;
    installed.check_control_current()?;
    Ok(InstallOutcome { schema: "ki.voynich.release-resolve.v1", version: 1,
        installed_bundle: destination, manifest_sha512: source.packet.manifest_sha512.clone() })
}

/// Retain the installed backend and its independently selected current authority for serving.
pub struct BackendSession {
    lease: authority::AuthorityLease,
    root: native::ProtectedDirectory,
    release: VerifiedRelease,
    executable: PathBuf,
}
#[derive(Serialize)]
pub struct BackendOutcome {
    pub schema: &'static str,
    pub version: u32,
    pub executable: PathBuf,
    pub installed_bundle: PathBuf,
    pub manifest_sha512: String,
    pub source_revision: String,
}
impl BackendSession {
    pub fn open(executable: &Path) -> Result<Self, String> {
        native::require_unprivileged()?;
        let executable = native::absolute_path(executable)?;
        let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
        let root = native::protected_directory(lease.release_install_root(), false)?;
        let relative = executable.strip_prefix(root.path()).map_err(|_| "Backend is outside the protected installation root")?;
        let mut components = relative.components();
        let digest = components.next().and_then(|c| c.as_os_str().to_str()).ok_or("Backend has no installed release identity")?;
        if !is_hex(digest, 128) { return Err("Backend has no installed release identity".into()); }
        let entry = components.collect::<PathBuf>();
        let entry = entry.to_str().ok_or("Backend entry must be UTF-8")?.replace('\\', "/");
        relative_path(&entry)?;
        let bundle = root.path().join(digest);
        let release = load_verified(&bundle, &lease, false, true)?;
        if release.packet.manifest_sha512 != digest || !release.candidate.plan.entrypoints.iter()
            .any(|point| point.path == entry && point.role == "backend" && point.argument_profile == "voynich-loopback-backend-v1") {
            return Err("Running executable is not an admitted backend entry".into());
        }
        target_matches(&release.candidate.plan)?;
        let session = Self { lease, root, release, executable };
        session.check_current()?;
        Ok(session)
    }
    pub fn outcome(&self) -> BackendOutcome {
        BackendOutcome { schema: "ki.voynich.backend-lease.v1", version: 1,
            executable: self.executable.clone(), installed_bundle: self.release.snapshot.root.path.clone(),
            manifest_sha512: self.release.packet.manifest_sha512.clone(),
            source_revision: self.release.candidate.plan.source_revision.clone() }
    }
    pub fn check_current(&self) -> Result<(), String> {
        self.lease.check_current()?;
        self.root.check_current()?;
        self.release.check_control_current()?;
        let mut directories = BTreeSet::new();
        let mut files = BTreeSet::new();
        self.check_directory(&self.release.snapshot.root.dir, "", &mut directories, &mut files, 0)?;
        if directories != self.release.candidate.directories.iter().cloned().collect()
            || files != self.release.candidate.files.iter().map(|m| m.path.clone()).collect() {
            return Err("Installed backend inventory changed after admission".into());
        }
        self.release.check_control_current()?;
        self.lease.check_current()
    }
    fn check_directory(&self, dir: &Dir, prefix: &str, directories: &mut BTreeSet<String>,
        files: &mut BTreeSet<String>, depth: usize) -> Result<(), String> {
        if depth > 48 { return Err("Installed backend directory bound exceeded".into()); }
        for item in dir.entries().map_err(|e| e.to_string())? {
            let item = item.map_err(|e| e.to_string())?;
            let name = item.file_name().into_string().map_err(|_| "Installed backend path must be UTF-8")?;
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            relative_path(&path)?;
            if path == RELEASE_FILE || self.release.candidate.candidate_output.as_deref() == Some(path.as_str()) { continue; }
            if directories.len() + files.len() >= INVENTORY_LIMIT { return Err("Installed backend inventory bound exceeded".into()); }
            let metadata = dir.symlink_metadata(&name).map_err(|e| e.to_string())?;
            if metadata.file_type().is_symlink() { return Err("Installed backend cannot acquire a symlink".into()); }
            if metadata.is_dir() {
                native::protected_directory(&self.release.snapshot.root.path.join(&path), false)?;
                directories.insert(path.clone());
                let child = dir.open_dir_nofollow(&name).map_err(|e| e.to_string())?;
                self.check_directory(&child, &path, directories, files, depth + 1)?;
            } else if metadata.is_file() {
                let member = self.release.candidate.files.iter().find(|m| m.path == path).ok_or("Unexpected installed backend member")?;
                let _ = self.release.snapshot.open_member(member, true)?;
                files.insert(path);
            } else { return Err("Installed backend contains a special file".into()); }
        }
        Ok(())
    }
    pub fn publication_guard(&self) -> Result<authority::PublicationGuard, String> {
        self.check_current()?;
        let guard = self.lease.publication_guard()?;
        self.root.check_current()?;
        self.release.check_control_current()?;
        Ok(guard)
    }
}


/// Current release admission for a bounded publication of its exact retained files.
/// The caller stages bulk copies before acquiring the final publication guard.
pub struct ReleaseSession {
    lease: authority::AuthorityLease,
    release: VerifiedRelease,
}
impl ReleaseSession {
    pub fn open(bundle: &Path) -> Result<Self, String> {
        let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Verify)?;
        let release = load_verified(bundle, &lease, false, false)?;
        Ok(Self { lease, release })
    }
    pub fn outcome(&self) -> ReleaseOutcome { self.release.outcome(false) }
    pub fn check_current(&self) -> Result<(), String> {
        self.lease.check_current()?;
        self.release.check_control_current()?;
        let attestation: Value = decode_canonical(self.release.packet.attestation_json.as_bytes())?;
        self.lease.verify_release(&self.release.manifest_bytes, &attestation)?;
        let current = Snapshot::capture(&self.release.snapshot.root.path, &self.release.candidate.plan,
            self.release.candidate.candidate_output.as_deref(), false, &self.lease)?;
        match_snapshot(&current, &self.release.candidate)?;
        self.release.check_control_current()
    }
    pub fn publication_guard(&self) -> Result<authority::PublicationGuard, String> {
        self.check_current()?;
        let guard = self.lease.publication_guard()?;
        self.release.check_control_current()?;
        Ok(guard)
    }
}
