//! Explicit owner-custody staging. This module never changes a machine root or
//! accepts destination paths or keys from the streamed private input.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use serde_json::Value;

const STAGE_BYTES: u64 = 128 * 1024 * 1024;
const STAGE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const STAGE_FILES: usize = 1024;
const STAGE_HEADER: usize = 2 * 1024 * 1024;

fn locked(directory: &Dir, authority: &AuthorityLease) -> Result<std::fs::File, ArchiveError> {
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::lock(directory)
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    bytes: u64,
    sha256: String,
    sha512: String,
    mode: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Transfer {
    schema: String,
    version: u32,
    plan_sha256: String,
    plan_sha512: String,
    files: Vec<Member>,
}

fn validate_transfer(transfer: &Transfer, hashes: &Digests) -> Result<(), ArchiveError> {
    if transfer.schema != "ki.voynich.archive-stage.v1" || transfer.version != 1
        || transfer.plan_sha256 != hashes.sha256 || transfer.plan_sha512 != hashes.sha512
        || transfer.files.is_empty() || transfer.files.len() > STAGE_FILES {
        return Err(ArchiveError::Format);
    }
    let mut previous: Option<&str> = None;
    let mut folded = BTreeSet::new();
    let mut total = 0u64;
    let mut manifest = false;
    for member in &transfer.files {
        archive_member_path(&member.path)?;
        if !member.path.starts_with("corpus/") || !member.path.is_ascii()
            || member.mode != "100644" || member.bytes > STAGE_FILE_BYTES
            || previous.is_some_and(|value| value >= member.path.as_str())
            || !folded.insert(member.path.to_ascii_lowercase()) {
            return Err(ArchiveError::Format);
        }
        decode_hex::<32>(&member.sha256)?;
        decode_hex::<64>(&member.sha512)?;
        previous = Some(&member.path);
        total = total.checked_add(member.bytes).ok_or(ArchiveError::TooLarge)?;
        if total > STAGE_BYTES { return Err(ArchiveError::TooLarge); }
        if member.path == "corpus/manifest.json" {
            if member.bytes == 0 || member.bytes > STAGE_HEADER as u64 {
                return Err(ArchiveError::Format);
            }
            manifest = true;
        }
    }
    if !manifest { return Err(ArchiveError::Format); }
    Ok(())
}

fn expected_directories(files: &[Member]) -> Result<BTreeSet<String>, ArchiveError> {
    let mut output = BTreeSet::new();
    for member in files {
        for parent in Path::new(&member.path).ancestors().skip(1) {
            if parent.as_os_str().is_empty() { break; }
            output.insert(parent.to_str().ok_or(ArchiveError::InvalidPath)?.to_owned());
        }
    }
    Ok(output)
}

fn inventory_matches(directory: &Dir, transfer: &Transfer, complete: bool) -> Result<(), ArchiveError> {
    let (actual_files, actual_directories) = storage::inventory(directory)?;
    let expected_files: BTreeSet<_> = transfer.files.iter().map(|m| m.path.clone()).collect();
    let directories = expected_directories(&transfer.files)?;
    if (complete && (actual_files != expected_files || actual_directories != directories))
        || !actual_files.is_subset(&expected_files) || !actual_directories.is_subset(&directories) {
        return Err(ArchiveError::Integrity);
    }
    Ok(())
}

fn verify_member(directory: &Dir, member: &Member) -> Result<(), ArchiveError> {
    let mut file = storage::open(directory, &member.path, false, false)?;
    let (hashes, bytes) = file_digests(&mut file, member.bytes)?;
    if bytes != member.bytes || hashes.sha256 != member.sha256 || hashes.sha512 != member.sha512 {
        return Err(ArchiveError::Integrity);
    }
    Ok(())
}

fn corpus_records(value: &Value) -> Result<Vec<Member>, ArchiveError> {
    if value.get("schema").and_then(Value::as_str) != Some("ki.voynich.corpus-version.v1")
        || value.get("version").and_then(Value::as_u64) != Some(1)
        || !matches!(value.get("source_mode").and_then(Value::as_str),
                     Some("local-import") | Some("legacy-local-import")) {
        return Err(ArchiveError::Format);
    }
    let mut references = Vec::new();
    let sources = value.get("sources").and_then(Value::as_array).ok_or(ArchiveError::Format)?;
    if sources.is_empty() || sources.len() > 32 { return Err(ArchiveError::TooLarge); }
    for source in sources {
        references.push(source.get("raw").ok_or(ArchiveError::Format)?);
    }
    let normalization = value.get("normalization").ok_or(ArchiveError::Format)?;
    for item in normalization.get("sources").and_then(Value::as_array).ok_or(ArchiveError::Format)? {
        references.push(item);
    }
    for dependency in normalization.get("dependencies").and_then(Value::as_array).ok_or(ArchiveError::Format)? {
        for item in dependency.get("files").and_then(Value::as_array).ok_or(ArchiveError::Format)? {
            references.push(item);
        }
    }
    references.push(value.get("derived").ok_or(ArchiveError::Format)?);
    for item in value.get("views").and_then(Value::as_array).ok_or(ArchiveError::Format)? {
        references.push(item);
    }
    if references.len() >= STAGE_FILES { return Err(ArchiveError::TooLarge); }
    let mut records = Vec::new();
    for item in references {
        let path = item.get("path").and_then(Value::as_str).ok_or(ArchiveError::Format)?;
        archive_member_path(path)?;
        records.push(Member {
            path: format!("corpus/{path}"),
            bytes: item.get("bytes").and_then(Value::as_u64).ok_or(ArchiveError::Format)?,
            sha256: item.get("sha256").and_then(Value::as_str).ok_or(ArchiveError::Format)?.into(),
            sha512: item.get("sha512").and_then(Value::as_str).ok_or(ArchiveError::Format)?.into(),
            mode: "100644".into(),
        });
    }
    Ok(records)
}

fn manifest_transfer(directory: &Dir, hashes: &Digests) -> Result<(Transfer, String), ArchiveError> {
    let bytes = storage::read_small(directory, "corpus/manifest.json", STAGE_HEADER)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| ArchiveError::Format)?;
    if json_bytes(&value, STAGE_HEADER)? != bytes { return Err(ArchiveError::Format); }
    let mut files = corpus_records(&value)?;
    let manifest = digests(&bytes);
    files.push(Member { path: "corpus/manifest.json".into(), bytes: bytes.len() as u64,
                        sha256: manifest.sha256, sha512: manifest.sha512.clone(), mode: "100644".into() });
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let transfer = Transfer {
        schema: "ki.voynich.archive-stage.v1".into(), version: 1,
        plan_sha256: hashes.sha256.clone(), plan_sha512: hashes.sha512.clone(), files,
    };
    validate_transfer(&transfer, hashes)?;
    Ok((transfer, manifest.sha512))
}

fn stage<R: Read>(
    plan_path: &Path, authority: &AuthorityLease, input: &mut R,
) -> Result<PathBuf, ArchiveError> {
    let (plan, hashes) = read_plan(plan_path, authority)?;
    if plan.command != "seal" || plan.migration.is_some() || plan.restore.is_some()
        || plan.input_archive.is_some() || plan.recovery || plan.retained {
        return Err(ArchiveError::InvalidPlan);
    }
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    verify_policy(authority, policy)?;
    let source = crate::native::protected_directory(&policy.source_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let archive = crate::native::protected_directory(&policy.archive_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let _lock = locked(archive.dir(), authority)?;
    let work = work_directory(&archive, "stage", &plan, &hashes, authority)?;
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > STAGE_HEADER { return Err(ArchiveError::TooLarge); }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    let transfer: Transfer = serde_json::from_slice(&bytes).map_err(|_| ArchiveError::Format)?;
    if json_bytes(&transfer, STAGE_HEADER)? != bytes { return Err(ArchiveError::Format); }
    validate_transfer(&transfer, &hashes)?;
    inventory_matches(source.dir(), &transfer, false)?;
    {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::publish_exact(work.dir(), "transfer.json", &bytes)?;
    }
    let mut buffer = Zeroizing::new(vec![0; ARCHIVE_CHUNK_BYTES]);
    for member in &transfer.files {
        let mut offset = 0u64;
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        loop {
            authority.check_current().map_err(|_| ArchiveError::Authority)?;
            let length = std::cmp::min(member.bytes - offset, ARCHIVE_CHUNK_BYTES as u64) as usize;
            input.read_exact(&mut buffer[..length])?;
            if offset == 0 && length as u64 == member.bytes {
                reject_local_custody_record(&buffer[..length])?;
            }
            sha256.update(&buffer[..length]);
            sha512.update(&buffer[..length]);
            {
                let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
                source.check_current().map_err(|_| ArchiveError::Authority)?;
                storage::append_plaintext(source.dir(), &member.path, offset, &buffer[..length], member.bytes)?;
            }
            offset += length as u64;
            if offset == member.bytes { break; }
        }
        if hexadecimal(&sha256.finalize()) != member.sha256
            || hexadecimal(&sha512.finalize()) != member.sha512 {
            return Err(ArchiveError::Integrity);
        }
        verify_member(source.dir(), member)?;
    }
    let mut extra = [0; 1];
    if input.read(&mut extra)? != 0 { return Err(ArchiveError::Format); }
    let (derived, _) = manifest_transfer(source.dir(), &hashes)?;
    if derived != transfer { return Err(ArchiveError::Integrity); }
    inventory_matches(source.dir(), &transfer, true)?;
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    source.check_current().map_err(|_| ArchiveError::Authority)?;
    crate::native::sync_directory(&source).map_err(|_| ArchiveError::Io)?;
    storage::publish_exact(work.dir(), "ready.sha512", digests(&bytes).sha512.as_bytes())?;
    Ok(source.path().to_path_buf())
}

pub fn stage_archive_input<R: Read>(
    plan_path: &Path, authority: &AuthorityLease, input: &mut R,
) -> Result<PathBuf, String> {
    stage(plan_path, authority, input).map_err(|error| error.to_string())
}

fn discard(
    plan_path: &Path, expected_version: &str, authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    decode_hex::<64>(expected_version)?;
    let (plan, hashes) = read_plan(plan_path, authority)?;
    if plan.command != "seal" || plan.migration.is_some() { return Err(ArchiveError::InvalidPlan); }
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    verify_policy(authority, policy)?;
    let source = crate::native::protected_directory(&policy.source_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let archive = crate::native::protected_directory(&policy.archive_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let _lock = locked(archive.dir(), authority)?;
    let work = work_directory(&archive, "stage", &plan, &hashes, authority)?;
    let bytes = storage::read_small(work.dir(), "transfer.json", STAGE_HEADER)?;
    let transfer: Transfer = serde_json::from_slice(&bytes).map_err(|_| ArchiveError::Format)?;
    if json_bytes(&transfer, STAGE_HEADER)? != bytes { return Err(ArchiveError::Format); }
    validate_transfer(&transfer, &hashes)?;
    if storage::read_small(work.dir(), "ready.sha512", 128)? != digests(&bytes).sha512.as_bytes() {
        return Err(ArchiveError::Integrity);
    }
    let manifest = transfer.files.iter().find(|m| m.path == "corpus/manifest.json")
        .ok_or(ArchiveError::Format)?;
    if manifest.sha512 != expected_version { return Err(ArchiveError::Integrity); }
    let completed = completed_target(archive.dir(), &plan, &hashes, authority)?
        .ok_or(ArchiveError::Integrity)?;
    // Every deletion is backed by the completed, fully decrypted/verified archive.
    let archived: BTreeMap<_, _> = completed.decoded.manifest.members().iter()
        .map(|m| (m.path.as_str(), m)).collect();
    if archived.len() != transfer.files.len() { return Err(ArchiveError::Integrity); }
    for member in &transfer.files {
        let name = format!("data/{}", member.path);
        let original = archived.get(name.as_str()).ok_or(ArchiveError::Integrity)?;
        if original.bytes != member.bytes || original.sha256 != member.sha256
            || original.sha512 != member.sha512 { return Err(ArchiveError::Integrity); }
    }
    inventory_matches(source.dir(), &transfer, false)?;
    for member in &transfer.files {
        if !storage::exists(source.dir(), &member.path)? { continue; }
        verify_member(source.dir(), member)?;
        let (parent, leaf) = member.path.rsplit_once('/').ok_or(ArchiveError::InvalidPath)?;
        let directory = storage::directory(source.dir(), parent, false)?;
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        source.check_current().map_err(|_| ArchiveError::Authority)?;
        directory.remove_file(leaf)?;
        storage::sync_dir(&directory)?;
    }
    let mut directories: Vec<_> = expected_directories(&transfer.files)?.into_iter().collect();
    directories.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    for name in directories {
        if !storage::exists(source.dir(), &name)? { continue; }
        let (parent, leaf) = name.rsplit_once('/').map_or(("", name.as_str()), |(p, n)| (p, n));
        let directory = if parent.is_empty() { source.dir().try_clone()? }
                        else { storage::directory(source.dir(), parent, false)? };
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        directory.remove_dir(leaf)?;
        storage::sync_dir(&directory)?;
    }
    let (files, directories) = storage::inventory(source.dir())?;
    if !files.is_empty() || !directories.is_empty() { return Err(ArchiveError::Integrity); }
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    crate::native::sync_directory(&source).map_err(|_| ArchiveError::Io)?;
    storage::publish_exact(work.dir(), "discarded.sha512", expected_version.as_bytes())?;
    Ok(())
}

pub fn discard_archive_input(
    plan_path: &Path, expected_version_sha512: &str, authority: &AuthorityLease,
) -> Result<(), String> {
    discard(plan_path, expected_version_sha512, authority).map_err(|error| error.to_string())
}

fn stream<W: Write>(
    repository: &Path, plan_path: &Path, authority: &AuthorityLease, output: &mut W,
) -> Result<(), ArchiveError> {
    let result = execute("restore", repository, plan_path, authority)?;
    if result.state != "RESTORED" { return Err(ArchiveError::Interrupted); }
    let directory_path = result.restored_directory.ok_or(ArchiveError::Integrity)?;
    let (plan, hashes) = read_plan(plan_path, authority)?;
    if plan.command != "restore" { return Err(ArchiveError::InvalidPlan); }
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    let archive = crate::native::protected_directory(&policy.archive_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let restore = crate::native::protected_directory(&policy.restore_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let _archive_lock = locked(archive.dir(), authority)?;
    let _restore_lock = locked(restore.dir(), authority)?;
    let directory = crate::native::protected_directory(&directory_path, true)
        .map_err(|_| ArchiveError::Authority)?;
    let (transfer, _) = manifest_transfer(directory.dir(), &hashes)?;
    inventory_matches(directory.dir(), &transfer, true)?;
    for member in &transfer.files { verify_member(directory.dir(), member)?; }
    let bytes = json_bytes(&transfer, STAGE_HEADER)?;
    {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        output.write_all(&(bytes.len() as u32).to_be_bytes())?;
        output.write_all(&bytes)?;
    }
    let mut buffer = Zeroizing::new(vec![0; ARCHIVE_CHUNK_BYTES]);
    for member in &transfer.files {
        let mut file = storage::open(directory.dir(), &member.path, false, false)?;
        let mut remaining = member.bytes;
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        while remaining > 0 {
            let length = std::cmp::min(remaining, ARCHIVE_CHUNK_BYTES as u64) as usize;
            file.read_exact(&mut buffer[..length])?;
            sha256.update(&buffer[..length]);
            sha512.update(&buffer[..length]);
            let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
            directory.check_current().map_err(|_| ArchiveError::Authority)?;
            output.write_all(&buffer[..length])?;
            remaining -= length as u64;
        }
        let mut extra = [0; 1];
        if file.read(&mut extra)? != 0 || hexadecimal(&sha256.finalize()) != member.sha256
            || hexadecimal(&sha512.finalize()) != member.sha512 {
            return Err(ArchiveError::Integrity);
        }
    }
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    directory.check_current().map_err(|_| ArchiveError::Authority)?;
    output.flush()?;
    Ok(())
}

pub fn stream_restored_archive<W: Write>(
    repository: &Path, plan_path: &Path, authority: &AuthorityLease, output: &mut W,
) -> Result<(), String> {
    stream(repository, plan_path, authority, output).map_err(|error| error.to_string())
}
