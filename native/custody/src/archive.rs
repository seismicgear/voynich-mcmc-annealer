//! Bounded private research archives. The complete original export bytes remain
//! unchanged; custody signatures make no scientific or physical acceptance claim.

use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Errors disclose a category, never a private path, recipient seed, or key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveError {
    Authority,
    InvalidPath,
    InvalidPlan,
    UnsupportedLegacy,
    Format,
    Integrity,
    TooLarge,
    Exists,
    Interrupted,
    Randomness,
    Io,
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Authority => "Archive authority rejected",
            Self::InvalidPath => "Archive path rejected",
            Self::InvalidPlan => "Archive plan rejected",
            Self::UnsupportedLegacy => "Explicit archive migration is required",
            Self::Format => "Archive format rejected",
            Self::Integrity => "Archive integrity rejected",
            Self::TooLarge => "Archive resource bound exceeded",
            Self::Exists => "Archive destination already exists",
            Self::Interrupted => "Archive operation interrupted",
            Self::Randomness => "Archive entropy unavailable",
            Self::Io => "Archive storage operation failed",
        })
    }
}
impl std::error::Error for ArchiveError {}
impl From<std::io::Error> for ArchiveError {
    fn from(_: std::io::Error) -> Self { Self::Io }
}

/// One portable relative member name. All actual reads and writes also use a
/// directory capability and refuse links; this lexical check is not a sandbox.
pub fn archive_member_path(value: &str) -> Result<PathBuf, ArchiveError> {
    if value.is_empty() || value.len() > 1024 || value.starts_with('/')
        || value.ends_with('/') || value.contains('\\')
        || value.chars().any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(ArchiveError::InvalidPath);
    }
    let mut count = 0;
    for name in value.split('/') {
        count += 1;
        if count > 32 || name.len() > 255 || name.is_empty() || name == "." || name == ".."
            || name.ends_with('.') || name.ends_with(' ') || name.eq_ignore_ascii_case(".git")
        {
            return Err(ArchiveError::InvalidPath);
        }
        let stem = name.split('.').next().ok_or(ArchiveError::InvalidPath)?;
        let upper = stem.to_ascii_uppercase();
        if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.len() == 4
                && (upper.starts_with("COM") || upper.starts_with("LPT"))
                && matches!(upper.as_bytes()[3], b'1'..=b'9'))
        {
            return Err(ArchiveError::InvalidPath);
        }
    }
    let path = Path::new(value);
    if path.components().any(|component| !matches!(component, Component::Normal(_))) {
        return Err(ArchiveError::InvalidPath);
    }
    Ok(path.to_path_buf())
}

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit as AeadKeyInit, Nonce, Tag};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;
use x_wing::{Decapsulator, KeyExport, TryDecapsulate};

use crate::profile::{
    ARCHIVE_CHUNK_BYTES, ARCHIVE_SUITE, MAX_ARCHIVE_BYTES as MAX_ARTIFACT_BYTES,
    MAX_ARCHIVE_FILES as MAX_ARTIFACTS, MAX_ARCHIVE_MANIFEST_BYTES as MAX_MANIFEST_BYTES,
};

fn canonical_context(suite: &str, fields: &[&[u8]]) -> Result<Vec<u8>, ArchiveError> {
    if suite != ARCHIVE_SUITE || fields.len() > 32 {
        return Err(ArchiveError::Format);
    }
    let mut out = b"KI-VOYNICH-ARCHIVE-CONTEXT-V1\0".to_vec();
    for field in std::iter::once(suite.as_bytes()).chain(fields.iter().copied()) {
        if field.len() > 4096 { return Err(ArchiveError::TooLarge); }
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
        if out.len() > 8192 { return Err(ArchiveError::TooLarge); }
    }
    Ok(out)
}

const FORMAT: &str = "ki.voynich.private-archive.v1";
const MAX_HEADER: usize = 16 * 1024;
const MAX_CHECKPOINT: usize = 128 * 1024;
const MAX_PLAN: usize = 16 * 1024;
const RECORD_HEADER: usize = 57;
const RECORD_OVERHEAD: usize = RECORD_HEADER + 16;
const ZERO_NONCE: [u8; 12] = [0; 12];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Digests {
    sha256: String,
    sha512: String,
}

fn hexadecimal(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N], ArchiveError> {
    if text.len() != N * 2 { return Err(ArchiveError::Format); }
    let mut result = [0; N];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |byte| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(ArchiveError::Format),
        };
        result[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(result)
}

fn digests(bytes: &[u8]) -> Digests {
    Digests {
        sha256: hexadecimal(&Sha256::digest(bytes)),
        sha512: hexadecimal(&Sha512::digest(bytes)),
    }
}

fn json_bytes<T: Serialize>(value: &T, maximum: usize) -> Result<Vec<u8>, ArchiveError> {
    fn ordered(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(object) => {
                let sorted: std::collections::BTreeMap<_, _> = object.into_iter()
                    .map(|(key, value)| (key, ordered(value))).collect();
                serde_json::Value::Object(sorted.into_iter().collect())
            }
            serde_json::Value::Array(values) => serde_json::Value::Array(values.into_iter().map(ordered).collect()),
            other => other,
        }
    }
    let value = ordered(serde_json::to_value(value).map_err(|_| ArchiveError::Format)?);
    let bytes = serde_json::to_vec(&value).map_err(|_| ArchiveError::Format)?;
    if bytes.len() > maximum { return Err(ArchiveError::TooLarge); }
    Ok(bytes)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, ArchiveError> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| ArchiveError::Randomness)?;
    Ok(bytes)
}

fn derived_key(
    secret: &[u8],
    salt: &[u8],
    purpose: &[u8],
    fields: &[&[u8]],
) -> Result<Zeroizing<[u8; 32]>, ArchiveError> {
    let mut context_fields = Vec::with_capacity(fields.len() + 1);
    context_fields.push(purpose);
    context_fields.extend_from_slice(fields);
    let info = canonical_context(ARCHIVE_SUITE, &context_fields)
        .map_err(|_| ArchiveError::Format)?;
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha512>::new(Some(salt), secret)
        .expand(&info, key.as_mut()).map_err(|_| ArchiveError::Format)?;
    Ok(key)
}

fn encrypt_bytes(
    key: &[u8; 32], aad: &[u8], bytes: &mut [u8],
) -> Result<[u8; 16], ArchiveError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ArchiveError::Format)?;
    let tag = cipher.encrypt_in_place_detached(Nonce::from_slice(&ZERO_NONCE), aad, bytes)
        .map_err(|_| ArchiveError::Integrity)?;
    let mut result = [0; 16];
    result.copy_from_slice(&tag);
    Ok(result)
}

fn decrypt_bytes(
    key: &[u8; 32], aad: &[u8], bytes: &mut [u8], tag: &[u8; 16],
) -> Result<(), ArchiveError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ArchiveError::Format)?;
    cipher.decrypt_in_place_detached(
        Nonce::from_slice(&ZERO_NONCE), aad, bytes, Tag::from_slice(tag),
    ).map_err(|_| ArchiveError::Integrity)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WrappedKey {
    role: String,
    key_id: String,
    encapsulation: Vec<u8>,
    encrypted_dek: Vec<u8>,
}

/// X-Wing itself performs its reviewed combiner. The caller KDF consumes only
/// that provider's combined secret; there is no independent classical slot.
fn wrap_key(
    recipient: &crate::authority::ArchiveRecipient,
    role: &str,
    context: &[u8],
    dek: &[u8; 32],
) -> Result<WrappedKey, ArchiveError> {
    if recipient.encapsulation_key.len() != x_wing::ENCAPSULATION_KEY_SIZE
        || digests(&recipient.encapsulation_key).sha512 != recipient.key_id
    {
        return Err(ArchiveError::Authority);
    }
    let public = x_wing::EncapsulationKey::try_from(recipient.encapsulation_key.as_slice())
        .map_err(|_| ArchiveError::Authority)?;
    type Entropy = x_wing::kem::common::array::Array<u8, x_wing::kem::consts::U64>;
    let mut entropy = Zeroizing::new(Entropy::default());
    getrandom::fill(entropy.as_mut_slice()).map_err(|_| ArchiveError::Randomness)?;
    // Check X25519 contribution using the very same uniform ephemeral scalar
    // consumed by the provider. Invalid low-order recipient keys fail closed.
    let mut scalar = Zeroizing::new([0; 32]);
    scalar.copy_from_slice(&entropy[32..]);
    let ephemeral = x25519_dalek::StaticSecret::from(*scalar);
    let mut peer = [0; 32];
    peer.copy_from_slice(&recipient.encapsulation_key[1184..]);
    if !ephemeral.diffie_hellman(&x25519_dalek::PublicKey::from(peer)).was_contributory() {
        return Err(ArchiveError::Authority);
    }
    let (ciphertext, shared) = public.encapsulate_deterministic(&entropy);
    let shared = Zeroizing::new(shared);
    let salt = Sha512::digest(context);
    let wrapping_key = derived_key(
        shared.as_slice(), &salt, b"hybrid-dek-wrap",
        &[context, role.as_bytes(), recipient.key_id.as_bytes(), ciphertext.as_slice()],
    )?;
    let aad = canonical_context(
        ARCHIVE_SUITE,
        &[b"hybrid-dek-wrap", context, role.as_bytes(), recipient.key_id.as_bytes(),
          ciphertext.as_slice()],
    ).map_err(|_| ArchiveError::Format)?;
    let mut encrypted = Zeroizing::new(dek.to_vec());
    let tag = encrypt_bytes(&wrapping_key, &aad, &mut encrypted)?;
    encrypted.extend_from_slice(&tag);
    Ok(WrappedKey {
        role: role.into(), key_id: recipient.key_id.clone(),
        encapsulation: ciphertext.to_vec(), encrypted_dek: encrypted.to_vec(),
    })
}

fn unwrap_key(
    authority: &crate::authority::AuthorityLease,
    recipient: &crate::authority::ArchiveRecipient,
    wrapped: &WrappedKey,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    if wrapped.key_id != recipient.key_id
        || wrapped.encapsulation.len() != x_wing::CIPHERTEXT_SIZE
        || wrapped.encrypted_dek.len() != 48
        || recipient.encapsulation_key.len() != x_wing::ENCAPSULATION_KEY_SIZE
        || digests(&recipient.encapsulation_key).sha512 != recipient.key_id
    {
        return Err(ArchiveError::Authority);
    }
    let secret = authority.read_secret(&recipient.seed_role)
        .map_err(|_| ArchiveError::Authority)?;
    if secret.len() != 32 { return Err(ArchiveError::Authority); }
    let mut seed = Zeroizing::new([0; 32]);
    seed.copy_from_slice(&secret);
    let private = x_wing::DecapsulationKeyRejectNonContrib::from(*seed);
    if private.encapsulation_key().to_bytes().as_slice() != recipient.encapsulation_key.as_slice() {
        return Err(ArchiveError::Authority);
    }
    let ciphertext = x_wing::Ciphertext::try_from(wrapped.encapsulation.as_slice())
        .map_err(|_| ArchiveError::Format)?;
    let shared = Zeroizing::new(private.try_decapsulate(&ciphertext)
        .map_err(|_| ArchiveError::Integrity)?);
    let salt = Sha512::digest(context);
    let key = derived_key(
        shared.as_slice(), &salt, b"hybrid-dek-wrap",
        &[context, wrapped.role.as_bytes(), wrapped.key_id.as_bytes(), ciphertext.as_slice()],
    )?;
    let aad = canonical_context(
        ARCHIVE_SUITE,
        &[b"hybrid-dek-wrap", context, wrapped.role.as_bytes(), wrapped.key_id.as_bytes(),
          ciphertext.as_slice()],
    ).map_err(|_| ArchiveError::Format)?;
    let mut dek = Zeroizing::new([0; 32]);
    dek.copy_from_slice(&wrapped.encrypted_dek[..32]);
    let mut tag = [0; 16];
    tag.copy_from_slice(&wrapped.encrypted_dek[32..]);
    decrypt_bytes(&key, &aad, dek.as_mut(), &tag)?;
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok(dek)
}


#[path = "archive_fs.rs"]
mod storage;

use cap_std::fs::{Dir, File};
use std::io::{Read, Seek, SeekFrom, Write};
use crate::authority::{AuthorityLease, ArchivePolicy};
use crate::native::ProtectedDirectory;
use storage::RetainedTree;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    path: String,
    bytes: u64,
    mode: u32,
    sha256: String,
    sha512: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TreeManifest {
    schema: String,
    version: u32,
    source_id: String,
    files: Vec<FileRecord>,
    directories: Vec<String>,
    total_bytes: u64,
}

impl TreeManifest {
    fn members(&self) -> &[FileRecord] { &self.files }
}

fn validate_archived_manifest(bytes: &[u8]) -> Result<TreeManifest, ArchiveError> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    let manifest: TreeManifest = serde_json::from_slice(bytes).map_err(|_| ArchiveError::Format)?;
    if manifest.schema != "ki.voynich.archive-tree.v1" || manifest.version != 1
        || manifest.files.len() > MAX_ARTIFACTS || manifest.directories.len() > MAX_ARTIFACTS + 1
        || manifest.total_bytes > MAX_ARTIFACT_BYTES
        || json_bytes(&manifest, MAX_MANIFEST_BYTES as usize)? != bytes {
        return Err(ArchiveError::Format);
    }
    decode_hex::<64>(&manifest.source_id)?;
    let mut directories = std::collections::BTreeSet::new();
    let mut paths = std::collections::BTreeSet::new();
    let mut previous: Option<&str> = None;
    for path in &manifest.directories {
        archive_member_path(path)?;
        if (path != "data" && !path.starts_with("data/"))
            || previous.is_some_and(|p| p >= path.as_str())
            || !paths.insert(path.to_lowercase()) {
            return Err(ArchiveError::Format);
        }
        previous = Some(path);
        directories.insert(path.as_str());
    }
    if !directories.contains("data") { return Err(ArchiveError::Format); }
    for path in &manifest.directories {
        for parent in Path::new(path).ancestors().skip(1) {
            if parent.as_os_str().is_empty() { break; }
            if !directories.contains(parent.to_str().ok_or(ArchiveError::InvalidPath)?) {
                return Err(ArchiveError::Format);
            }
        }
    }
    let mut total = 0u64;
    previous = None;
    for file in &manifest.files {
        archive_member_path(&file.path)?;
        if !file.path.starts_with("data/") || !matches!(file.mode, 0o100644 | 0o100755)
            || previous.is_some_and(|p| p >= file.path.as_str())
            || !paths.insert(file.path.to_lowercase()) {
            return Err(ArchiveError::Format);
        }
        previous = Some(&file.path);
        for parent in Path::new(&file.path).ancestors().skip(1) {
            if parent.as_os_str().is_empty() { break; }
            if !directories.contains(parent.to_str().ok_or(ArchiveError::InvalidPath)?) {
                return Err(ArchiveError::Format);
            }
        }
        decode_hex::<32>(&file.sha256)?;
        decode_hex::<64>(&file.sha512)?;
        total = total.checked_add(file.bytes).ok_or(ArchiveError::TooLarge)?;
        if total > MAX_ARTIFACT_BYTES { return Err(ArchiveError::TooLarge); }
    }
    if total != manifest.total_bytes { return Err(ArchiveError::Integrity); }
    Ok(manifest)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    issuer: String,
    audience: String,
    tenant: String,
    scope_id: String,
    policy_epoch: u64,
    trust_epoch: u64,
    key_epoch: u64,
}

fn scope(authority: &AuthorityLease) -> Scope {
    let value = authority.scope();
    let epochs = authority.epochs();
    Scope {
        issuer: value.issuer.clone(), audience: value.audience.clone(),
        tenant: value.tenant.clone(), scope_id: value.scope_id.clone(),
        policy_epoch: epochs.policy, trust_epoch: epochs.trust, key_epoch: epochs.key,
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Content {
    id: String,
    origin: Scope,
    manifest: Digests,
    manifest_path: String,
    manifest_bytes: u64,
    members: u64,
    plaintext_bytes: u64,
    source_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema: String,
    version: u32,
    suite: String,
    operation_id: String,
    plan_sha512: String,
    current_scope: Scope,
    content: Content,
    predecessor: Option<Digests>,
    recipients: Vec<WrappedKey>,
}

fn wrapping_context(header: &Header) -> Result<Vec<u8>, ArchiveError> {
    let content = json_bytes(&header.content, 2048)?;
    let content_hash = Sha512::digest(content);
    let previous = header.predecessor.as_ref().map(|value| value.sha512.as_bytes()).unwrap_or(b"");
    canonical_context(ARCHIVE_SUITE, &[
        b"archive-envelope", header.operation_id.as_bytes(), header.plan_sha512.as_bytes(),
        header.current_scope.issuer.as_bytes(), header.current_scope.audience.as_bytes(),
        header.current_scope.tenant.as_bytes(), header.current_scope.scope_id.as_bytes(),
        &header.current_scope.policy_epoch.to_be_bytes(), &header.current_scope.trust_epoch.to_be_bytes(),
        &header.current_scope.key_epoch.to_be_bytes(), &content_hash, previous,
    ]).map_err(|_| ArchiveError::Format)
}

fn content_hash(content: &Content) -> Result<[u8; 64], ArchiveError> {
    let bytes = json_bytes(content, 2048)?;
    let mut result = [0; 64];
    result.copy_from_slice(&Sha512::digest(bytes));
    Ok(result)
}

fn validate_header(header: &Header) -> Result<(), ArchiveError> {
    if header.schema != FORMAT || header.version != 1 || header.suite != ARCHIVE_SUITE
        || header.content.manifest_path != "custody-manifest.json"
        || header.content.manifest_bytes == 0 || header.content.manifest_bytes > MAX_MANIFEST_BYTES
        || header.content.members > MAX_ARTIFACTS as u64
        || header.content.plaintext_bytes > MAX_ARTIFACT_BYTES
        || header.recipients.len() != 2
        || header.recipients[0].role != "primary" || header.recipients[1].role != "recovery"
        || header.recipients[0].key_id == header.recipients[1].key_id
        || header.current_scope.policy_epoch == 0 || header.current_scope.trust_epoch == 0
        || header.current_scope.key_epoch == 0
    {
        return Err(ArchiveError::Format);
    }
    for bound in [&header.current_scope, &header.content.origin] {
        if bound.policy_epoch == 0 || bound.trust_epoch == 0 || bound.key_epoch == 0
            || [&bound.issuer, &bound.audience, &bound.tenant, &bound.scope_id].iter()
                .any(|value| value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)) {
            return Err(ArchiveError::Format);
        }
    }
    if header.content.origin.issuer != header.current_scope.issuer
        || header.content.origin.audience != header.current_scope.audience
        || header.content.origin.tenant != header.current_scope.tenant
        || header.content.origin.scope_id != header.current_scope.scope_id {
        return Err(ArchiveError::Authority);
    }
    decode_hex::<64>(&header.content.source_id)?;
    decode_hex::<32>(&header.operation_id)?;
    decode_hex::<64>(&header.plan_sha512)?;
    decode_hex::<32>(&header.content.id)?;
    archive_member_path(&header.content.manifest_path)?;
    decode_hex::<32>(&header.content.manifest.sha256)?;
    decode_hex::<64>(&header.content.manifest.sha512)?;
    if let Some(previous) = &header.predecessor {
        decode_hex::<32>(&previous.sha256)?;
        decode_hex::<64>(&previous.sha512)?;
    }
    for recipient in &header.recipients {
        decode_hex::<64>(&recipient.key_id)?;
        if recipient.encapsulation.len() != 1120 || recipient.encrypted_dek.len() != 48 {
            return Err(ArchiveError::Format);
        }
    }
    wrapping_context(header)?;
    Ok(())
}

fn load_header(directory: &Dir) -> Result<(Header, Vec<u8>), ArchiveError> {
    let bytes = storage::read_small(directory, "header.json", MAX_HEADER)?;
    let header: Header = serde_json::from_slice(&bytes).map_err(|_| ArchiveError::Format)?;
    validate_header(&header)?;
    if json_bytes(&header, MAX_HEADER)? != bytes { return Err(ArchiveError::Format); }
    Ok((header, bytes))
}

fn verify_policy(authority: &AuthorityLease, policy: &ArchivePolicy) -> Result<(), ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    for excluded in authority.excluded_private_roots().map_err(|_| ArchiveError::Authority)? {
        for root in [&policy.source_root, &policy.archive_root, &policy.restore_root] {
            if storage::paths_overlap(root, excluded)? { return Err(ArchiveError::Authority); }
        }
    }
    if policy.primary.key_id == policy.recovery.key_id
        || policy.primary.seed_role == policy.recovery.seed_role
        || policy.primary.encapsulation_key == policy.recovery.encapsulation_key
        || !policy.source_root.is_absolute() || !policy.archive_root.is_absolute()
        || !policy.restore_root.is_absolute()
        || storage::paths_overlap(&policy.archive_root, &policy.restore_root)?
        || storage::paths_overlap(&policy.source_root, &policy.archive_root)?
        || storage::paths_overlap(&policy.source_root, &policy.restore_root)? {
        return Err(ArchiveError::Authority);
    }
    let primary = authority.resource(&policy.primary.seed_role).map_err(|_| ArchiveError::Authority)?;
    let recovery = authority.resource(&policy.recovery.seed_role).map_err(|_| ArchiveError::Authority)?;
    let primary_parent = primary.path.parent().ok_or(ArchiveError::InvalidPath)?;
    let recovery_parent = recovery.path.parent().ok_or(ArchiveError::InvalidPath)?;
    if storage::paths_overlap(primary_parent, recovery_parent)? {
        return Err(ArchiveError::Authority);
    }
    for recipient in std::iter::once(&policy.primary).chain(std::iter::once(&policy.recovery))
        .chain(policy.retained_recipients.iter().map(|row| &row.recipient)) {
        if recipient.encapsulation_key.len() != 1216
            || digests(&recipient.encapsulation_key).sha512 != recipient.key_id {
            return Err(ArchiveError::Authority);
        }
        let selection = authority.resource(&recipient.seed_role).map_err(|_| ArchiveError::Authority)?;
        for root in [&policy.source_root, &policy.archive_root, &policy.restore_root] {
            if storage::file_inside(&selection.path, root)? { return Err(ArchiveError::Authority); }
        }
    }
    let plan = authority.resource("archive-plan").map_err(|_| ArchiveError::Authority)?;
    for root in [&policy.source_root, &policy.archive_root, &policy.restore_root] {
        if storage::file_inside(&plan.path, root)? { return Err(ArchiveError::Authority); }
    }
    Ok(())
}

fn open_dek(
    authority: &AuthorityLease, header: &Header, recovery: bool, retained: bool,
    summary_sha512: &str,
) -> Result<Zeroizing<[u8; 32]>, ArchiveError> {
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    verify_policy(authority, policy)?;
    let wrapped = if recovery { &header.recipients[1] } else { &header.recipients[0] };
    let recipient = if retained {
        decode_hex::<64>(summary_sha512)?;
        authority.archive_recipient(
            &wrapped.key_id, &wrapped.role, true, &header.content.manifest.sha512, summary_sha512,
        ).map_err(|_| ArchiveError::Authority)?
    } else {
        let selected = if recovery { &policy.recovery } else { &policy.primary };
        if selected.key_id != wrapped.key_id { return Err(ArchiveError::Authority); }
        selected
    };
    unwrap_key(authority, recipient, wrapped, &wrapping_context(header)?)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    version: u32,
    operation_id: String,
    archive: String,
    command: String,
    restore: Option<String>,
    migration: Option<String>,
    input_archive: Option<String>,
    recovery: bool,
    retained: bool,
    max_records: u32,
}

fn read_plan(
    path: &Path, authority: &AuthorityLease,
) -> Result<(Plan, Digests), ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    let pin = authority.resource("archive-plan").map_err(|_| ArchiveError::Authority)?;
    if path != pin.path { return Err(ArchiveError::Authority); }
    let bytes = authority.read_resource("archive-plan").map_err(|_| ArchiveError::Authority)?;
    if bytes.len() > MAX_PLAN { return Err(ArchiveError::TooLarge); }
    let hashes = digests(&bytes);
    if hashes.sha256 != pin.sha256 || hashes.sha512 != pin.sha512 {
        return Err(ArchiveError::Authority);
    }
    let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| ArchiveError::InvalidPlan)?;
    if json_bytes(&plan, MAX_PLAN)? != bytes
        || plan.schema != "ki.voynich.archive-plan.v1" || plan.version != 1
        || plan.max_records == 0 || plan.max_records > 4096
    {
        return Err(ArchiveError::InvalidPlan);
    }
    decode_hex::<32>(&plan.operation_id)?;
    archive_member_path(&plan.archive)?;
    if plan.archive.split('/').any(|part| part.starts_with(".ki-")) {
        return Err(ArchiveError::InvalidPlan);
    }
    if let Some(destination) = &plan.restore {
        archive_member_path(destination)?;
        if destination.split('/').any(|part| part.starts_with(".ki-")) {
            return Err(ArchiveError::InvalidPlan);
        }
    }
    if let Some(input) = &plan.input_archive { archive_member_path(input)?; }
    Ok((plan, hashes))
}

/// Public outcome only. An incomplete batch never publishes a checkpoint or
/// claims restoration, signing, or mathematical acceptance.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveOutcome {
    pub schema: &'static str,
    pub version: u32,
    pub command: String,
    pub state: &'static str,
    pub archive_sha256: Option<String>,
    pub archive_sha512: Option<String>,
    pub manifest_sha256: String,
    pub manifest_sha512: String,
    pub completed_members: u64,
    pub total_members: u64,
    pub restored_directory: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    schema: String,
    version: u32,
    suite: String,
    content_id: String,
    operation_id: String,
    header: Digests,
    records: Digests,
    record_bytes: u64,
    manifest_sha256: String,
    manifest_sha512: String,
    source_id: String,
    members: u64,
    plaintext_bytes: u64,
}

fn identity(summary: &Summary) -> Result<Digests, ArchiveError> {
    Ok(digests(&json_bytes(summary, 8192)?))
}

fn outcome(
    command: &str, state: &'static str, content: &Content,
    complete: u64, summary: Option<&Summary>,
) -> Result<ArchiveOutcome, ArchiveError> {
    let hashes = summary.map(identity).transpose()?;
    Ok(ArchiveOutcome {
        schema: "ki.voynich.archive-result.v1", version: 1, command: command.into(), state,
        archive_sha256: hashes.as_ref().map(|value| value.sha256.clone()),
        archive_sha512: hashes.map(|value| value.sha512),
        manifest_sha256: content.manifest.sha256.clone(),
        manifest_sha512: content.manifest.sha512.clone(),
        completed_members: complete, total_members: content.members,
        restored_directory: None,
    })
}

#[derive(Clone, Copy)]
struct RecordPlan {
    kind: u8,
    sequence: u64,
    member: u32,
    offset: u64,
    length: u32,
}

impl RecordPlan {
    fn header(self, salt: &[u8; 32]) -> [u8; RECORD_HEADER] {
        let mut bytes = [0; RECORD_HEADER];
        bytes[0] = self.kind;
        bytes[1..9].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[9..13].copy_from_slice(&self.member.to_be_bytes());
        bytes[13..21].copy_from_slice(&self.offset.to_be_bytes());
        bytes[21..25].copy_from_slice(&self.length.to_be_bytes());
        bytes[25..].copy_from_slice(salt);
        bytes
    }

    fn matches(self, bytes: &[u8; RECORD_HEADER]) -> bool {
        let expected = self.header(&[0; 32]);
        expected[..25] == bytes[..25]
    }
}

enum RecordRead {
    End,
    Partial,
    Data(Zeroizing<Vec<u8>>),
}

fn read_count(file: &mut File, bytes: &mut [u8]) -> Result<usize, ArchiveError> {
    let mut count = 0;
    while count < bytes.len() {
        let next = file.read(&mut bytes[count..])?;
        if next == 0 { break; }
        count += next;
    }
    Ok(count)
}

fn record_key(
    dek: &[u8; 32], binding: &[u8; 64], header: &[u8; RECORD_HEADER],
) -> Result<Zeroizing<[u8; 32]>, ArchiveError> {
    derived_key(dek, binding, b"one-use-record-key", &[binding, header])
}

fn read_record(
    file: &mut File, plan: RecordPlan, dek: &[u8; 32], binding: &[u8; 64],
) -> Result<RecordRead, ArchiveError> {
    let mut header = [0; RECORD_HEADER];
    let count = read_count(file, &mut header)?;
    if count == 0 { return Ok(RecordRead::End); }
    if count < RECORD_HEADER { return Ok(RecordRead::Partial); }
    if !plan.matches(&header) || plan.length as usize > ARCHIVE_CHUNK_BYTES {
        return Err(ArchiveError::Format);
    }
    let mut bytes = Zeroizing::new(vec![0; plan.length as usize]);
    if read_count(file, &mut bytes)? != bytes.len() { return Ok(RecordRead::Partial); }
    let mut tag = [0; 16];
    if read_count(file, &mut tag)? != tag.len() { return Ok(RecordRead::Partial); }
    let key = record_key(dek, binding, &header)?;
    let aad = canonical_context(ARCHIVE_SUITE, &[b"archive-record", binding, &header])
        .map_err(|_| ArchiveError::Format)?;
    decrypt_bytes(&key, &aad, &mut bytes, &tag)?;
    Ok(RecordRead::Data(bytes))
}

fn required_record(
    file: &mut File, plan: RecordPlan, dek: &[u8; 32], binding: &[u8; 64],
) -> Result<Zeroizing<Vec<u8>>, ArchiveError> {
    match read_record(file, plan, dek, binding)? {
        RecordRead::Data(bytes) => Ok(bytes),
        RecordRead::End | RecordRead::Partial => Err(ArchiveError::Integrity),
    }
}

fn ensure_record(
    file: &mut File, plan: RecordPlan, plaintext: &[u8], dek: &[u8; 32],
    binding: &[u8; 64], budget: &mut u32, authority: &AuthorityLease,
) -> Result<bool, ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    if plaintext.len() != plan.length as usize { return Err(ArchiveError::Format); }
    let position = file.stream_position()?;
    match read_record(file, plan, dek, binding)? {
        RecordRead::Data(bytes) => {
            if bytes.as_slice() != plaintext { return Err(ArchiveError::Integrity); }
            return Ok(true);
        }
        RecordRead::End | RecordRead::Partial => {
            if *budget == 0 { return Ok(false); }
        }
    }
    // An uncertain tail is never encrypted again under its former record key.
    // A fresh 256-bit salt changes the HKDF key even at the same stream index.
    let salt = random::<32>()?;
    let header = plan.header(&salt);
    let key = record_key(dek, binding, &header)?;
    let aad = canonical_context(ARCHIVE_SUITE, &[b"archive-record", binding, &header])
        .map_err(|_| ArchiveError::Format)?;
    let mut encrypted = Zeroizing::new(plaintext.to_vec());
    let tag = encrypt_bytes(&key, &aad, &mut encrypted)?;
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    file.set_len(position)?;
    file.seek(SeekFrom::Start(position))?;
    file.write_all(&header)?;
    file.write_all(&encrypted)?;
    file.write_all(&tag)?;
    file.sync_data()?;
    *budget -= 1;
    Ok(true)
}

fn footer(content: &Content, sequence: u64) -> Result<Vec<u8>, ArchiveError> {
    let mut bytes = Vec::with_capacity(120);
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&content.members.to_be_bytes());
    bytes.extend_from_slice(&content.plaintext_bytes.to_be_bytes());
    bytes.extend_from_slice(&decode_hex::<32>(&content.manifest.sha256)?);
    bytes.extend_from_slice(&decode_hex::<64>(&content.manifest.sha512)?);
    Ok(bytes)
}

fn remaining_chunk(bytes: u64, offset: u64) -> u32 {
    std::cmp::min(bytes.saturating_sub(offset), ARCHIVE_CHUNK_BYTES as u64) as u32
}

fn file_digests(file: &mut File, maximum: u64) -> Result<(Digests, u64), ArchiveError> {
    file.seek(SeekFrom::Start(0))?;
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut count = 0u64;
    let mut buffer = Zeroizing::new(vec![0; ARCHIVE_CHUNK_BYTES]);
    loop {
        let length = file.read(&mut buffer)?;
        if length == 0 { break; }
        count = count.checked_add(length as u64).ok_or(ArchiveError::TooLarge)?;
        if count > maximum { return Err(ArchiveError::TooLarge); }
        sha256.update(&buffer[..length]);
        sha512.update(&buffer[..length]);
    }
    Ok((Digests { sha256: hexadecimal(&sha256.finalize()), sha512: hexadecimal(&sha512.finalize()) }, count))
}

fn make_summary(directory: &Dir, header: &Header, header_bytes: &[u8]) -> Result<Summary, ArchiveError> {
    if storage::read_small(directory, "header.json", MAX_HEADER)? != header_bytes {
        return Err(ArchiveError::Integrity);
    }
    let mut stream = storage::open(directory, "records.bin", false, false)?;
    let maximum = MAX_ARTIFACT_BYTES + MAX_MANIFEST_BYTES + 256
        + (MAX_ARTIFACT_BYTES / ARCHIVE_CHUNK_BYTES as u64
            + MAX_MANIFEST_BYTES / ARCHIVE_CHUNK_BYTES as u64 + MAX_ARTIFACTS as u64 + 3)
            * RECORD_OVERHEAD as u64;
    let (records, record_bytes) = file_digests(&mut stream, maximum)?;
    Ok(Summary {
        schema: "ki.voynich.archive-checkpoint.v1".into(), version: 1, suite: ARCHIVE_SUITE.into(),
        content_id: header.content.id.clone(), operation_id: header.operation_id.clone(),
        header: digests(header_bytes), records, record_bytes,
        manifest_sha256: header.content.manifest.sha256.clone(),
        manifest_sha512: header.content.manifest.sha512.clone(), source_id: header.content.source_id.clone(),
        members: header.content.members,
        plaintext_bytes: header.content.plaintext_bytes,
    })
}


fn verify_manifest(
    bytes: &[u8], content: &Content,
) -> Result<TreeManifest, ArchiveError> {
    if bytes.len() as u64 != content.manifest_bytes || digests(bytes) != content.manifest {
        return Err(ArchiveError::Integrity);
    }
    let manifest = validate_archived_manifest(bytes).map_err(|_| ArchiveError::Format)?;
    if manifest.members().len() as u64 != content.members
        || manifest.source_id != content.source_id
    {
        return Err(ArchiveError::Integrity);
    }
    let mut total = 0u64;
    let mut paths = std::collections::BTreeSet::new();
    for member in manifest.members() {
        archive_member_path(&member.path)?;
        if member.path == content.manifest_path
            || !matches!(member.mode, 0o100644 | 0o100755)
            || !paths.insert(member.path.to_lowercase())
        {
            return Err(ArchiveError::Format);
        }
        for parent in Path::new(&member.path).ancestors().skip(1) {
            if parent.as_os_str().is_empty() { break; }
            let value = parent.to_str().ok_or(ArchiveError::InvalidPath)?;
            if paths.contains(&value.to_lowercase()) { return Err(ArchiveError::InvalidPath); }
        }
        decode_hex::<32>(&member.sha256)?;
        decode_hex::<64>(&member.sha512)?;
        total = total.checked_add(member.bytes).ok_or(ArchiveError::TooLarge)?;
        if total > MAX_ARTIFACT_BYTES { return Err(ArchiveError::TooLarge); }
    }
    if total != content.plaintext_bytes { return Err(ArchiveError::Integrity); }
    Ok(manifest)
}

// These exact schemas are local key custody records, never research data.
// Unknown fields are skipped by serde without decoding or retaining the key.
fn reject_local_custody_record(bytes: &[u8]) -> Result<(), ArchiveError> {
    if bytes.len() > 4096 || bytes.first() != Some(&b'{') { return Ok(()); }
    #[derive(Deserialize)]
    struct Record<'a> {
        #[serde(borrow)]
        schema: Option<&'a str>,
    }
    if let Ok(record) = serde_json::from_slice::<Record<'_>>(bytes) {
        if matches!(record.schema, Some("ki.voynich.local-master.v1" | "ki.voynich.local-key-backup.v1")) {
            return Err(ArchiveError::Authority);
        }
    }
    Ok(())
}

struct Decoded {
    bytes: Zeroizing<Vec<u8>>,
    manifest: TreeManifest,
    canonical_path: String,
}

fn decode_complete(
    directory: &Dir, header: &Header, dek: &[u8; 32], authority: &AuthorityLease,
) -> Result<Decoded, ArchiveError> {
    let mut file = storage::open(directory, "records.bin", false, false)?;
    let binding = content_hash(&header.content)?;
    let mut sequence = 0;
    let mut offset = 0;
    let mut bytes = Zeroizing::new(Vec::with_capacity(header.content.manifest_bytes as usize));
    while offset < header.content.manifest_bytes {
        authority.check_current().map_err(|_| ArchiveError::Authority)?;
        let length = remaining_chunk(header.content.manifest_bytes, offset);
        let plaintext = required_record(&mut file, RecordPlan {
            kind: 0, sequence, member: u32::MAX, offset, length,
        }, dek, &binding)?;
        bytes.extend_from_slice(&plaintext);
        sequence += 1;
        offset += u64::from(length);
    }
    let manifest = verify_manifest(&bytes, &header.content)?;
    for (index, member) in manifest.members().iter().enumerate() {
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        let mut offset = 0;
        loop {
            authority.check_current().map_err(|_| ArchiveError::Authority)?;
            let length = remaining_chunk(member.bytes, offset);
            let plaintext = required_record(&mut file, RecordPlan {
                kind: 1, sequence, member: index as u32, offset, length,
            }, dek, &binding)?;
            if offset == 0 && u64::from(length) == member.bytes {
                reject_local_custody_record(&plaintext)?;
            }
            sha256.update(plaintext.as_slice());
            sha512.update(plaintext.as_slice());
            sequence += 1;
            offset += u64::from(length);
            if offset == member.bytes { break; }
        }
        if hexadecimal(&sha256.finalize()) != member.sha256
            || hexadecimal(&sha512.finalize()) != member.sha512
        {
            return Err(ArchiveError::Integrity);
        }
    }
    let expected = footer(&header.content, sequence)?;
    let terminal = required_record(&mut file, RecordPlan {
        kind: 2, sequence, member: u32::MAX, offset: 0, length: expected.len() as u32,
    }, dek, &binding)?;
    if terminal.as_slice() != expected.as_slice() { return Err(ArchiveError::Integrity); }
    let mut extra = [0; 1];
    if file.read(&mut extra)? != 0 { return Err(ArchiveError::Integrity); }
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok(Decoded { bytes, manifest, canonical_path: header.content.manifest_path.clone() })
}

struct OpenedArchive {
    directory: Dir,
    header: Header,
    dek: Zeroizing<[u8; 32]>,
    decoded: Decoded,
    summary: Summary,
    summary_bytes: Vec<u8>,
    checkpoint: Vec<u8>,
}

fn load_archive(
    root: &Dir, selection: &str, recovery: bool, retained: bool, authority: &AuthorityLease,
) -> Result<OpenedArchive, ArchiveError> {
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    let directory = storage::directory(root, selection, false)?;
    bundle_inventory(&directory, false, authority)?;
    let (header, encoded_header) = load_header(&directory)?;
    if !retained && header.current_scope != scope(authority) {
        return Err(ArchiveError::Authority);
    }
    let current = scope(authority);
    if header.current_scope.issuer != current.issuer
        || header.current_scope.audience != current.audience
        || header.current_scope.tenant != current.tenant
        || header.current_scope.scope_id != current.scope_id
    {
        return Err(ArchiveError::Authority);
    }
    let summary = make_summary(&directory, &header, &encoded_header)?;
    let summary_bytes = json_bytes(&summary, 8192)?;
    if storage::read_small(&directory, "summary.json", 8192)? != summary_bytes {
        return Err(ArchiveError::Integrity);
    }
    let checkpoint = storage::read_small(&directory, "checkpoint.json", MAX_CHECKPOINT)?;
    authority.verify_archive_checkpoint(
        &header.content.manifest.sha512, &summary_bytes, &checkpoint, retained,
    ).map_err(|_| ArchiveError::Authority)?;
    let dek = open_dek(authority, &header, recovery, retained, &digests(&summary_bytes).sha512)?;
    let decoded = decode_complete(&directory, &header, &dek, authority)?;
    // Reconstruct ciphertext identity after decryption so a concurrently changed
    // artifact cannot borrow an earlier successful checkpoint verification.
    if make_summary(&directory, &header, &encoded_header)? != summary {
        return Err(ArchiveError::Integrity);
    }
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok(OpenedArchive { directory, header, dek, decoded, summary, summary_bytes, checkpoint })
}

fn content_for(run: &RetainedTree, authority: &AuthorityLease, manifest_path: &str) -> Result<Content, ArchiveError> {
    archive_member_path(manifest_path)?;
    run.check_current().map_err(|_| ArchiveError::Authority)?;
    let retained = run.retained();
    let mut total = 0u64;
    for member in retained.members() {
        total = total.checked_add(member.record().bytes).ok_or(ArchiveError::TooLarge)?;
    }
    if total > MAX_ARTIFACT_BYTES { return Err(ArchiveError::TooLarge); }
    let content = Content {
        id: hexadecimal(random::<32>()?.as_ref()), origin: scope(authority),
        manifest: Digests { sha256: retained.sha256().into(), sha512: retained.sha512().into() },
        manifest_path: manifest_path.to_owned(),
        manifest_bytes: retained.canonical_bytes().len() as u64,
        members: retained.members().len() as u64, plaintext_bytes: total,
        source_id: retained.manifest().source_id.clone(),
    };
    verify_manifest(retained.canonical_bytes(), &content)?;
    Ok(content)
}

fn new_header(
    plan: &Plan, plan_hashes: &Digests, content: Content, predecessor: Option<Digests>,
    dek: &[u8; 32], authority: &AuthorityLease,
) -> Result<Header, ArchiveError> {
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    verify_policy(authority, policy)?;
    let mut header = Header {
        schema: FORMAT.into(), version: 1, suite: ARCHIVE_SUITE.into(),
        operation_id: plan.operation_id.clone(), plan_sha512: plan_hashes.sha512.clone(),
        current_scope: scope(authority), content, predecessor, recipients: Vec::with_capacity(2),
    };
    let context = wrapping_context(&header)?;
    header.recipients.push(wrap_key(&policy.primary, "primary", &context, dek)?);
    header.recipients.push(wrap_key(&policy.recovery, "recovery", &context, dek)?);
    validate_header(&header)?;
    Ok(header)
}

fn work_directory(
    root: &ProtectedDirectory, kind: &str, plan: &Plan, hashes: &Digests, authority: &AuthorityLease,
) -> Result<ProtectedDirectory, ArchiveError> {
    root.check_current().map_err(|_| ArchiveError::Authority)?;
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    let name = format!(".ki-{kind}-{}", plan.operation_id);
    let work = storage::directory(root.dir(), &name, true)?;
    let binding = canonical_context(ARCHIVE_SUITE, &[
        b"operation-work-directory", kind.as_bytes(), plan.operation_id.as_bytes(),
        hashes.sha256.as_bytes(), hashes.sha512.as_bytes(),
    ]).map_err(|_| ArchiveError::InvalidPlan)?;
    storage::recover_publications(&work, authority)?;
    storage::publish_exact(&work, "owner.bin", &binding)?;
    if storage::exists(&work, "payload")? {
        let payload = storage::directory(&work, "payload", false)?;
        storage::recover_publications(&payload, authority)?;
    }
    crate::native::protected_directory(&root.path().join(name), true)
        .map_err(|_| ArchiveError::Authority)
}

fn selected_manifest_path(_plan: &Plan) -> Result<String, ArchiveError> {
    Ok("custody-manifest.json".to_owned())
}

fn prepare_seal(
    work: &Dir, plan: &Plan, hashes: &Digests, run: &RetainedTree, authority: &AuthorityLease,
) -> Result<(Dir, Header, Zeroizing<[u8; 32]>), ArchiveError> {
    let directory = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::directory(work, "payload", true)?
    };
    if storage::exists(&directory, "header.json")? {
        let (header, _) = load_header(&directory)?;
        if header.operation_id != plan.operation_id || header.plan_sha512 != hashes.sha512
            || header.current_scope != scope(authority) || header.predecessor.is_some()
            || header.content.manifest.sha256 != run.retained().sha256()
            || header.content.manifest.sha512 != run.retained().sha512()
            || header.content.manifest_path != selected_manifest_path(plan)?
        {
            return Err(ArchiveError::Authority);
        }
        verify_manifest(run.retained().canonical_bytes(), &header.content)?;
        let dek = open_dek(authority, &header, false, false, "")?;
        return Ok((directory, header, dek));
    }
    if storage::exists(&directory, "records.bin")? {
        return Err(ArchiveError::Integrity);
    }
    let dek = random::<32>()?;
    let header = new_header(plan, hashes,
        content_for(run, authority, &selected_manifest_path(plan)?)?, None, &dek, authority)?;
    let bytes = json_bytes(&header, MAX_HEADER)?;
    {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::publish_new(&directory, "header.json", &bytes)?;
    }
    // Confirm the actual protected primary key can recover this envelope.
    // Recovery custody remains independently protected and is never read here.
    if open_dek(authority, &header, false, false, "")?.as_slice() != dek.as_slice() {
        return Err(ArchiveError::Integrity);
    }
    Ok((directory, header, dek))
}

fn write_live(
    directory: &Dir, header: &Header, dek: &[u8; 32], run: &mut RetainedTree,
    budget: &mut u32, authority: &AuthorityLease,
) -> Result<(bool, u64), ArchiveError> {
    let mut stream = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::open_or_create(directory, "records.bin")?
    };
    stream.seek(SeekFrom::Start(0))?;
    let binding = content_hash(&header.content)?;
    let mut sequence = 0;
    let canonical = Zeroizing::new(run.retained().canonical_bytes().to_vec());
    let mut offset = 0;
    while offset < header.content.manifest_bytes {
        let length = remaining_chunk(header.content.manifest_bytes, offset);
        if !ensure_record(&mut stream, RecordPlan {
            kind: 0, sequence, member: u32::MAX, offset, length,
        }, &canonical[offset as usize..offset as usize + length as usize], dek, &binding, budget, authority)? {
            return Ok((false, 0));
        }
        sequence += 1;
        offset += u64::from(length);
    }
    let mut completed = 0;
    for (index, member) in run.retained_mut().members_mut().iter_mut().enumerate() {
        let record = member.record().clone();
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        let mut offset = 0;
        loop {
            let length = remaining_chunk(record.bytes, offset);
            let mut plaintext = Zeroizing::new(vec![0; length as usize]);
            if member.read_chunk(offset, &mut plaintext).map_err(|_| ArchiveError::Integrity)?
                != length as usize
            {
                return Err(ArchiveError::Integrity);
            }
            if !ensure_record(&mut stream, RecordPlan {
                kind: 1, sequence, member: index as u32, offset, length,
            }, &plaintext, dek, &binding, budget, authority)? {
                return Ok((false, completed));
            }
            sha256.update(plaintext.as_slice());
            sha512.update(plaintext.as_slice());
            sequence += 1;
            offset += u64::from(length);
            if offset == record.bytes { break; }
        }
        if hexadecimal(&sha256.finalize()) != record.sha256
            || hexadecimal(&sha512.finalize()) != record.sha512
        {
            return Err(ArchiveError::Integrity);
        }
        member.check_current().map_err(|_| ArchiveError::Integrity)?;
        completed += 1;
    }
    let terminal = footer(&header.content, sequence)?;
    if !ensure_record(&mut stream, RecordPlan {
        kind: 2, sequence, member: u32::MAX, offset: 0, length: terminal.len() as u32,
    }, &terminal, dek, &binding, budget, authority)? {
        return Ok((false, completed));
    }
    let mut extra = [0; 1];
    if stream.read(&mut extra)? != 0 { return Err(ArchiveError::Integrity); }
    stream.sync_all()?;
    run.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok((true, completed))
}


fn commit_checkpoint(
    directory: &Dir, summary: &[u8], checkpoint: &[u8], authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    if checkpoint.len() > MAX_CHECKPOINT { return Err(ArchiveError::TooLarge); }
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::publish_exact(directory, "summary.json", summary)?;
    storage::publish_exact(directory, "checkpoint.json", checkpoint)?;
    storage::sync_dir(directory)
}

fn publish_archive(
    work: &ProtectedDirectory, root: &ProtectedDirectory, selection: &str, authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::publish_directory(work, "payload", root, selection)
}

fn completed_target(
    root: &Dir, plan: &Plan, hashes: &Digests, authority: &AuthorityLease,
) -> Result<Option<OpenedArchive>, ArchiveError> {
    if !storage::exists(root, &plan.archive)? { return Ok(None); }
    let opened = load_archive(root, &plan.archive, false, false, authority)?;
    if opened.header.operation_id != plan.operation_id
        || opened.header.plan_sha512 != hashes.sha512
    {
        return Err(ArchiveError::Exists);
    }
    Ok(Some(opened))
}

fn seal(
    command: &str, repository: &Path, plan: &Plan, hashes: &Digests,
    archive_root: &ProtectedDirectory, authority: &AuthorityLease,
) -> Result<ArchiveOutcome, ArchiveError> {
    if plan.recovery || plan.retained || plan.input_archive.is_some() || plan.restore.is_some() {
        return Err(ArchiveError::InvalidPlan);
    }
    if let Some(complete) = completed_target(archive_root.dir(), plan, hashes, authority)? {
        return outcome(command, if command == "migrate" { "MIGRATED" } else { "SEALED" },
            &complete.header.content, complete.header.content.members, Some(&complete.summary));
    }
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    if !policy.source_root.is_absolute() { return Err(ArchiveError::InvalidPlan); }
    for protected in [&policy.archive_root, &policy.restore_root] {
        if storage::paths_overlap(protected, &policy.source_root)?
            || storage::paths_overlap(protected, repository)? {
            return Err(ArchiveError::Authority);
        }
    }
    let source_path = policy.source_root.to_str().ok_or(ArchiveError::InvalidPath)?;
    let source_id = digests(source_path.as_bytes()).sha512;
    let mut verified = storage::capture(&policy.source_root, &source_id, authority)?;
    let work = work_directory(archive_root, "seal", plan, hashes, authority)?;
    let (directory, header, dek) = prepare_seal(work.dir(), plan, hashes, &verified, authority)?;
    if storage::exists(&directory, "checkpoint.json")? {
        bundle_inventory(&directory, true, authority)?;
        let completed = load_archive(work.dir(), "payload", false, false, authority)?;
        verified.check_current()?;
        publish_archive(&work, archive_root, &plan.archive, authority)?;
        return outcome(command, if command == "migrate" { "MIGRATED" } else { "SEALED" },
            &header.content, header.content.members, Some(&completed.summary));
    }
    if !storage::exists(&directory, "summary.json")? {
        let mut budget = plan.max_records;
        let (complete, members) = write_live(
            &directory, &header, &dek, &mut verified, &mut budget, authority,
        )?;
        if !complete { return outcome(command, "SEAL_RESUMABLE", &header.content, members, None); }
    }
    let decoded = decode_complete(&directory, &header, &dek, authority)?;
    if decoded.bytes.as_slice() != verified.canonical_bytes() {
        return Err(ArchiveError::Integrity);
    }
    let header_bytes = json_bytes(&header, MAX_HEADER)?;
    let summary = make_summary(&directory, &header, &header_bytes)?;
    let summary_bytes = json_bytes(&summary, 8192)?;
    if storage::exists(&directory, "summary.json")?
        && storage::read_small(&directory, "summary.json", 8192)? != summary_bytes {
        return Err(ArchiveError::Integrity);
    }
    verified.check_current()?;
    let checkpoint = authority.sign_archive_checkpoint(&header.content.manifest.sha512, &summary_bytes)
        .map_err(|_| ArchiveError::Authority)?;
    verified.check_current()?;
    authority.verify_archive_checkpoint(&header.content.manifest.sha512, &summary_bytes, &checkpoint, false)
        .map_err(|_| ArchiveError::Authority)?;
    if make_summary(&directory, &header, &header_bytes)? != summary {
        return Err(ArchiveError::Integrity);
    }
    commit_checkpoint(&directory, &summary_bytes, &checkpoint, authority)?;
    bundle_inventory(&directory, true, authority)?;
    publish_archive(&work, archive_root, &plan.archive, authority)?;
    outcome(command, if command == "migrate" { "MIGRATED" } else { "SEALED" },
        &header.content, header.content.members, Some(&summary))
}

fn state_binding(
    work: &Dir, name: &str, payload: &[u8], archive: &OpenedArchive, authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    let binding = content_hash(&archive.header.content)?;
    if storage::exists(work, name)? {
        let encoded = storage::read_small(work, name, 8192)?;
        if encoded.len() != payload.len() + 48 || &encoded[48..] != payload {
            return Err(ArchiveError::Integrity);
        }
        let key = derived_key(&*archive.dek, &binding, b"immutable-resume-state",
            &[name.as_bytes(), &encoded[..32], payload])?;
        let mut tag = [0; 16];
        tag.copy_from_slice(&encoded[32..48]);
        decrypt_bytes(&key, payload, &mut [], &tag)?;
        return Ok(());
    }
    let salt = random::<32>()?;
    let key = derived_key(&*archive.dek, &binding, b"immutable-resume-state",
        &[name.as_bytes(), salt.as_ref(), payload])?;
    let tag = encrypt_bytes(&key, payload, &mut [])?;
    let mut encoded = Vec::with_capacity(payload.len() + 48);
    encoded.extend_from_slice(salt.as_ref());
    encoded.extend_from_slice(&tag);
    encoded.extend_from_slice(payload);
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::publish_new(work, name, &encoded)
}

fn restored_inventory(
    directory: &Dir,
) -> Result<(std::collections::BTreeSet<String>, std::collections::BTreeSet<String>), ArchiveError> {
    storage::inventory(directory)
}

fn verify_restored(
    directory: &Dir, decoded: &Decoded, authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    let mut expected: std::collections::BTreeSet<String> =
        decoded.manifest.members().iter().map(|member| member.path.clone()).collect();
    expected.insert(decoded.canonical_path.clone());
        let (files, directories) = restored_inventory(directory)?;
    let expected_directories: std::collections::BTreeSet<String> =
        decoded.manifest.directories.iter().cloned().collect();
    if files != expected || directories != expected_directories { return Err(ArchiveError::Integrity); }
    if storage::read_small(directory, &decoded.canonical_path, MAX_MANIFEST_BYTES as usize)?
        != decoded.bytes.as_slice()
    {
        return Err(ArchiveError::Integrity);
    }
    for member in decoded.manifest.members() {
        authority.check_current().map_err(|_| ArchiveError::Authority)?;
        let mut file = storage::open(directory, &member.path, false, false)?;
        let (hashes, bytes) = file_digests(&mut file, member.bytes)?;
        if bytes != member.bytes || hashes.sha256 != member.sha256 || hashes.sha512 != member.sha512 {
            return Err(ArchiveError::Integrity);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.into_std().metadata()?;
            if metadata.nlink() != 1 || metadata.mode() & 0o777 != member.mode & 0o777 {
                return Err(ArchiveError::Integrity);
            }
        }
    }
    authority.check_current().map_err(|_| ArchiveError::Authority)
}

fn restore_records(
    destination: &Dir, archive: &OpenedArchive, budget: &mut u32, authority: &AuthorityLease,
) -> Result<(bool, u64), ArchiveError> {
    for path in &archive.decoded.manifest.directories {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::directory(destination, path, true)?;
    }
    let mut stream = storage::open(&archive.directory, "records.bin", false, false)?;
    let binding = content_hash(&archive.header.content)?;
    let mut sequence = 0;
    let mut offset = 0;
    while offset < archive.header.content.manifest_bytes {
        let length = remaining_chunk(archive.header.content.manifest_bytes, offset);
        required_record(&mut stream, RecordPlan {
            kind: 0, sequence, member: u32::MAX, offset, length,
        }, &archive.dek, &binding)?;
        sequence += 1;
        offset += u64::from(length);
    }
    let mut completed = 0;
    for (index, member) in archive.decoded.manifest.members().iter().enumerate() {
        let mut offset = 0;
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        loop {
            authority.check_current().map_err(|_| ArchiveError::Authority)?;
            let length = remaining_chunk(member.bytes, offset);
            let plaintext = required_record(&mut stream, RecordPlan {
                kind: 1, sequence, member: index as u32, offset, length,
            }, &archive.dek, &binding)?;
            if offset == 0 && u64::from(length) == member.bytes {
                reject_local_custody_record(&plaintext)?;
            }
            let current = match storage::open(destination, &member.path, false, false) {
                Ok(file) => Some(file.metadata()?.len()),
                Err(ArchiveError::Io) => None,
                Err(error) => return Err(error),
            };
            let needs_write = current.is_none()
                || current.is_some_and(|size| size < offset + u64::from(length));
            if needs_write && *budget == 0 { return Ok((false, completed)); }
            let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
            let changed = storage::append_plaintext(
                destination, &member.path, offset, &plaintext, member.bytes,
            )?;
            if changed { *budget = budget.checked_sub(1).ok_or(ArchiveError::Format)?; }
            drop(_publication);
            sha256.update(plaintext.as_slice());
            sha512.update(plaintext.as_slice());
            sequence += 1;
            offset += u64::from(length);
            if offset == member.bytes { break; }
        }
        if hexadecimal(&sha256.finalize()) != member.sha256
            || hexadecimal(&sha512.finalize()) != member.sha512
        {
            return Err(ArchiveError::Integrity);
        }
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::set_mode(destination, &member.path, member.mode)?;
        completed += 1;
    }
    let terminal = footer(&archive.header.content, sequence)?;
    if required_record(&mut stream, RecordPlan {
        kind: 2, sequence, member: u32::MAX, offset: 0, length: terminal.len() as u32,
    }, &archive.dek, &binding)?.as_slice() != terminal.as_slice() {
        return Err(ArchiveError::Integrity);
    }
    let mut extra = [0; 1];
    if stream.read(&mut extra)? != 0 { return Err(ArchiveError::Integrity); }
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::publish_exact(destination, &archive.decoded.canonical_path, &archive.decoded.bytes)?;
    storage::set_mode(destination, &archive.decoded.canonical_path, 0o100644)?;
    Ok((true, completed))
}

fn restore(
    plan: &Plan, hashes: &Digests, archive_root: &ProtectedDirectory,
    restore_root: &ProtectedDirectory, authority: &AuthorityLease,
) -> Result<ArchiveOutcome, ArchiveError> {
    if plan.input_archive.is_some() || plan.migration.is_some() {
        return Err(ArchiveError::InvalidPlan);
    }
    let destination = plan.restore.as_ref().ok_or(ArchiveError::InvalidPlan)?;
    // All authenticated records, all plaintext digests, and exact EOF are
    // checked before creating any restored plaintext, including resumed work.
    let archive = load_archive(archive_root.dir(), &plan.archive, plan.recovery, plan.retained, authority)?;
    let work = work_directory(restore_root, "restore", plan, hashes, authority)?;
    let archive_id = identity(&archive.summary)?;
    let binding = canonical_context(ARCHIVE_SUITE, &[
        b"restore-operation", plan.operation_id.as_bytes(), hashes.sha512.as_bytes(),
        destination.as_bytes(), archive_id.sha256.as_bytes(), archive_id.sha512.as_bytes(),
    ]).map_err(|_| ArchiveError::InvalidPlan)?;
    if storage::exists(restore_root.dir(), destination)? {
        if storage::exists(work.dir(), "payload")? || !storage::exists(work.dir(), "ready.bin")? {
            return Err(ArchiveError::Exists);
        }
        state_binding(work.dir(), "owner-auth.bin", &binding, &archive, authority)?;
        state_binding(work.dir(), "ready.bin", &binding, &archive, authority)?;
        let published = storage::directory(restore_root.dir(), destination, false)?;
        verify_restored(&published, &archive.decoded, authority)?;
        authority.verify_archive_checkpoint(&archive.header.content.manifest.sha512,
            &archive.summary_bytes, &archive.checkpoint, plan.retained).map_err(|_| ArchiveError::Authority)?;
        return outcome("restore", "RESTORED", &archive.header.content,
            archive.header.content.members, Some(&archive.summary));
    }
    state_binding(work.dir(), "owner-auth.bin", &binding, &archive, authority)?;
    let staged = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::directory(work.dir(), "payload", true)?
    };
    let mut budget = plan.max_records;
    let (complete, members) = restore_records(&staged, &archive, &mut budget, authority)?;
    if !complete {
        return outcome("restore", "RESTORE_RESUMABLE", &archive.header.content, members, None);
    }
    verify_restored(&staged, &archive.decoded, authority)?;
    if make_summary(&archive.directory, &archive.header, &json_bytes(&archive.header, MAX_HEADER)?)?
        != archive.summary { return Err(ArchiveError::Integrity); }
    authority.verify_archive_checkpoint(&archive.header.content.manifest.sha512,
        &archive.summary_bytes, &archive.checkpoint, plan.retained).map_err(|_| ArchiveError::Authority)?;
    state_binding(work.dir(), "ready.bin", &binding, &archive, authority)?;
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    storage::publish_directory(&work, "payload", restore_root, destination)?;
    outcome("restore", "RESTORED", &archive.header.content,
        archive.header.content.members, Some(&archive.summary))
}

fn bundle_inventory(
    directory: &Dir, clean_temporary: bool, authority: &AuthorityLease,
) -> Result<(), ArchiveError> {
    let expected: std::collections::BTreeSet<String> =
        ["header.json", "records.bin", "summary.json", "checkpoint.json"]
            .into_iter().map(str::to_owned).collect();
    let mut found = std::collections::BTreeSet::new();
    let mut temporary = 0;
    for entry in directory.entries()? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| ArchiveError::InvalidPath)?;
        let kind = entry.file_type()?;
        if !kind.is_file() || kind.is_symlink() { return Err(ArchiveError::InvalidPath); }
        if expected.contains(&name) {
            found.insert(name);
        } else if clean_temporary && name.starts_with(".ki-publish-")
            && name.len() == ".ki-publish-".len() + 32
            && decode_hex::<16>(&name[".ki-publish-".len()..]).is_ok()
        {
            temporary += 1;
            if temporary > 32 { return Err(ArchiveError::TooLarge); }
            let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
            directory.remove_file(name)?;
        } else {
            return Err(ArchiveError::Integrity);
        }
    }
    if found != expected { return Err(ArchiveError::Integrity); }
    Ok(())
}

fn copy_authenticated_records(
    source: &OpenedArchive, destination: &Dir, budget: &mut u32, authority: &AuthorityLease,
) -> Result<bool, ArchiveError> {
    let mut input = storage::open(&source.directory, "records.bin", false, false)?;
    let mut output = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::open_or_create(destination, "records.bin")?
    };
    let length = source.summary.record_bytes;
    let retained_length = output.metadata()?.len();
    if retained_length > length { return Err(ArchiveError::Integrity); }
    let mut offset = 0;
    let mut buffer = vec![0; ARCHIVE_CHUNK_BYTES];
    let mut existing = vec![0; ARCHIVE_CHUNK_BYTES];
    while offset < length {
        authority.check_current().map_err(|_| ArchiveError::Authority)?;
        let size = remaining_chunk(length, offset) as usize;
        input.read_exact(&mut buffer[..size])?;
        let overlap = std::cmp::min(retained_length.saturating_sub(offset), size as u64) as usize;
        if overlap > 0 {
            output.seek(SeekFrom::Start(offset))?;
            output.read_exact(&mut existing[..overlap])?;
            if existing[..overlap] != buffer[..overlap] { return Err(ArchiveError::Integrity); }
        }
        if overlap < size {
            if *budget == 0 { return Ok(false); }
            let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
            output.seek(SeekFrom::Start(offset + overlap as u64))?;
            output.write_all(&buffer[overlap..size])?;
            output.sync_data()?;
            *budget -= 1;
        }
        offset += size as u64;
    }
    let mut extra = [0; 1];
    if input.read(&mut extra)? != 0 { return Err(ArchiveError::Integrity); }
    output.sync_all()?;
    if file_digests(&mut output, length)? != (source.summary.records.clone(), length) {
        return Err(ArchiveError::Integrity);
    }
    Ok(true)
}

fn migrate_archive(
    plan: &Plan, hashes: &Digests, archive_root: &ProtectedDirectory, authority: &AuthorityLease,
) -> Result<ArchiveOutcome, ArchiveError> {
    if plan.restore.is_some() {
        return Err(ArchiveError::InvalidPlan);
    }
    let input = plan.input_archive.as_ref().ok_or(ArchiveError::InvalidPlan)?;
    if Path::new(input).starts_with(&plan.archive) || Path::new(&plan.archive).starts_with(input) {
        return Err(ArchiveError::InvalidPlan);
    }
    if let Some(completed) = completed_target(archive_root.dir(), plan, hashes, authority)? {
        return outcome("migrate", "MIGRATED", &completed.header.content,
            completed.header.content.members, Some(&completed.summary));
    }
    let original = load_archive(archive_root.dir(), input, plan.recovery, plan.retained, authority)?;

    let predecessor = identity(&original.summary)?;
    let work = work_directory(archive_root, "migrate", plan, hashes, authority)?;
    let directory = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::directory(work.dir(), "payload", true)?
    };
    let (header, dek) = if storage::exists(&directory, "header.json")? {
        let (header, _) = load_header(&directory)?;
        if header.operation_id != plan.operation_id || header.plan_sha512 != hashes.sha512
            || header.current_scope != scope(authority)
            || header.content != original.header.content
            || header.predecessor.as_ref() != Some(&predecessor)
        {
            return Err(ArchiveError::Authority);
        }
        let dek = open_dek(authority, &header, false, false, "")?;
        if dek.as_slice() != original.dek.as_slice() { return Err(ArchiveError::Integrity); }
        (header, dek)
    } else {
        if storage::exists(&directory, "records.bin")? { return Err(ArchiveError::Integrity); }
        let header = new_header(plan, hashes, original.header.content.clone(), Some(predecessor),
            &original.dek, authority)?;
        let encoded = json_bytes(&header, MAX_HEADER)?;
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::publish_new(&directory, "header.json", &encoded)?;
        drop(_publication);
        let dek = open_dek(authority, &header, false, false, "")?;
        if dek.as_slice() != original.dek.as_slice() { return Err(ArchiveError::Integrity); }
        (header, dek)
    };
    if storage::exists(&directory, "checkpoint.json")? {
        bundle_inventory(&directory, true, authority)?;
        let completed = load_archive(work.dir(), "payload", false, false, authority)?;
        authority.verify_archive_checkpoint(&original.header.content.manifest.sha512,
            &original.summary_bytes, &original.checkpoint, plan.retained).map_err(|_| ArchiveError::Authority)?;
        publish_archive(&work, archive_root, &plan.archive, authority)?;
        return outcome("migrate", "MIGRATED", &header.content,
            header.content.members, Some(&completed.summary));
    }
    if !storage::exists(&directory, "summary.json")? {
        let mut budget = plan.max_records;
        if !copy_authenticated_records(&original, &directory, &mut budget, authority)? {
            return outcome("migrate", "MIGRATION_RESUMABLE", &header.content, 0, None);
        }
    }
    // The inner cipher already satisfies the same current suite. Rewrapping
    // changes both complete hybrid recipient envelopes, never individual shares.
    // The original content context and every ciphertext byte remain authenticated.
    let restored = decode_complete(&directory, &header, &dek, authority)?;
    if restored.bytes.as_slice() != original.decoded.bytes.as_slice() {
        return Err(ArchiveError::Integrity);
    }
    let header_bytes = json_bytes(&header, MAX_HEADER)?;
    let summary = make_summary(&directory, &header, &header_bytes)?;
    if summary.records != original.summary.records || summary.record_bytes != original.summary.record_bytes {
        return Err(ArchiveError::Integrity);
    }
    let summary_bytes = json_bytes(&summary, 8192)?;
    if storage::exists(&directory, "summary.json")?
        && storage::read_small(&directory, "summary.json", 8192)? != summary_bytes
    {
        return Err(ArchiveError::Integrity);
    }
    if make_summary(&original.directory, &original.header,
        &json_bytes(&original.header, MAX_HEADER)?)? != original.summary
    {
        return Err(ArchiveError::Integrity);
    }
    authority.verify_archive_checkpoint(&original.header.content.manifest.sha512,
            &original.summary_bytes, &original.checkpoint, plan.retained).map_err(|_| ArchiveError::Authority)?;
    let checkpoint = authority.sign_archive_checkpoint(&header.content.manifest.sha512, &summary_bytes)
        .map_err(|_| ArchiveError::Authority)?;
    authority.verify_archive_checkpoint(&original.header.content.manifest.sha512,
            &original.summary_bytes, &original.checkpoint, plan.retained).map_err(|_| ArchiveError::Authority)?;
    authority.verify_archive_checkpoint(&header.content.manifest.sha512, &summary_bytes, &checkpoint, false)
        .map_err(|_| ArchiveError::Authority)?;
    if make_summary(&directory, &header, &header_bytes)? != summary {
        return Err(ArchiveError::Integrity);
    }
    commit_checkpoint(&directory, &summary_bytes, &checkpoint, authority)?;
    bundle_inventory(&directory, true, authority)?;
    publish_archive(&work, archive_root, &plan.archive, authority)?;
    outcome("migrate", "MIGRATED", &header.content, header.content.members, Some(&summary))
}

/// The installed custodian supplies a purpose-bound lease. Sources, operation
/// plans, recipient seeds, and all private destinations come from independent
/// owner policy; no imported archive or simulation checkpoint selects a root.
pub fn execute_archive(
    command: &str, repository: &Path, plan_path: &Path, authority: &AuthorityLease,
) -> Result<ArchiveOutcome, String> {
    execute(command, repository, plan_path, authority).map_err(|error| error.to_string())
}

fn execute(
    command: &str, repository: &Path, plan_path: &Path, authority: &AuthorityLease,
) -> Result<ArchiveOutcome, ArchiveError> {
    if !matches!(command, "seal" | "restore" | "migrate" | "verify") {
        return Err(ArchiveError::InvalidPlan);
    }
    if !repository.is_absolute() { return Err(ArchiveError::InvalidPath); }
    let (plan, hashes) = read_plan(plan_path, authority)?;
    if plan.command != command { return Err(ArchiveError::InvalidPlan); }
    let policy = authority.archive_policy().map_err(|_| ArchiveError::Authority)?;
    verify_policy(authority, policy)?;
    if (command == "seal" || (command == "migrate"
        && plan.migration.as_deref() == Some("retained-plaintext")))
        && repository != policy.source_root.as_path()
    {
        return Err(ArchiveError::Authority);
    }
    for root in [&policy.archive_root, &policy.restore_root] {
        if storage::paths_overlap(root, repository)? {
            return Err(ArchiveError::Authority);
        }
    }
    for recipient in std::iter::once(&policy.primary).chain(std::iter::once(&policy.recovery))
        .chain(policy.retained_recipients.iter().map(|row| &row.recipient)) {
        if storage::file_inside(&authority.resource(&recipient.seed_role)
            .map_err(|_| ArchiveError::Authority)?.path, repository)? {
            return Err(ArchiveError::Authority);
        }
    }
    let archive_root = crate::native::protected_directory(&policy.archive_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let restore_root = crate::native::protected_directory(&policy.restore_root, true)
        .map_err(|_| ArchiveError::Authority)?;
    let _archive_lock = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::lock(archive_root.dir())?
    };
    let _restore_lock = {
        let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
        storage::lock(restore_root.dir())?
    };
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    let mut result = match command {
        "seal" => {
            if plan.migration.is_some() { return Err(ArchiveError::InvalidPlan); }
            seal(command, repository, &plan, &hashes, &archive_root, authority)
        }
        "restore" => restore(&plan, &hashes, &archive_root, &restore_root, authority),
        "migrate" => match plan.migration.as_deref() {
            Some("retained-plaintext") => seal(command, repository, &plan, &hashes, &archive_root, authority),
            Some("authenticated-archive") => migrate_archive(&plan, &hashes, &archive_root, authority),
            _ => Err(ArchiveError::UnsupportedLegacy),
        },
        "verify" => {
            if plan.migration.is_some() || plan.restore.is_some() || plan.input_archive.is_some() {
                return Err(ArchiveError::InvalidPlan);
            }
            let archive = load_archive(archive_root.dir(), &plan.archive, plan.recovery, plan.retained, authority)?;
            outcome(command, "ARCHIVE_VERIFIED", &archive.header.content,
                archive.header.content.members, Some(&archive.summary))
        }
        _ => Err(ArchiveError::InvalidPlan),
    }?;
    if command == "restore" && result.state == "RESTORED" {
        let destination = plan.restore.as_deref().ok_or(ArchiveError::InvalidPlan)?;
        result.restored_directory = Some(policy.restore_root.join(
            archive_member_path(destination)?).join("data"));
    }
    archive_root.check_current().map_err(|_| ArchiveError::Authority)?;
    restore_root.check_current().map_err(|_| ArchiveError::Authority)?;
    let _publication = authority.publication_guard().map_err(|_| ArchiveError::Authority)?;
    authority.check_current().map_err(|_| ArchiveError::Authority)?;
    Ok(result)
}

#[path = "archive_stage.rs"]
mod stage;
pub use stage::{stage_archive_input, discard_archive_input, stream_restored_archive};
