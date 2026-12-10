//! Independently provisioned authority for Voynich delivery and research custody.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
use crate::profile::{context, ARTIFACT_SUITE, RELEASE_SUITE, VERSION};

fn rejected() -> String { "Current independently provisioned Voynich authority rejected the operation".into() }
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes { out.push(DIGITS[(byte >> 4) as usize] as char); out.push(DIGITS[(byte & 15) as usize] as char); }
    out
}
pub(crate) fn sha256(bytes: &[u8]) -> String { hex(&Sha256::digest(bytes)) }
pub(crate) fn sha512(bytes: &[u8]) -> String { hex(&Sha512::digest(bytes)) }
fn digest(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
pub(crate) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|_| rejected())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope { pub issuer: String, pub audience: String, pub tenant: String, pub scope_id: String }
impl Scope {
    fn validate(&self) -> Result<(), String> {
        if [&self.issuer, &self.audience, &self.tenant, &self.scope_id].iter().all(|v| label(v)) { Ok(()) } else { Err(rejected()) }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Epochs { pub policy: u64, pub trust: u64, pub key: u64 }
impl Epochs {
    pub(crate) fn admits(self, next: Self) -> bool {
        self.policy > 0 && self.trust > 0 && self.key > 0
            && next.policy >= self.policy && next.trust >= self.trust && next.key >= self.key
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyIds { pub ed25519: String, pub ml_dsa_87: String, pub slh_dsa_sha2_256s: String }

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PublicKeys {
    pub ids: KeyIds,
    pub ed25519: Vec<u8>,
    pub ml_dsa_87: Vec<u8>,
    pub slh_dsa_sha2_256s: Vec<u8>,
}
impl PublicKeys {
    fn validate(&self) -> Result<(), String> {
        if self.ed25519.len() != 32 || self.ml_dsa_87.len() != 2592 || self.slh_dsa_sha2_256s.len() != 64
            || self.ids.ed25519 != sha512(&self.ed25519) || self.ids.ml_dsa_87 != sha512(&self.ml_dsa_87)
            || self.ids.slh_dsa_sha2_256s != sha512(&self.slh_dsa_sha2_256s) { return Err(rejected()); }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures { pub ed25519: Vec<u8>, pub ml_dsa_87: Vec<u8>, pub slh_dsa_sha2_256s: Option<Vec<u8>> }

fn verify_signatures(keys: &PublicKeys, message: &[u8], signatures: &Signatures, offline: bool) -> Result<(), String> {
    keys.validate()?;
    if signatures.ed25519.len() != 64 || signatures.ml_dsa_87.len() != 4627 { return Err(rejected()); }
    let encoded_ed: &[u8; 32] = keys.ed25519.as_slice().try_into().map_err(|_| rejected())?;
    let ed = ed25519_dalek::VerifyingKey::from_bytes(encoded_ed).map_err(|_| rejected())?;
    let ed_signature = ed25519_dalek::Signature::try_from(signatures.ed25519.as_slice()).map_err(|_| rejected())?;
    ed.verify_strict(message, &ed_signature).map_err(|_| rejected())?;
    let encoded_ml = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(keys.ml_dsa_87.as_slice()).map_err(|_| rejected())?;
    let ml = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded_ml);
    let ml_signature = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(signatures.ml_dsa_87.as_slice()).map_err(|_| rejected())?;
    if !ml.verify_with_context(message, &[], &ml_signature) { return Err(rejected()); }
    match (offline, &signatures.slh_dsa_sha2_256s) {
        (true, Some(bytes)) if bytes.len() == 29792 => {
            let slh = slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(keys.slh_dsa_sha2_256s.as_slice()).map_err(|_| rejected())?;
            let signature = slh_dsa::Signature::<slh_dsa::Sha2_256s>::try_from(bytes.as_slice()).map_err(|_| rejected())?;
            slh.try_verify_with_context(message, &[], &signature).map_err(|_| rejected())
        }
        (false, None) => Ok(()),
        _ => Err(rejected()),
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile { pub path: PathBuf, pub sha256: String, pub sha512: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource { pub pin: PinnedFile, pub confidential: bool }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRecipient { pub key_id: String, pub encapsulation_key: Vec<u8>, pub seed_role: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedRecipient {
    pub key_id: String,
    pub role: String,
    pub recipient: ArchiveRecipient,
    pub manifest_sha512: String,
    pub summary_sha512: String,
    pub expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePolicy {
    pub source_root: PathBuf,
    pub archive_root: PathBuf,
    pub restore_root: PathBuf,
    pub primary: ArchiveRecipient,
    pub recovery: ArchiveRecipient,
    pub retained_recipients: Vec<RetainedRecipient>,
}


#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedPermit {
    pub purpose: String, pub statement_sha512: String, pub manifest_sha512: Option<String>,
    pub policy_sha512: String, pub epochs: Epochs, pub keys: PublicKeys,
    pub issued_after: u64, pub issued_before: u64, pub expires_at: u64,
}
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transition { Provision, Refresh, Rotate, Revoke, Stop, Recover }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningRoles { pub ed25519: String, pub ml_dsa_87: String, pub slh_dsa_sha2_256s: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: String, pub version: u32, pub scope: Scope, pub sequence: u64,
    pub previous_sha512: Option<String>, pub transition: Transition, pub epochs: Epochs,
    pub not_before: u64, pub expires_at: u64, pub stopped: bool,
    pub keys: PublicKeys, pub signing: SigningRoles, pub revoked_key_ids: Vec<String>,
    pub resources: BTreeMap<String, Resource>, pub retained: Vec<RetainedPermit>,
    pub archive: Option<ArchivePolicy>, pub minimum_release_epochs: Epochs,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy { pub policy: Policy, pub signatures: Signatures }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootDocument { schema: String, version: u32, scope: Scope, keys: PublicKeys }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootPin {
    schema: String, version: u32, scope: Scope, minimum_epochs: Epochs,
    root_sha256: String, root_sha512: String, config_sha256: String, config_sha512: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSecrets { ed25519: PinnedFile, ml_dsa_87: PinnedFile, slh_dsa_sha2_256s: PinnedFile }
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema: String, version: u32, scope: Scope, state_directory: PathBuf,
    private_directory: PathBuf, outbox: PathBuf, approval_directory: PathBuf, release_install_root: PathBuf,
    custodian: PinnedFile, root_secrets: RootSecrets,
    excluded_private_roots: Vec<PathBuf>,
}
struct Materials { pin: RootPin, root: RootDocument, config: Configuration, commitment: String }

fn now() -> Result<u64, String> {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs()).map_err(|_| rejected())
}
fn parse_canonical<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, String> {
    if bytes.is_empty() || bytes.len() > crate::profile::MAX_AUTHORITY_BYTES { return Err(rejected()); }
    let value: T = serde_json::from_slice(bytes).map_err(|_| rejected())?;
    if canonical(&value)? != bytes { return Err(rejected()); }
    Ok(value)
}
fn overlap(a: &Path, b: &Path) -> bool { a.starts_with(b) || b.starts_with(a) }
fn validate_pin(pin: &PinnedFile) -> Result<(), String> {
    crate::native::absolute_path(&pin.path)?;
    if !digest(&pin.sha256, 32) || !digest(&pin.sha512, 64) { return Err(rejected()); }
    Ok(())
}
fn pinned_bytes(pin: &PinnedFile, private: bool, maximum: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    validate_pin(pin)?;
    let bytes = crate::native::read_protected(&pin.path, private, maximum)?;
    if sha256(&bytes) != pin.sha256 || sha512(&bytes) != pin.sha512 { return Err(rejected()); }
    Ok(bytes)
}
fn installed_materials() -> Result<Materials, String> {
    let base = crate::native::authority_root()?;
    let directory = crate::native::protected_directory(&base, false)?;
    let pin_bytes = crate::native::read_protected(&base.join("ROOT_PIN.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
    let pin: RootPin = parse_canonical(&pin_bytes)?;
    pin.scope.validate()?;
    if pin.schema != "ki.voynich.root-pin.v1" || pin.version != VERSION || !pin.minimum_epochs.admits(pin.minimum_epochs) {
        return Err(rejected());
    }
    let root_bytes = crate::native::read_protected(&base.join("root.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
    let config_bytes = crate::native::read_protected(&base.join("config.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
    if sha256(&root_bytes) != pin.root_sha256 || sha512(&root_bytes) != pin.root_sha512
        || sha256(&config_bytes) != pin.config_sha256 || sha512(&config_bytes) != pin.config_sha512 { return Err(rejected()); }
    let root: RootDocument = parse_canonical(&root_bytes)?;
    let config: Configuration = parse_canonical(&config_bytes)?;
    if root.schema != "ki.voynich.root.v1" || root.version != VERSION || root.scope != pin.scope
        || config.schema != "ki.voynich.custodian-config.v1" || config.version != VERSION || config.scope != pin.scope {
        return Err(rejected());
    }
    root.keys.validate()?;
    for path in [&config.state_directory, &config.private_directory, &config.outbox, &config.approval_directory, &config.release_install_root] {
        crate::native::absolute_path(path)?;
        if path.parent().is_none() || path == &base { return Err(rejected()); }
    }
    if overlap(&config.state_directory, &config.private_directory)
        || overlap(&config.release_install_root, &config.private_directory)
        || overlap(&config.release_install_root, &config.state_directory)
        || !config.outbox.starts_with(&config.private_directory) || !config.approval_directory.starts_with(&config.private_directory) { return Err(rejected()); }
    if config.excluded_private_roots.is_empty() || config.excluded_private_roots.len() > 128 {
        return Err(rejected());
    }
    for (index, path) in config.excluded_private_roots.iter().enumerate() {
        crate::native::absolute_path(path)?;
        if path.parent().is_none() || config.excluded_private_roots[..index].iter().any(|prior| overlap(prior, path)) {
            return Err(rejected());
        }
    }
    validate_pin(&config.custodian)?;
    let expected = installed_custodian_path()?;
    if config.custodian.path != expected { return Err(rejected()); }
    let secrets = [&config.root_secrets.ed25519, &config.root_secrets.ml_dsa_87, &config.root_secrets.slh_dsa_sha2_256s];
    for secret in secrets {
        validate_pin(secret)?;
        if !secret.path.starts_with(&config.private_directory) { return Err(rejected()); }
    }
    if config.root_secrets.slh_dsa_sha2_256s.path.parent() == config.root_secrets.ed25519.path.parent()
        || config.root_secrets.slh_dsa_sha2_256s.path.parent() == config.root_secrets.ml_dsa_87.path.parent()
        || config.root_secrets.ed25519.path == config.root_secrets.ml_dsa_87.path { return Err(rejected()); }
    directory.check_current()?;
    let commitment = sha512(&pin_bytes);
    Ok(Materials { pin, root, config, commitment })
}
pub fn installed_custodian_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")] { Ok(crate::native::authority_root()?.join("bin/voynich-custodian")) }
    #[cfg(all(unix, not(target_os = "macos")))] { Ok(PathBuf::from("/usr/libexec/ki/voynich-custodian")) }
    #[cfg(windows)] { Ok(crate::native::authority_root()?.join("bin/voynich-custodian.exe")) }
    #[cfg(not(any(unix, windows)))] { Err(rejected()) }
}
fn validate_policy(policy: &Policy, materials: &Materials) -> Result<(), String> {
    policy.scope.validate()?; policy.keys.validate()?;
    if policy.schema != "ki.voynich.authority-policy.v1" || policy.version != VERSION || policy.scope != materials.pin.scope
        || policy.sequence == 0 || !materials.pin.minimum_epochs.admits(policy.epochs)
        || !materials.pin.minimum_epochs.admits(policy.minimum_release_epochs)
        || !policy.minimum_release_epochs.admits(policy.epochs)
        || policy.not_before == 0 || policy.expires_at <= policy.not_before
        || policy.expires_at - policy.not_before > 366 * 86400
        || policy.resources.len() > 128 || policy.retained.len() > 128 || policy.revoked_key_ids.len() > 1024
        || policy.keys.ids.ed25519 == materials.root.keys.ids.ed25519
        || policy.keys.ids.ml_dsa_87 == materials.root.keys.ids.ml_dsa_87
        || policy.keys.ids.slh_dsa_sha2_256s == materials.root.keys.ids.slh_dsa_sha2_256s { return Err(rejected()); }
    if policy.previous_sha512.as_ref().is_some_and(|v| !digest(v, 64)) { return Err(rejected()); }
    for id in &policy.revoked_key_ids { if !digest(id, 64) { return Err(rejected()); } }
    if !policy.stopped && revoked(policy, &policy.keys.ids) { return Err(rejected()); }
    for (role, resource) in &policy.resources {
        if !label(role) { return Err(rejected()); }
        validate_pin(&resource.pin)?;
        if resource.confidential && !resource.pin.path.starts_with(&materials.config.private_directory) { return Err(rejected()); }
    }
    let roles = [&policy.signing.ed25519, &policy.signing.ml_dsa_87, &policy.signing.slh_dsa_sha2_256s];
    let mut paths = Vec::new();
    for role in roles {
        let resource = policy.resources.get(role).ok_or_else(rejected)?;
        if !resource.confidential { return Err(rejected()); }
        paths.push(&resource.pin.path);
    }
    if paths[0] == paths[1] || paths[2].parent() == paths[0].parent() || paths[2].parent() == paths[1].parent() { return Err(rejected()); }
    for permit in &policy.retained {
        permit.keys.validate()?;
        if !matches!(permit.purpose.as_str(), "archive-checkpoint" | "release" | "corpus-checkpoint" | "research-evidence")
            || !digest(&permit.statement_sha512, 64) || !digest(&permit.policy_sha512, 64)
            || permit.manifest_sha512.as_ref().is_some_and(|v| !digest(v, 64))
            || !permit.epochs.admits(policy.epochs) || permit.issued_before < permit.issued_after
            || permit.expires_at > policy.expires_at || permit.expires_at <= policy.not_before { return Err(rejected()); }
    }
    if let Some(archive) = &policy.archive {
        for path in [&archive.source_root, &archive.archive_root, &archive.restore_root] { crate::native::absolute_path(path)?; }
        if overlap(&archive.source_root, &archive.archive_root) || overlap(&archive.source_root, &archive.restore_root)
            || overlap(&archive.archive_root, &archive.restore_root) { return Err(rejected()); }
        for root in [&archive.source_root, &archive.archive_root, &archive.restore_root] {
            if materials.config.excluded_private_roots.iter().any(|private| overlap(root, private))
                || overlap(root, &materials.config.private_directory) || overlap(root, &materials.config.state_directory)
                || overlap(root, &materials.config.release_install_root) || overlap(root, &crate::native::authority_root()?) {
                return Err(rejected());
            }
        }
        if archive.primary.key_id == archive.recovery.key_id || archive.primary.seed_role == archive.recovery.seed_role
            || archive.retained_recipients.len() > 128 { return Err(rejected()); }
        let mut current_paths = Vec::new();
        for recipient in std::iter::once(&archive.primary).chain(std::iter::once(&archive.recovery))
            .chain(archive.retained_recipients.iter().map(|v| &v.recipient)) {
            if recipient.encapsulation_key.len() != 1216 || recipient.key_id != sha512(&recipient.encapsulation_key) {
                return Err(rejected());
            }
            let resource = policy.resources.get(&recipient.seed_role).ok_or_else(rejected)?;
            if !resource.confidential { return Err(rejected()); }
            if current_paths.len() < 2 { current_paths.push(&resource.pin.path); }
            for root in [&archive.source_root, &archive.archive_root, &archive.restore_root] {
                if overlap(resource.pin.path.parent().ok_or_else(rejected)?, root) { return Err(rejected()); }
            }
        }
        if current_paths[0] == current_paths[1] || current_paths[0].parent() == current_paths[1].parent() { return Err(rejected()); }
        for row in &archive.retained_recipients {
            if row.key_id != row.recipient.key_id || !matches!(row.role.as_str(), "primary" | "recovery")
                || !digest(&row.manifest_sha512, 64) || !digest(&row.summary_sha512, 64)
                || row.expires_at > policy.expires_at || row.expires_at <= policy.not_before { return Err(rejected()); }
        }
    }
    Ok(())
}
fn revoked(policy: &Policy, ids: &KeyIds) -> bool {
    [&ids.ed25519, &ids.ml_dsa_87, &ids.slh_dsa_sha2_256s].iter().any(|id| policy.revoked_key_ids.contains(id))
}
fn signed_policy(bytes: &[u8], materials: &Materials) -> Result<SignedPolicy, String> {
    let packet: SignedPolicy = parse_canonical(bytes)?;
    validate_policy(&packet.policy, materials)?;
    verify_signatures(&materials.root.keys, &context(RELEASE_SUITE, "authority-policy", &canonical(&packet.policy)?)?,
        &packet.signatures, true)?;
    Ok(packet)
}
fn active(policy: &Policy) -> Result<(), String> {
    let current = now()?;
    if policy.stopped || current < policy.not_before || current >= policy.expires_at || revoked(policy, &policy.keys.ids) { return Err(rejected()); }
    Ok(())
}

/// An owned short shared lock. Mutation of current policy takes the exclusive lock.
pub struct PublicationGuard { lock: File }
impl Drop for PublicationGuard { fn drop(&mut self) { let _ = self.lock.unlock(); } }
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AuthorityMode { Verify, Custody, Admin }

pub struct AuthorityLease {
    materials: Materials, policy: SignedPolicy, policy_sha512: String, mode: AuthorityMode,
}
impl AuthorityLease {
    pub fn acquire(mode: AuthorityMode) -> Result<Self, String> {
        let materials = installed_materials()?;
        if mode != AuthorityMode::Verify {
            crate::native::require_admin()?;
            crate::native::protected_directory(&materials.config.private_directory, true)?;
            let current_exe = std::env::current_exe().map_err(|_| rejected())?;
            if current_exe != materials.config.custodian.path { return Err(rejected()); }
            let _ = pinned_bytes(&materials.config.custodian, false, 256 * 1024 * 1024)?;
        }
        let lock = crate::native::open_protected_file(&materials.config.state_directory.join("authority.lock"), false, false)?;
        lock.try_lock_shared().map_err(|_| rejected())?;
        let bytes = crate::native::read_protected(&materials.config.state_directory.join("current.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
        let policy = signed_policy(&bytes, &materials)?;
        if mode != AuthorityMode::Admin { active(&policy.policy)?; }
        let policy_sha512 = sha512(&bytes);
        lock.unlock().map_err(|_| rejected())?;
        Ok(Self { materials, policy, policy_sha512, mode })
    }
    pub fn scope(&self) -> &Scope { &self.policy.policy.scope }
    pub fn epochs(&self) -> Epochs { self.policy.policy.epochs }
    pub fn minimum_release_epochs(&self) -> Epochs { self.policy.policy.minimum_release_epochs }
    pub fn release_install_root(&self) -> &Path { &self.materials.config.release_install_root }
    pub fn resource(&self, role: &str) -> Result<&PinnedFile, String> {
        self.policy.policy.resources.get(role).map(|r| &r.pin).ok_or_else(rejected)
    }
    pub fn read_resource(&self, role: &str) -> Result<Vec<u8>, String> {
        self.check_current()?;
        let r = self.policy.policy.resources.get(role).ok_or_else(rejected)?;
        let signing = &self.policy.policy.signing;
        if [signing.ed25519.as_str(), signing.ml_dsa_87.as_str(), signing.slh_dsa_sha2_256s.as_str()].contains(&role)
            || self.policy.policy.archive.as_ref().is_some_and(|a|
                a.primary.seed_role == role || a.recovery.seed_role == role || a.retained_recipients.iter().any(|v| v.recipient.seed_role == role)) {
            return Err(rejected());
        }
        if r.confidential && self.mode == AuthorityMode::Verify { return Err(rejected()); }
        let bytes = pinned_bytes(&r.pin, r.confidential, crate::profile::MAX_ARTIFACT_BYTES)?;
        self.check_current()?;
        Ok(bytes.to_vec())
    }
    pub fn read_secret(&self, role: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.mode == AuthorityMode::Verify { return Err(rejected()); }
        self.check_current()?;
        let r = self.policy.policy.resources.get(role).ok_or_else(rejected)?;
        if !r.confidential { return Err(rejected()); }
        let bytes = pinned_bytes(&r.pin, true, 64 * 1024)?;
        self.check_current()?;
        Ok(bytes)
    }
    pub fn publication_guard(&self) -> Result<PublicationGuard, String> {
        let lock = crate::native::open_protected_file(&self.materials.config.state_directory.join("authority.lock"), false, false)?;
        lock.try_lock_shared().map_err(|_| rejected())?;
        let materials = installed_materials()?;
        let current = crate::native::read_protected(&materials.config.state_directory.join("current.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
        if materials.commitment != self.materials.commitment || sha512(&current) != self.policy_sha512 { return Err(rejected()); }
        active(&self.policy.policy)?;
        Ok(PublicationGuard { lock })
    }
    pub fn check_current(&self) -> Result<(), String> { drop(self.publication_guard()?); Ok(()) }
    pub fn excluded_private_roots(&self) -> Result<&[PathBuf], String> {
        self.check_current()?;
        Ok(&self.materials.config.excluded_private_roots)
    }
    pub fn archive_policy(&self) -> Result<&ArchivePolicy, String> {
        if self.mode == AuthorityMode::Verify { return Err(rejected()); }
        self.check_current()?;
        let policy = self.policy.policy.archive.as_ref().ok_or_else(rejected)?;
        crate::native::protected_directory(&policy.archive_root, true)?;
        crate::native::protected_directory(&policy.restore_root, true)?;
        Ok(policy)
    }
    pub fn archive_recipient(&self, key_id: &str, role: &str, retained: bool,
        manifest_sha512: &str, summary_sha512: &str) -> Result<&ArchiveRecipient, String> {
        let policy = self.archive_policy()?;
        if !digest(manifest_sha512, 64) || !digest(summary_sha512, 64) { return Err(rejected()); }
        if retained {
            let current = now()?;
            policy.retained_recipients.iter().find(|r| r.key_id == key_id && r.role == role
                && r.manifest_sha512 == manifest_sha512 && r.summary_sha512 == summary_sha512 && current < r.expires_at)
                .map(|r| &r.recipient).ok_or_else(rejected)
        } else {
            let recipient = match role { "primary" => &policy.primary, "recovery" => &policy.recovery, _ => return Err(rejected()) };
            if recipient.key_id != key_id { return Err(rejected()); }
            Ok(recipient)
        }
    }
}


#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementBinding {
    schema: String, version: u32, suite: String, purpose: String, scope: Scope,
    epochs: Epochs, policy_sha512: String, key_ids: KeyIds,
    issued_at: u64, expires_at: u64, statement_sha256: String, statement_sha512: String,
    manifest_sha512: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation { binding: StatementBinding, signatures: Signatures }

fn message(binding: &StatementBinding, statement: &[u8]) -> Result<Vec<u8>, String> {
    if statement.is_empty() || statement.len() > crate::profile::MAX_ARTIFACT_BYTES
        || sha256(statement) != binding.statement_sha256 || sha512(statement) != binding.statement_sha512 {
        return Err(rejected());
    }
    let header = canonical(binding)?;
    let mut bytes = Vec::with_capacity(header.len() + statement.len() + 16);
    bytes.extend_from_slice(&(header.len() as u64).to_be_bytes()); bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&(statement.len() as u64).to_be_bytes()); bytes.extend_from_slice(statement);
    context(&binding.suite, &binding.purpose, &bytes)
}
fn signatures(keys: &PublicKeys, ed_seed: &[u8], ml_seed: &[u8], slh_secret: Option<&[u8]>,
    message: &[u8]) -> Result<Signatures, String> {
    keys.validate()?;
    let ed_bytes: &[u8; 32] = ed_seed.try_into().map_err(|_| rejected())?;
    let ed = ed25519_dalek::SigningKey::from_bytes(ed_bytes);
    if ed.verifying_key().as_bytes().as_slice() != keys.ed25519 { return Err(rejected()); }
    use ed25519_dalek::Signer as _;
    let classical: ed25519_dalek::Signature = ed.try_sign(message).map_err(|_| rejected())?;
    let seed = Zeroizing::new(ml_dsa::Seed::try_from(ml_seed).map_err(|_| rejected())?);
    let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
    if ml_dsa::Keypair::verifying_key(&ml).encode().as_slice() != keys.ml_dsa_87 { return Err(rejected()); }
    let post_quantum = ml_dsa::Signer::try_sign(&ml, message).map_err(|_| rejected())?;
    let offline = if let Some(secret) = slh_secret {
        let slh = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(secret).map_err(|_| rejected())?;
        let public: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256s> = slh.as_ref();
        if public.to_bytes().as_slice() != keys.slh_dsa_sha2_256s { return Err(rejected()); }
        Some(slh.try_sign_with_context(message, &[], None).map_err(|_| rejected())?.to_bytes().to_vec())
    } else { None };
    let result = Signatures { ed25519: classical.to_bytes().to_vec(), ml_dsa_87: post_quantum.encode().to_vec(),
        slh_dsa_sha2_256s: offline };
    verify_signatures(keys, message, &result, slh_secret.is_some())?;
    Ok(result)
}
impl AuthorityLease {
    fn sign_statement(&self, purpose: &str, statement: &[u8], manifest: Option<&str>, offline: bool) -> Result<Attestation, String> {
        if self.mode == AuthorityMode::Verify { return Err(rejected()); }
        self.check_current()?;
        if manifest.is_some_and(|v| !digest(v, 64)) { return Err(rejected()); }
        let issued_at = now()?;
        let binding = StatementBinding { schema: "ki.voynich.attestation.v1".into(), version: VERSION,
            suite: if offline { RELEASE_SUITE } else { ARTIFACT_SUITE }.into(), purpose: purpose.into(), scope: self.scope().clone(),
            epochs: self.epochs(), policy_sha512: self.policy_sha512.clone(), key_ids: self.policy.policy.keys.ids.clone(),
            issued_at, expires_at: self.policy.policy.expires_at,
            statement_sha256: sha256(statement), statement_sha512: sha512(statement), manifest_sha512: manifest.map(str::to_owned) };
        let bytes = message(&binding, statement)?;
        let roles = &self.policy.policy.signing;
        let ed = self.read_secret(&roles.ed25519)?;
        let ml = self.read_secret(&roles.ml_dsa_87)?;
        let slh = if offline { Some(self.read_secret(&roles.slh_dsa_sha2_256s)?) } else { None };
        let sig = signatures(&self.policy.policy.keys, &ed, &ml, slh.as_ref().map(|v| v.as_slice()), &bytes)?;
        self.check_current()?;
        Ok(Attestation { binding, signatures: sig })
    }
    fn verify_statement(&self, purpose: &str, statement: &[u8], packet: &Attestation,
        manifest: Option<&str>, retained: bool, offline: bool) -> Result<(), String> {
        self.check_current()?;
        let h = &packet.binding;
        let current = now()?;
        if h.schema != "ki.voynich.attestation.v1" || h.version != VERSION || h.purpose != purpose
            || h.suite != if offline { RELEASE_SUITE } else { ARTIFACT_SUITE }
            || h.scope != *self.scope() || h.manifest_sha512.as_deref() != manifest
            || !digest(&h.policy_sha512, 64) || h.issued_at > current || h.issued_at == 0 || h.expires_at <= h.issued_at
            || manifest.is_some_and(|v| !digest(v, 64)) { return Err(rejected()); }
        let bytes = message(h, statement)?;
        let keys = if !retained {
            if h.epochs != self.epochs() || h.policy_sha512 != self.policy_sha512
                || h.key_ids != self.policy.policy.keys.ids || h.issued_at < self.policy.policy.not_before
                || h.expires_at > self.policy.policy.expires_at || current >= h.expires_at { return Err(rejected()); }
            &self.policy.policy.keys
        } else {
            let permit = self.policy.policy.retained.iter().find(|r|
                r.purpose == purpose && r.statement_sha512 == h.statement_sha512 && r.manifest_sha512 == h.manifest_sha512
                && r.policy_sha512 == h.policy_sha512 && r.epochs == h.epochs && r.keys.ids == h.key_ids
                && h.issued_at >= r.issued_after && h.issued_at <= r.issued_before && current < r.expires_at)
                .ok_or_else(rejected)?;
            &permit.keys
        };
        verify_signatures(keys, &bytes, &packet.signatures, offline)?;
        self.check_current()
    }
    /// Exact independent candidate approval, separate from caller supplied bundle bytes.
    pub fn approve_release_candidate(&self, statement: &[u8]) -> Result<(), String> {
        self.approve_checkpoint("release", statement)
    }
    pub fn sign_release(&self, statement: &[u8]) -> Result<Value, String> {
        self.approve_release_candidate(statement)?;
        serde_json::to_value(self.sign_statement("release", statement, Some(&sha512(statement)), true)?).map_err(|_| rejected())
    }
    pub fn verify_release(&self, statement: &[u8], value: &Value) -> Result<(), String> {
        let packet: Attestation = serde_json::from_value(value.clone()).map_err(|_| rejected())?;
        self.verify_statement("release", statement, &packet, Some(&sha512(statement)), false, true)
    }
    pub fn sign_archive_checkpoint(&self, manifest_sha512: &str, summary: &[u8]) -> Result<Vec<u8>, String> {
        let _ = self.archive_policy()?;
        let value: Value = serde_json::from_slice(summary).map_err(|_| rejected())?;
        if value.get("manifest_sha512").and_then(Value::as_str) != Some(manifest_sha512) { return Err(rejected()); }
        canonical(&self.sign_statement("archive-checkpoint", summary, Some(manifest_sha512), true)?)
    }
    pub fn verify_archive_checkpoint(&self, manifest_sha512: &str, summary: &[u8], packet: &[u8], retained: bool) -> Result<(), String> {
        let _ = self.archive_policy()?;
        let value: Value = serde_json::from_slice(summary).map_err(|_| rejected())?;
        if value.get("manifest_sha512").and_then(Value::as_str) != Some(manifest_sha512) { return Err(rejected()); }
        let packet: Attestation = parse_canonical(packet)?;
        self.verify_statement("archive-checkpoint", summary, &packet, Some(manifest_sha512), retained, true)
    }
}


fn checkpoint_purpose(purpose: &str) -> Result<(), String> {
    if matches!(purpose, "corpus-checkpoint" | "research-evidence" | "release") { Ok(()) } else { Err(rejected()) }
}
/// Sign complete retained corpus/evidence bytes only after independent current owner approval.
pub fn sign_checkpoint(purpose: &str, statement: &[u8]) -> Result<Value, String> {
    checkpoint_purpose(purpose)?;
    if purpose == "release" { return Err(rejected()); }
    let lease = AuthorityLease::acquire(AuthorityMode::Custody)?;
    lease.approve_checkpoint(purpose, statement)?;
    serde_json::to_value(lease.sign_statement(purpose, statement, Some(&sha512(statement)), true)?).map_err(|_| rejected())
}
pub fn verify_checkpoint(purpose: &str, statement: &[u8], attestation: &Value, retained: bool) -> Result<(), String> {
    checkpoint_purpose(purpose)?;
    if purpose == "release" { return Err(rejected()); }
    let lease = AuthorityLease::acquire(AuthorityMode::Verify)?;
    let packet: Attestation = serde_json::from_value(attestation.clone()).map_err(|_| rejected())?;
    lease.verify_statement(purpose, statement, &packet, Some(&sha512(statement)), retained, true)
}
pub fn checkpoint_guard(purpose: &str, statement: &[u8], attestation: &Value) -> Result<PublicationGuard, String> {
    checkpoint_purpose(purpose)?;
    if purpose == "release" { return Err(rejected()); }
    let lease = AuthorityLease::acquire(AuthorityMode::Verify)?;
    let packet: Attestation = serde_json::from_value(attestation.clone()).map_err(|_| rejected())?;
    lease.verify_statement(purpose, statement, &packet, Some(&sha512(statement)), false, true)?;
    lease.publication_guard()
}


/// An independently verified immutable statement; it never accepts keys from the statement.
pub struct CheckpointSession {
    lease: AuthorityLease,
    purpose: String,
    statement: Vec<u8>,
    attestation: Attestation,
    retained: bool,
}
impl CheckpointSession {
    pub fn open(purpose: &str, statement: &[u8], value: &Value, retained: bool) -> Result<Self, String> {
        checkpoint_purpose(purpose)?;
        if purpose == "release" { return Err(rejected()); }
        let lease = AuthorityLease::acquire(AuthorityMode::Verify)?;
        let attestation: Attestation = serde_json::from_value(value.clone()).map_err(|_| rejected())?;
        lease.verify_statement(purpose, statement, &attestation, Some(&sha512(statement)), retained, true)?;
        Ok(Self { lease, purpose: purpose.into(), statement: statement.to_vec(), attestation, retained })
    }
    pub fn statement_sha512(&self) -> String { sha512(&self.statement) }
    pub fn retained(&self) -> bool { self.retained }
    pub fn check_current(&self) -> Result<(), String> {
        self.lease.check_current()?;
        self.lease.verify_statement(&self.purpose, &self.statement, &self.attestation,
            Some(&sha512(&self.statement)), self.retained, true)
    }
    /// Hold this short-lived shared lock through the caller's bounded final publication.
    pub fn publication_guard(&self) -> Result<PublicationGuard, String> {
        if self.retained { return Err(rejected()); }
        self.check_current()?;
        self.lease.publication_guard()
    }
}

fn transition(previous: &SignedPolicy, previous_sha512: &str, next: &Policy) -> Result<(), String> {
    let old = &previous.policy;
    if next.transition == Transition::Provision || next.sequence != old.sequence.checked_add(1).ok_or_else(rejected)?
        || next.previous_sha512.as_deref() != Some(previous_sha512) || next.scope != old.scope
        || !old.epochs.admits(next.epochs) || next.epochs.policy <= old.epochs.policy
        || !old.minimum_release_epochs.admits(next.minimum_release_epochs)
        || old.revoked_key_ids.iter().any(|id| !next.revoked_key_ids.contains(id)) { return Err(rejected()); }
    match next.transition {
        Transition::Provision => return Err(rejected()),
        Transition::Refresh => {
            if old.stopped || next.stopped || next.epochs.trust != old.epochs.trust
                || next.epochs.key != old.epochs.key || next.keys != old.keys { return Err(rejected()); }
        }
        Transition::Rotate => {
            if old.stopped || next.stopped || next.epochs.key <= old.epochs.key
                || next.keys.ids.ed25519 == old.keys.ids.ed25519 || next.keys.ids.ml_dsa_87 == old.keys.ids.ml_dsa_87
                || next.keys.ids.slh_dsa_sha2_256s == old.keys.ids.slh_dsa_sha2_256s { return Err(rejected()); }
        }
        Transition::Revoke => {
            if old.stopped != next.stopped || next.revoked_key_ids.len() <= old.revoked_key_ids.len()
                || next.keys != old.keys || next.epochs.key != old.epochs.key { return Err(rejected()); }
        }
        Transition::Stop => {
            if !next.stopped || next.keys != old.keys || next.epochs.key != old.epochs.key { return Err(rejected()); }
        }
        Transition::Recover => {
            if next.stopped || next.epochs.key <= old.epochs.key || next.epochs.trust <= old.epochs.trust
                || next.keys.ids.ed25519 == old.keys.ids.ed25519 || next.keys.ids.ml_dsa_87 == old.keys.ids.ml_dsa_87
                || next.keys.ids.slh_dsa_sha2_256s == old.keys.ids.slh_dsa_sha2_256s { return Err(rejected()); }
        }
    }
    let current = now()?;
    if current < next.not_before || current >= next.expires_at { return Err(rejected()); }
    Ok(())
}
pub fn read_input(path: &Path, maximum: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut file = crate::native::open_regular_nofollow(path)?;
    let before = crate::native::file_identity(&file)?;
    let mut bytes = Vec::new();
    (&mut file).take(maximum as u64 + 1).read_to_end(&mut bytes).map_err(|_| rejected())?;
    if bytes.is_empty() || bytes.len() > maximum || crate::native::file_identity(&file)? != before { return Err(rejected()); }
    let current = crate::native::open_regular_nofollow(path)?;
    if crate::native::file_identity(&current)? != before { return Err(rejected()); }
    Ok(bytes)
}
fn admin_materials() -> Result<Materials, String> {
    crate::native::require_admin()?;
    let materials = installed_materials()?;
    if std::env::current_exe().map_err(|_| rejected())? != materials.config.custodian.path { return Err(rejected()); }
    let _ = pinned_bytes(&materials.config.custodian, false, 256 * 1024 * 1024)?;
    crate::native::protected_directory(&materials.config.private_directory, true)?;
    Ok(materials)
}

/// First enrollment is an exclusive directory publication; absence after enrollment never authorizes reset.
pub fn provision(signed_genesis: &Path) -> Result<(), String> {
    let materials = admin_materials()?;
    let bytes = read_input(signed_genesis, crate::profile::MAX_AUTHORITY_BYTES)?;
    let packet = signed_policy(&bytes, &materials)?;
    let p = &packet.policy;
    if p.transition != Transition::Provision || p.sequence != 1 || p.previous_sha512.is_some() || p.stopped { return Err(rejected()); }
    active(p)?;
    let destination = &materials.config.state_directory;
    let parent = crate::native::protected_directory(destination.parent().ok_or_else(rejected)?, false)?;
    let name = destination.file_name().ok_or_else(rejected)?;
    let pending = format!(".enrollment-{}", sha512(&bytes));
    let stage = match parent.dir().symlink_metadata(&pending) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() =>
            crate::native::protected_directory(&parent.path().join(&pending), false)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
            crate::native::create_directory(&parent, Path::new(&pending), false)?,
        _ => return Err(rejected()),
    };
    pending_file(&stage, Path::new("authority.lock"), b"KI-VOYNICH-AUTHORITY-LOCK-V1\n")?;
    pending_file(&stage, Path::new("current.json"), &bytes)?;
    crate::native::sync_directory(&stage)?;
    if installed_materials()?.commitment != materials.commitment { return Err(rejected()); }
    crate::native::publish_noreplace(&parent, Path::new(&pending), &parent, Path::new(name))
}

/// Issue a root-triple transition into the fixed private outbox; no candidate can choose a trust root or signer.
pub fn issue_policy(policy_path: &Path, output_name: &Path) -> Result<PathBuf, String> {
    crate::native::single_name(output_name)?;
    let lease = AuthorityLease::acquire(AuthorityMode::Admin)?;
    let bytes = read_input(policy_path, crate::profile::MAX_AUTHORITY_BYTES)?;
    let next: Policy = parse_canonical(&bytes)?;
    validate_policy(&next, &lease.materials)?;
    transition(&lease.policy, &lease.policy_sha512, &next)?;
    let roots = &lease.materials.config.root_secrets;
    let ed = pinned_bytes(&roots.ed25519, true, 64 * 1024)?;
    let ml = pinned_bytes(&roots.ml_dsa_87, true, 64 * 1024)?;
    let slh = pinned_bytes(&roots.slh_dsa_sha2_256s, true, 64 * 1024)?;
    let signed = signatures(&lease.materials.root.keys, &ed, &ml, Some(&slh),
        &context(RELEASE_SUITE, "authority-policy", &canonical(&next)?)?)?;
    let output = canonical(&SignedPolicy { policy: next, signatures: signed })?;
    let lock = crate::native::open_protected_file(&lease.materials.config.state_directory.join("authority.lock"), false, false)?;
    lock.try_lock_shared().map_err(|_| rejected())?;
    let current = crate::native::read_protected(&lease.materials.config.state_directory.join("current.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
    if sha512(&current) != lease.policy_sha512 || installed_materials()?.commitment != lease.materials.commitment { return Err(rejected()); }
    let outbox = crate::native::protected_directory(&lease.materials.config.outbox, true)?;
    crate::native::write_new(&outbox, output_name, &output, true, false)?;
    crate::native::sync_directory(&outbox)?;
    lock.unlock().map_err(|_| rejected())?;
    Ok(outbox.path().join(output_name))
}

/// Apply rotation, revocation, Stop or recovery atomically against the exact protected predecessor.
pub fn apply_policy(signed_next: &Path) -> Result<(), String> {
    let lease = AuthorityLease::acquire(AuthorityMode::Admin)?;
    let bytes = read_input(signed_next, crate::profile::MAX_AUTHORITY_BYTES)?;
    let next = signed_policy(&bytes, &lease.materials)?;
    transition(&lease.policy, &lease.policy_sha512, &next.policy)?;
    let state = crate::native::protected_directory(&lease.materials.config.state_directory, false)?;
    let lock = crate::native::open_protected_file(&state.path().join("authority.lock"), false, true)?;
    lock.try_lock().map_err(|_| rejected())?;
    let current = crate::native::read_protected(&state.path().join("current.json"), false, crate::profile::MAX_AUTHORITY_BYTES)?;
    if sha512(&current) != lease.policy_sha512 || installed_materials()?.commitment != lease.materials.commitment { return Err(rejected()); }
    let name = format!(".policy-{}.json", sha512(&bytes));
    pending_file(&state, Path::new(&name), &bytes)?;
    crate::native::replace_file(&state, Path::new(&name), Path::new("current.json"))?;
    lock.unlock().map_err(|_| rejected())?;
    Ok(())
}


fn pending_file(parent: &crate::native::ProtectedDirectory, name: &Path, bytes: &[u8]) -> Result<(), String> {
    match parent.dir().symlink_metadata(name) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            if crate::native::read_protected(&parent.path().join(name), false, crate::profile::MAX_AUTHORITY_BYTES)?.as_slice() != bytes {
                return Err(rejected());
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => crate::native::write_new(parent, name, bytes, false, false),
        _ => Err(rejected()),
    }
}

/// Explicit offline genesis production. This never changes or recreates the installed state.
pub fn issue_genesis(policy_path: &Path, output_name: &Path) -> Result<PathBuf, String> {
    crate::native::single_name(output_name)?;
    let materials = admin_materials()?;
    let parent = crate::native::protected_directory(materials.config.state_directory.parent().ok_or_else(rejected)?, false)?;
    match parent.dir().symlink_metadata(materials.config.state_directory.file_name().ok_or_else(rejected)?) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        _ => return Err(rejected()),
    }
    let bytes = read_input(policy_path, crate::profile::MAX_AUTHORITY_BYTES)?;
    let policy: Policy = parse_canonical(&bytes)?;
    validate_policy(&policy, &materials)?;
    if policy.transition != Transition::Provision || policy.sequence != 1 || policy.previous_sha512.is_some() || policy.stopped {
        return Err(rejected());
    }
    active(&policy)?;
    let roots = &materials.config.root_secrets;
    let ed = pinned_bytes(&roots.ed25519, true, 64 * 1024)?;
    let ml = pinned_bytes(&roots.ml_dsa_87, true, 64 * 1024)?;
    let slh = pinned_bytes(&roots.slh_dsa_sha2_256s, true, 64 * 1024)?;
    let sig = signatures(&materials.root.keys, &ed, &ml, Some(&slh), &context(RELEASE_SUITE, "authority-policy", &canonical(&policy)?)?)?;
    let packet = canonical(&SignedPolicy { policy, signatures: sig })?;
    if installed_materials()?.commitment != materials.commitment { return Err(rejected()); }
    let outbox = crate::native::protected_directory(&materials.config.outbox, true)?;
    crate::native::write_new(&outbox, output_name, &packet, true, false)?;
    crate::native::sync_directory(&outbox)?;
    Ok(outbox.path().join(output_name))
}

impl AuthorityLease {
    pub fn verify_release_retained(&self, statement: &[u8], attestation: &Value) -> Result<(), String> {
        let packet: Attestation = serde_json::from_value(attestation.clone()).map_err(|_| rejected())?;
        self.verify_statement("release", statement, &packet, Some(&sha512(statement)), true, true)
    }
}


/// Public bootstrap for a supervisor executable, resolved solely from the fixed installed root.
pub fn verified_custodian_path() -> Result<PathBuf, String> {
    let materials = installed_materials()?;
    let _ = pinned_bytes(&materials.config.custodian, false, 256 * 1024 * 1024)?;
    if installed_materials()?.commitment != materials.commitment { return Err(rejected()); }
    Ok(materials.config.custodian.path)
}


#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    schema: String, version: u32, scope: Scope, epochs: Epochs, policy_sha512: String,
    purpose: String, statement_sha256: String, statement_sha512: String, expires_at: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedApproval { approval: Approval, signatures: Signatures }
impl AuthorityLease {
    fn approve_checkpoint(&self, purpose: &str, statement: &[u8]) -> Result<(), String> {
        checkpoint_purpose(purpose)?;
        self.check_current()?;
        let role = if purpose == "release" { "release-candidate".to_owned() } else { format!("{purpose}-statement") };
        let exact_role = format!("{role}-{}", sha256(statement));
        if self.policy.policy.resources.contains_key(&exact_role) || self.policy.policy.resources.contains_key(&role) {
            let selected = if self.policy.policy.resources.contains_key(&exact_role) { &exact_role } else { &role };
            if self.read_resource(selected)? != statement { return Err(rejected()); }
            return Ok(());
        }
        if self.mode == AuthorityMode::Verify { return Err(rejected()); }
        let path = self.materials.config.approval_directory.join(&self.policy_sha512).join(format!("{purpose}-{}.json", sha512(statement)));
        let bytes = crate::native::read_protected(&path, true, crate::profile::MAX_AUTHORITY_BYTES)?;
        let packet: SignedApproval = parse_canonical(&bytes)?;
        let selected = &packet.approval;
        if selected.schema != "ki.voynich.statement-approval.v1" || selected.version != VERSION
            || selected.scope != *self.scope() || selected.epochs != self.epochs()
            || selected.policy_sha512 != self.policy_sha512 || selected.purpose != purpose
            || selected.statement_sha256 != sha256(statement) || selected.statement_sha512 != sha512(statement)
            || selected.expires_at > self.policy.policy.expires_at || now()? >= selected.expires_at { return Err(rejected()); }
        verify_signatures(&self.materials.root.keys, &context(RELEASE_SUITE, "statement-approval", &canonical(selected)?)?,
            &packet.signatures, true)?;
        self.check_current()
    }
}
/// Append an exact owner approval without altering policy epochs or accepting candidate-selected roots.
pub fn approve_statement(purpose: &str, statement_path: &Path) -> Result<PathBuf, String> {
    checkpoint_purpose(purpose)?;
    let lease = AuthorityLease::acquire(AuthorityMode::Admin)?;
    lease.check_current()?;
    let statement = read_input(statement_path, crate::profile::MAX_ARTIFACT_BYTES)?;
    let approval = Approval { schema: "ki.voynich.statement-approval.v1".into(), version: VERSION,
        scope: lease.scope().clone(), epochs: lease.epochs(), policy_sha512: lease.policy_sha512.clone(),
        purpose: purpose.into(), statement_sha256: sha256(&statement), statement_sha512: sha512(&statement),
        expires_at: lease.policy.policy.expires_at };
    let roots = &lease.materials.config.root_secrets;
    let ed = pinned_bytes(&roots.ed25519, true, 64 * 1024)?;
    let ml = pinned_bytes(&roots.ml_dsa_87, true, 64 * 1024)?;
    let slh = pinned_bytes(&roots.slh_dsa_sha2_256s, true, 64 * 1024)?;
    let sig = signatures(&lease.materials.root.keys, &ed, &ml, Some(&slh),
        &context(RELEASE_SUITE, "statement-approval", &canonical(&approval)?)?)?;
    let bytes = canonical(&SignedApproval { approval, signatures: sig })?;
    let parent = crate::native::protected_directory(&lease.materials.config.approval_directory, true)?;
    let directory = match parent.dir().symlink_metadata(&lease.policy_sha512) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() =>
            crate::native::protected_directory(&parent.path().join(&lease.policy_sha512), true)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
            crate::native::create_directory(&parent, Path::new(&lease.policy_sha512), true)?,
        _ => return Err(rejected()),
    };
    let name = format!("{purpose}-{}.json", sha512(&statement));
    let _guard = lease.publication_guard()?;
    match directory.dir().symlink_metadata(&name) {
        Ok(_) => {
            let old = crate::native::read_protected(&directory.path().join(&name), true, crate::profile::MAX_AUTHORITY_BYTES)?;
            let packet: SignedApproval = parse_canonical(&old)?;
            if packet.approval.policy_sha512 != lease.policy_sha512 || packet.approval.epochs != lease.epochs()
                || packet.approval.statement_sha512 != sha512(&statement) || packet.approval.purpose != purpose
                || packet.approval.expires_at <= now()? { return Err(rejected()); }
            verify_signatures(&lease.materials.root.keys,
                &context(RELEASE_SUITE, "statement-approval", &canonical(&packet.approval)?)?, &packet.signatures, true)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::native::write_new(&directory, Path::new(&name), &bytes, true, false)?;
            crate::native::sync_directory(&directory)?;
        }
        Err(_) => return Err(rejected()),
    }
    Ok(directory.path().join(name))
}
