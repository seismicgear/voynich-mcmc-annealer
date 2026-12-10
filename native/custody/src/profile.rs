//! Versioned post-quantum custody floor for Voynich releases, corpora and evidence.
pub const VERSION: u32 = 1;
pub const RELEASE_SUITE: &str = "KI-VOYNICH-ED25519-MLDSA87-SLHDSA-SHA2-256S-SHA512-V1";
pub const ARTIFACT_SUITE: &str = "KI-VOYNICH-ED25519-MLDSA87-SHA512-V1";
pub const ARCHIVE_SUITE: &str = "KI-VOYNICH-XWING-HKDF-SHA512-AES256GCM-V1";
pub const MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_AUTHORITY_BYTES: usize = 1024 * 1024;
pub const MAX_RELEASE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const ARCHIVE_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

pub fn context(suite: &str, purpose: &str, statement: &[u8]) -> Result<Vec<u8>, String> {
    if !matches!(suite, RELEASE_SUITE | ARTIFACT_SUITE | ARCHIVE_SUITE)
        || purpose.is_empty() || purpose.len() > 128 || purpose.chars().any(char::is_control)
        || statement.is_empty() || statement.len() > MAX_ARTIFACT_BYTES {
        return Err("Unsupported or oversized Voynich custody statement".into());
    }
    let mut bytes = b"KI-VOYNICH-CONTEXT-V1\0".to_vec();
    for field in [suite.as_bytes(), purpose.as_bytes(), statement] {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    Ok(bytes)
}
