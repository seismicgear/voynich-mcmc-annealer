//! Independently installed native custody. Candidate documents never enroll roots.
#![deny(unsafe_op_in_unsafe_fn)]
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use voynich_custody::{authority, native, release, wire};

fn usage() -> &'static str {
    "voynich-custodian provision SIGNED_GENESIS\n\
voynich-custodian authority-issue-genesis POLICY OUTPUT_NAME\n\
voynich-custodian authority-issue POLICY OUTPUT_NAME\n\
voynich-custodian authority-apply SIGNED_POLICY\n\
voynich-custodian statement-approve PURPOSE INPUT\n\
voynich-custodian statement-sign PURPOSE\n\
voynich-custodian statement-session PURPOSE\n\
voynich-custodian backend-session EXECUTABLE\n\
voynich-custodian release-session BUNDLE\n\
voynich-custodian release-build BUNDLE PLAN OUTPUT\n\
voynich-custodian release-seal BUNDLE CANDIDATE\n\
voynich-custodian release-install BUNDLE\n\
voynich-custodian release-resolve BUNDLE\n\
voynich-custodian release-verify BUNDLE [--retained]\n\
voynich-custodian release-launch INSTALLED_BUNDLE ENTRY -- ARG...\n\
voynich-custodian archive seal|restore|migrate|verify REPOSITORY PLAN\n\
voynich-custodian archive-plan-source PLAN\n\
voynich-custodian archive-stage PLAN\n\
voynich-custodian archive-stage-discard PLAN VERSION_SHA512\n\
voynich-custodian archive-stage-read REPOSITORY PLAN"
}
fn error() -> String { "Invalid custody request or rejected current authority".into() }
fn path(value: &OsStr) -> Result<PathBuf, String> { native::absolute_argument(Path::new(value)) }
fn text(value: &OsStr) -> Result<&str, String> { value.to_str().ok_or_else(error) }
fn emit<T: Serialize>(value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|_| error())?;
    let mut out = std::io::stdout().lock();
    out.write_all(&bytes).and_then(|_| out.write_all(b"\n"))
        .and_then(|_| out.flush()).map_err(|_| error())
}
fn retained(arguments: &[OsString], count: usize) -> Result<bool, String> {
    if arguments.len() == count { Ok(false) }
    else if arguments.len() == count + 1 && arguments[count] == "--retained" { Ok(true) }
    else { Err(error()) }
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8;16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len()*2);
    for byte in bytes { out.push(char::from(DIGITS[(byte>>4) as usize])); out.push(char::from(DIGITS[(byte&15) as usize])); }
    out
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementRequest {
    schema: String, version: u32, purpose: String, bytes: usize,
    sha256: String, sha512: String, attestation: Option<Value>, retained: bool,
}
fn statement_request(input: &mut impl Read, purpose: &str) -> Result<(StatementRequest, Vec<u8>), String> {
    let mut prefix = [0u8;4];
    input.read_exact(&mut prefix).map_err(|_| error())?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > voynich_custody::profile::MAX_AUTHORITY_BYTES { return Err(error()); }
    let mut header = vec![0u8;length]; input.read_exact(&mut header).map_err(|_| error())?;
    let request: StatementRequest = serde_json::from_value(wire::parse_json(&header)?).map_err(|_| error())?;
    if request.schema != "ki.voynich.statement-request.v1" || request.version != 1 || request.purpose != purpose
        || !matches!(purpose,"research-evidence"|"corpus-checkpoint") || request.bytes == 0
        || request.bytes > voynich_custody::profile::MAX_ARTIFACT_BYTES { return Err(error()); }
    let mut statement = vec![0u8;request.bytes];
    input.read_exact(&mut statement).map_err(|_| error())?;
    if hex(&Sha256::digest(&statement)) != request.sha256 || hex(&Sha512::digest(&statement)) != request.sha512 {
        return Err(error());
    }
    // Parse for bounds and duplicate keys; signatures cover the original bytes, never a re-encoding.
    let _ = wire::parse_json(&statement)?;
    Ok((request,statement))
}
enum Session {
    Checkpoint(authority::CheckpointSession),
    Backend(release::BackendSession),
    Release(release::ReleaseSession),
}
impl Session {
    fn check_current(&self) -> Result<(),String> { match self {
        Self::Checkpoint(session) => session.check_current(),
        Self::Backend(session) => session.check_current(),
        Self::Release(session) => session.check_current(),
    }}
    fn guard(&self) -> Result<authority::PublicationGuard,String> { match self {
        Self::Checkpoint(session) => session.publication_guard(),
        Self::Backend(session) => session.publication_guard(),
        Self::Release(session) => session.publication_guard(),
    }}
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionOperation { op: String }
fn session_loop(session: Session, input: &mut impl BufRead) -> Result<(), String> {
    let mut held: Option<authority::PublicationGuard> = None;
    loop {
        let mut line = Vec::new();
        let count = (&mut *input).take(4097).read_until(b'\n', &mut line).map_err(|_| error())?;
        if count == 0 { return Ok(()); }
        if count > 4096 || line.last() != Some(&b'\n') { return Err(error()); }
        let operation: SessionOperation = serde_json::from_value(wire::parse_json(&line)?).map_err(|_| error())?;
        match operation.op.as_str() {
            "check" => { session.check_current()?; emit(&json!({"ok":true,"op":"check"}))?; }
            "guard" if held.is_none() => {
                held = Some(session.guard()?);
                emit(&json!({"ok":true,"op":"guard"}))?;
            }
            "release" if held.is_some() => {
                // Drop only after the caller reports its bounded publication is complete.
                held.take();
                emit(&json!({"ok":true,"op":"release"}))?;
            }
            "close" if held.is_none() => { emit(&json!({"ok":true,"op":"close"}))?; return Ok(()); }
            _ => return Err(error()),
        }
    }
}
fn archive_source(plan: &Path) -> Result<(), String> {
    let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
    let selected = lease.resource("archive-plan")?;
    if selected.path != plan { return Err(error()); }
    let bytes = lease.read_resource("archive-plan")?;
    let supplied = authority::read_input(plan, voynich_custody::profile::MAX_AUTHORITY_BYTES)?;
    if bytes != supplied { return Err(error()); }
    let policy = lease.archive_policy()?;
    let _guard = lease.publication_guard()?;
    emit(&json!({"schema":"ki.voynich.archive-plan-source.v1","version":1,
        "source_root":policy.source_root,"sha256":selected.sha256,"sha512":selected.sha512}))
}
fn execute(arguments: &[OsString]) -> Result<i32, String> {
    let Some(command) = arguments.first() else { return Err(error()); };
    let command = text(command)?;
    if !matches!(command, "--help" | "help") &&
        std::env::current_exe().map_err(|_| error())? != authority::verified_custodian_path()? { return Err(error()); }
    match command {
        "--help" | "help" if arguments.len() == 1 => { println!("{}",usage()); Ok(0) }
        "provision" if arguments.len() == 2 => {
            authority::provision(&path(&arguments[1])?)?; emit(&json!({"enrolled":true}))?; Ok(0)
        }
        "authority-issue-genesis" if arguments.len() == 3 => {
            let output = authority::issue_genesis(&path(&arguments[1])?,Path::new(&arguments[2]))?;
            emit(&json!({"signed_policy":output}))?; Ok(0)
        }
        "authority-issue" if arguments.len() == 3 => {
            let output = authority::issue_policy(&path(&arguments[1])?,Path::new(&arguments[2]))?;
            emit(&json!({"signed_policy":output}))?; Ok(0)
        }
        "authority-apply" if arguments.len() == 2 => {
            authority::apply_policy(&path(&arguments[1])?)?; emit(&json!({"applied":true}))?; Ok(0)
        }
        "statement-approve" if arguments.len() == 3 => {
            let output = authority::approve_statement(text(&arguments[1])?,&path(&arguments[2])?)?;
            emit(&json!({"approval":output}))?; Ok(0)
        }
        "statement-sign" if arguments.len() == 2 => {
            let purpose = text(&arguments[1])?;
            let mut input = std::io::stdin().lock();
            let (request,statement) = statement_request(&mut input,purpose)?;
            if request.attestation.is_some() || request.retained { return Err(error()); }
            let mut trailing = [0u8;1];
            if input.read(&mut trailing).map_err(|_| error())? != 0 { return Err(error()); }
            let packet = authority::sign_checkpoint(purpose,&statement)?;
            let session = authority::CheckpointSession::open(purpose,&statement,&packet,false)?;
            let _guard = session.publication_guard()?;
            emit(&packet)?; Ok(0)
        }
        "statement-session" if arguments.len() == 2 => {
            let purpose = text(&arguments[1])?;
            let mut input = std::io::stdin().lock();
            let (request,statement) = statement_request(&mut input,purpose)?;
            let packet = request.attestation.as_ref().ok_or_else(error)?;
            let session = authority::CheckpointSession::open(purpose,&statement,packet,request.retained)?;
            emit(&json!({"schema":"ki.voynich.statement-lease.v1","version":1,"purpose":purpose,
                "statement_sha512":session.statement_sha512(),"retained":session.retained()}))?;
            session_loop(Session::Checkpoint(session),&mut input)?; Ok(0)
        }
        "backend-session" if arguments.len() == 2 => {
            let session = release::BackendSession::open(&path(&arguments[1])?)?;
            emit(&session.outcome())?;
            session_loop(Session::Backend(session),&mut std::io::stdin().lock())?; Ok(0)
        }
        "release-session" if arguments.len() == 2 => {
            let session = release::ReleaseSession::open(&path(&arguments[1])?)?;
            emit(&session.outcome())?;
            session_loop(Session::Release(session),&mut std::io::stdin().lock())?; Ok(0)
        }
        "release-build" if arguments.len() == 4 => {
            let output = release::build_candidate(&path(&arguments[1])?,&path(&arguments[2])?,&path(&arguments[3])?)?;
            emit(&json!({"candidate":output}))?; Ok(0)
        }
        "release-seal" if arguments.len() == 3 => {
            let output = release::seal(&path(&arguments[1])?,&path(&arguments[2])?)?;
            emit(&json!({"release":output}))?; Ok(0)
        }
        "release-install" if arguments.len() == 2 => { emit(&release::install(&path(&arguments[1])?)?)?; Ok(0) }
        "release-resolve" if arguments.len() == 2 => { emit(&release::resolve(&path(&arguments[1])?)?)?; Ok(0) }
        "release-verify" if (2..=3).contains(&arguments.len()) => {
            emit(&release::verify(&path(&arguments[1])?,retained(arguments,2)?)?)?; Ok(0)
        }
        "__release-supervise" if arguments.len() >= 5 && arguments[4] == "--" => {
            let parent: u32 = text(&arguments[1])?.parse().map_err(|_| error())?;
            let watch = native::begin_supervision(parent)?;
            release::launch_supervised(&path(&arguments[2])?,text(&arguments[3])?,&arguments[5..],&watch)
        }
        "release-launch" if arguments.len() >= 4 && arguments[3] == "--" => {
            native::require_unprivileged()?;
            release::launch(&path(&arguments[1])?,text(&arguments[2])?,&arguments[4..])
        }
        "archive" if arguments.len() == 4 => {
            let operation = text(&arguments[1])?;
            if !matches!(operation,"seal"|"restore"|"migrate"|"verify") { return Err(error()); }
            let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
            let outcome = voynich_custody::archive::execute_archive(operation,&path(&arguments[2])?,&path(&arguments[3])?,&lease)?;
            emit(&outcome)?; Ok(0)
        }
        "archive-plan-source" if arguments.len() == 2 => { archive_source(&path(&arguments[1])?)?; Ok(0) }
        "archive-stage" if arguments.len() == 2 => {
            let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
            let source = voynich_custody::archive::stage_archive_input(&path(&arguments[1])?,&lease,&mut std::io::stdin().lock())?;
            emit(&json!({"schema":"ki.voynich.archive-stage.v1","version":1,"source_root":source}))?; Ok(0)
        }
        "archive-stage-discard" if arguments.len() == 3 => {
            let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
            voynich_custody::archive::discard_archive_input(&path(&arguments[1])?,text(&arguments[2])?,&lease)?;
            emit(&json!({"discarded":true}))?; Ok(0)
        }
        "archive-stage-read" if arguments.len() == 3 => {
            let lease = authority::AuthorityLease::acquire(authority::AuthorityMode::Custody)?;
            voynich_custody::archive::stream_restored_archive(&path(&arguments[1])?,&path(&arguments[2])?,&lease,&mut std::io::stdout().lock())?;
            Ok(0)
        }
        _ => Err(error()),
    }
}
fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).take(130).collect();
    let result = if arguments.len() > 128 { Err(error()) } else { execute(&arguments) };
    match result {
        Ok(code) => std::process::exit(code),
        // Protocol errors never print candidate input or private custody values.
        Err(_) => { eprintln!("{}",error()); std::process::exit(1); }
    }
}
