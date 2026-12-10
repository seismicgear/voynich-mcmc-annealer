#!/usr/bin/env node
import tls from 'node:tls';
import https from 'node:https';
import { constants as cryptoConstants, createHash } from 'node:crypto';
import { constants as fileConstants } from 'node:fs';
import * as fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { crc32 } from 'node:zlib';
import custody from '../electron/custody.js';
import { verifyReleaseZip } from './release_zip.mjs';

const REPOSITORY = 'seismicgear/voynich-mcmc-annealer';
const API_HOST = 'api.github.com';
const UPLOAD_HOST = 'uploads.github.com';
const REQUIRED_GROUP = 'X25519MLKEM768';
const HANDSHAKE_MS = 15_000;

class PublicationError extends Error {}
function reject(message) {
  throw new PublicationError(message);
}

function provider() {
  if (process.versions.node !== '24.24.0') reject('Publisher requires the enrolled Node 24.24.0 runtime');
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(process.versions.openssl ?? '');
  if (!match || Number(match[1]) < 3 ||
      (Number(match[1]) === 3 && Number(match[2]) < 5)) {
    reject('The compiled OpenSSL provider does not meet the hybrid TLS floor');
  }
  for (const name of [
    'NODE_OPTIONS', 'NODE_DEBUG', 'NODE_DEBUG_NATIVE', 'NODE_EXTRA_CA_CERTS',
    'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_USE_ENV_PROXY', 'NODE_PATH',
    'SSLKEYLOGFILE', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'OPENSSL_CONF', 'OPENSSL_MODULES',
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
    'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
  ]) {
    if (process.env[name]) reject('Publisher runtime overrides and proxy configuration are forbidden');
  }
  if (process.execArgv.length !== 0) reject('Publisher runtime flags are not enrolled');
  const certificateAuthorities = tls.getCACertificates('bundled');
  if (!Array.isArray(certificateAuthorities) || certificateAuthorities.length === 0) {
    reject('The runtime has no bundled certificate authority store');
  }
  return tls.createSecureContext({
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: REQUIRED_GROUP,
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
    secureOptions: cryptoConstants.SSL_OP_NO_TICKET,
    ca: certificateAuthorities,
  });
}

async function hybridSocket(host, context, signal) {
  if (host !== API_HOST && host !== UPLOAD_HOST) reject('Publisher destination is not enrolled');
  if (signal.aborted) throw signal.reason;
  return new Promise((resolve, rejectPromise) => {
    let settled = false;
    const socket = tls.connect({
      host, port: 443, servername: host, secureContext: context,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      ecdhCurve: REQUIRED_GROUP, rejectUnauthorized: true,
      checkServerIdentity: tls.checkServerIdentity,
      ALPNProtocols: ['http/1.1'],
      enableTrace: false,
      handshakeTimeout: HANDSHAKE_MS,
    });
    const timer = setTimeout(() => fail(new Error('Hybrid TLS handshake deadline exceeded')), HANDSHAKE_MS);
    const abort = () => fail(signal.reason ?? new Error('Publication authority stopped'));
    function fail(error) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
      socket.destroy();
      rejectPromise(error);
    }
    signal.addEventListener('abort', abort, { once: true });
    socket.once('error', fail);
    socket.once('secureConnect', () => {
      try {
        const key = socket.getEphemeralKeyInfo();
        if (!socket.authorized || socket.authorizationError ||
            socket.getProtocol() !== 'TLSv1.3' || socket.isSessionReused() ||
            socket.alpnProtocol !== 'http/1.1' ||
            !key || key.type !== 'TLSGroup' || key.name !== REQUIRED_GROUP) {
          reject('The active connection did not negotiate the required fresh hybrid TLS group');
        }
        if (!socket.getFinished()?.length || !socket.getPeerFinished()?.length) {
          reject('The hybrid TLS handshake has not completed');
        }
        settled = true;
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
        socket.removeListener('error', fail);
        socket.on('error', () => {});
        resolve(socket);
      } catch (error) {
        fail(error);
      }
    });
  });
}


const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CONTROL_BYTES = 16 * 1024 * 1024;
const RESPONSE_BYTES = 4 * 1024 * 1024;
const CHUNK_BYTES = 65_536;
const MAX_MEMBERS = 65_536;
const MAX_ASSETS = 67;
const MAX_ASSET_BYTES = 2 * 1024 * 1024 * 1024 - 1;
const MAX_PUBLICATION_BYTES = 16 * 1024 * 1024 * 1024;
const MAX_REQUESTS = 512;
const NATIVE_MS = 300_000;
const REQUEST_MS = 45_000;
const UPLOAD_MS = 15 * 60_000;
const API_PREFIX = '/repos/' + REPOSITORY;
const PACKET_PATH = 'release/PQC_RELEASE.json';
const utf8 = new TextDecoder('utf-8', { fatal: true });
const operation = new AbortController();
let requestCount = 0;
let sentBytes = 0;
let activeRequests = 0;

function stopped() {
  if (operation.signal.aborted) reject('Current publication authority is no longer available');
}
function hex(value, length) {
  return typeof value === 'string' && value.length === length && /^[0-9a-f]+$/.test(value);
}
function integer(value, maximum) {
  return Number.isSafeInteger(value) && value >= 0 && value <= maximum;
}
function digest(data, algorithm) {
  return createHash(algorithm).update(data).digest('hex');
}
function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) reject('Control records require bounded integer numbers');
    return String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (!value || typeof value !== 'object') reject('Invalid control record value');
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}
function decode(data, maximum = CONTROL_BYTES, requireCanonical = false) {
  if (!Buffer.isBuffer(data) || data.length > maximum) reject('Control record exceeds its byte bound');
  let value;
  try { value = JSON.parse(utf8.decode(data)); }
  catch { reject('Control record is not valid UTF-8 JSON'); }
  if (requireCanonical && !Buffer.from(canonical(value)).equals(data)) reject('Control record is not canonical JSON');
  return value;
}
function same(left, right) { return canonical(left) === canonical(right); }
function relative(value) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value) > 1024 ||
      value.startsWith('/') || /[\x00-\x1f\x7f\\:<>"|?*]/.test(value)) {
    reject('Release inventory contains an invalid relative pathname');
  }
  for (const part of value.split('/')) {
    if (!part || part === '.' || part === '..' || Buffer.byteLength(part) > 255 ||
        /[. ]$/.test(part) || /^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)/i.test(part)) {
      reject('Release inventory contains an ambiguous pathname');
    }
  }
  return value;
}
function flatName(value) {
  relative(value);
  if (value.includes('/') || !/^[A-Za-z0-9][A-Za-z0-9._ -]*$/.test(value)) {
    reject('Release asset name cannot be preserved exactly by this publisher');
  }
  return value;
}
function absolute(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || /[\x00-\x1f]/.test(value)) {
    reject('Custody selected an invalid absolute path');
  }
  const normalized = path.resolve(value);
  if (normalized !== value) reject('Custody path is not normalized');
  return normalized;
}
function record(value) {
  if (!value || !integer(value.bytes, 8 * 1024 * 1024 * 1024) ||
      !hex(value.sha256, 64) || !hex(value.sha512, 128)) reject('Invalid admitted file identity');
  relative(value.path);
  if (value.mode !== undefined && !['100644', '100755'].includes(value.mode)) reject('Invalid admitted file mode');
  return value;
}
function identity(st, content = true) {
  const fields = ['dev', 'ino', 'mode', 'nlink'];
  if (content) fields.push('size', 'mtimeNs', 'ctimeNs');
  return fields.map(field => String(st[field])).join(':');
}
function samePath(a, b) {
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

class RetainedFile {
  static async open(filename, maximum = MAX_ASSET_BYTES) {
    const selected = absolute(path.resolve(filename));
    const ancestors = [];
    let cursor = path.dirname(selected);
    for (;;) {
      const st = await fs.lstat(cursor, { bigint: true });
      if (!st.isDirectory() || st.isSymbolicLink()) reject('Publication path traverses an indirect directory');
      ancestors.push([cursor, identity(st, false)]);
      const next = path.dirname(cursor);
      if (next === cursor) break;
      cursor = next;
      if (ancestors.length > 64) reject('Publication path exceeds its depth bound');
    }
    if (!samePath(await fs.realpath(selected), selected)) reject('Publication file resolves through an indirect path');
    const handle = await fs.open(selected, fileConstants.O_RDONLY | (fileConstants.O_NOFOLLOW ?? 0));
    try {
      const st = await handle.stat({ bigint: true });
      if (!st.isFile() || st.nlink !== 1n || st.size < 0n || st.size > BigInt(maximum)) {
        reject('Publication input is not a bounded single regular file');
      }
      const result = new RetainedFile(selected, handle, st, ancestors);
      await result.check();
      return result;
    } catch (error) {
      await handle.close();
      throw error;
    }
  }
  constructor(filename, handle, st, ancestors) {
    this.path = filename;
    this.handle = handle;
    this.size = Number(st.size);
    this.identity = identity(st);
    this.ancestors = ancestors;
  }
  async check() {
    stopped();
    const held = await this.handle.stat({ bigint: true });
    const visible = await fs.lstat(this.path, { bigint: true });
    if (!visible.isFile() || visible.isSymbolicLink() ||
        identity(held) !== this.identity || identity(visible) !== this.identity) {
      reject('Publication file changed after admission');
    }
    for (const [name, admitted] of this.ancestors) {
      const st = await fs.lstat(name, { bigint: true });
      if (!st.isDirectory() || st.isSymbolicLink() || identity(st, false) !== admitted) {
        reject('Publication directory changed after admission');
      }
    }
  }
  async read(offset, length) {
    if (!integer(offset, this.size) || !integer(length, CONTROL_BYTES) || offset + length > this.size) {
      reject('Publication read is outside its retained byte range');
    }
    await this.check();
    const data = Buffer.alloc(length);
    let used = 0;
    while (used < length) {
      const result = await this.handle.read(data, used, length - used, offset + used);
      if (!result.bytesRead) reject('Publication file ended before its admitted length');
      used += result.bytesRead;
    }
    await this.check();
    return data;
  }
  async hash(offset = 0, length = this.size) {
    if (!integer(offset, this.size) || !integer(length, this.size) || offset + length > this.size) {
      reject('Publication digest range is invalid');
    }
    const sha256 = createHash('sha256');
    const sha512 = createHash('sha512');
    let crc = 0;
    for (let position = 0; position < length; position += CHUNK_BYTES) {
      const block = await this.read(offset + position, Math.min(CHUNK_BYTES, length - position));
      sha256.update(block);
      sha512.update(block);
      crc = crc32(block, crc);
    }
    await this.check();
    return { bytes: length, sha256: sha256.digest('hex'), sha512: sha512.digest('hex'), crc };
  }
  async matches(expected) {
    record(expected);
    if (this.size !== expected.bytes) reject('Publication file length differs from its admitted inventory');
    const actual = await this.hash();
    if (actual.sha256 !== expected.sha256 || actual.sha512 !== expected.sha512) {
      reject('Publication file bytes differ from its admitted inventory');
    }
    return actual;
  }
  async close() { await this.handle.close(); }
}

async function nativeOnce(tool, args) {
  stopped();
  return new Promise((resolve, rejectPromise) => {
    const child = spawn(tool, args, {
      cwd: path.dirname(tool), env: custody.hostEnvironment(),
      stdio: ['ignore', 'pipe', 'pipe'], shell: false, windowsHide: true,
    });
    let size = 0;
    const chunks = [];
    let settled = false;
    const timer = setTimeout(() => finish(new PublicationError('Native release admission timed out')), NATIVE_MS);
    const abort = () => finish(new PublicationError('Native release admission was cancelled'));
    operation.signal.addEventListener('abort', abort, { once: true });
    function finish(error, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      operation.signal.removeEventListener('abort', abort);
      if (error) { child.kill(); rejectPromise(error); } else resolve(value);
    }
    child.stdout.on('data', block => {
      size += block.length;
      if (size > CONTROL_BYTES) finish(new PublicationError('Native release receipt exceeded its bound'));
      else chunks.push(block);
    });
    child.stderr.on('data', () => {});
    child.once('error', () => finish(new PublicationError('The installed custody helper is unavailable')));
    child.once('close', code => {
      if (code !== 0) return finish(new PublicationError('Current release custody denied publication'));
      try { finish(null, decode(Buffer.concat(chunks))); } catch (error) { finish(error); }
    });
  });
}

class NativeSession {
  static async open(tool, bundle) {
    const session = new NativeSession(tool, bundle);
    try {
      session.receipt = await session.line();
      const value = session.receipt;
      if (value?.schema !== 'ki.voynich.release-verify.v1' || value.version !== 1 ||
          value.retained !== false || absolute(value.bundle) !== bundle ||
          !hex(value.manifest_sha256, 64) || !hex(value.manifest_sha512, 128) ||
          !hex(value.packet_sha256, 64) || !hex(value.packet_sha512, 128)) {
        reject('Native release admission returned an invalid current receipt');
      }
      return session;
    } catch (error) { session.kill(); throw error; }
  }
  constructor(tool, bundle) {
    this.queue = Promise.resolve();
    this.lines = [];
    this.pending = null;
    this.buffer = Buffer.alloc(0);
    this.failed = null;
    this.closing = false;
    this.monitorTimer = null;
    this.child = spawn(tool, ['release-session', bundle], {
      cwd: path.dirname(tool), env: custody.hostEnvironment(),
      stdio: ['pipe', 'pipe', 'pipe'], shell: false, windowsHide: true,
    });
    this.child.stderr.on('data', () => {});
    this.child.stdin.on('error', () => this.fail());
    this.child.stdout.on('data', chunk => {
      if (this.buffer.length + chunk.length > CONTROL_BYTES + 1) return this.fail();
      this.buffer = Buffer.concat([this.buffer, chunk]);
      for (;;) {
        const end = this.buffer.indexOf(10);
        if (end < 0) break;
        let value;
        try { value = decode(this.buffer.subarray(0, end)); } catch { return this.fail(); }
        this.buffer = this.buffer.subarray(end + 1);
        if (this.pending) {
          const pending = this.pending;
          this.pending = null;
          clearTimeout(pending.timer);
          pending.resolve(value);
        } else {
          if (this.lines.length >= 1) return this.fail();
          this.lines.push(value);
        }
      }
    });
    this.child.once('error', () => this.fail());
    this.child.once('close', () => { if (!this.closing) this.fail(); });
    this.abort = () => this.kill();
    operation.signal.addEventListener('abort', this.abort, { once: true });
  }
  fail() {
    if (this.failed) return;
    this.failed = new PublicationError('Current native release authority rejected or ended the session');
    if (this.pending) {
      clearTimeout(this.pending.timer);
      this.pending.reject(this.failed);
      this.pending = null;
    }
    if (!this.closing) operation.abort(this.failed);
    this.child.kill();
  }
  line() {
    if (this.failed) return Promise.reject(this.failed);
    if (this.lines.length) return Promise.resolve(this.lines.shift());
    if (this.pending) return Promise.reject(new PublicationError('Native release protocol queue is full'));
    return new Promise((resolve, rejectPromise) => {
      this.pending = { resolve, reject: rejectPromise, timer: setTimeout(() => this.fail(), NATIVE_MS) };
    });
  }
  async raw(op) {
    if (this.failed) throw this.failed;
    const answer = this.line();
    this.child.stdin.write(JSON.stringify({ op }) + '\n', error => { if (error) this.fail(); });
    const value = await answer;
    if (!value || value.ok !== true || value.op !== op || Object.keys(value).length !== 2) {
      this.fail();
      throw this.failed;
    }
  }
  serial(action) {
    const next = this.queue.then(action);
    this.queue = next.catch(() => {});
    return next;
  }
  check() { return this.serial(() => this.raw('check')); }
  guard(action) {
    return this.serial(async () => {
      stopped();
      await this.raw('guard');
      try { return await action(); }
      finally { if (!this.failed) await this.raw('release'); }
    });
  }
  monitor() {
    const tick = async () => {
      if (this.closing || this.failed || operation.signal.aborted) return;
      try { await this.check(); } catch { this.fail(); return; }
      this.monitorTimer = setTimeout(tick, 10_000);
    };
    this.monitorTimer = setTimeout(tick, 10_000);
  }
  kill() {
    clearTimeout(this.monitorTimer);
    this.closing = true;
    if (this.pending) {
      clearTimeout(this.pending.timer);
      this.pending.reject(new PublicationError('Native release session closed'));
      this.pending = null;
    }
    operation.signal.removeEventListener('abort', this.abort);
    this.child.stdin.end();
    this.child.kill();
  }
  async close() {
    clearTimeout(this.monitorTimer);
    this.closing = true;
    if (!this.failed && !operation.signal.aborted) {
      try { await this.serial(() => this.raw('close')); } catch {}
    }
    this.kill();
  }
}


async function readAdmittedJson(bundle, name, expected) {
  const file = await RetainedFile.open(path.join(bundle, ...relative(name).split('/')), CONTROL_BYTES);
  try {
    await file.matches(expected);
    const data = await file.read(0, file.size);
    return { data, value: decode(data) };
  } finally { await file.close(); }
}

async function admittedManifest(session, sourceRevision) {
  const receipt = session.receipt;
  if (receipt.source_revision !== sourceRevision || !hex(receipt.source_revision, 40) ||
      !['windows', 'macos', 'linux'].includes(receipt.platform) ||
      !['x86_64', 'aarch64'].includes(receipt.architecture) ||
      !Array.isArray(receipt.files) || !Array.isArray(receipt.directories) ||
      receipt.files.length + receipt.directories.length > MAX_MEMBERS) {
    reject('Current release receipt has the wrong source, target or inventory');
  }
  const file = await RetainedFile.open(path.join(receipt.bundle, 'release', 'PQC_RELEASE.json'), CONTROL_BYTES);
  let packetBytes;
  try {
    packetBytes = await file.read(0, file.size);
    if (digest(packetBytes, 'sha256') !== receipt.packet_sha256 ||
        digest(packetBytes, 'sha512') !== receipt.packet_sha512) {
      reject('Current release packet differs from native admission');
    }
  } finally { await file.close(); }
  const packet = decode(packetBytes);
  if (packet?.schema !== 'ki.voynich.release.v1' || packet.version !== 1 ||
      typeof packet.manifest_json !== 'string' || typeof packet.attestation_json !== 'string') {
    reject('The native release packet has an invalid wire format');
  }
  const manifestBytes = Buffer.from(packet.manifest_json);
  if (manifestBytes.length > CONTROL_BYTES ||
      digest(manifestBytes, 'sha256') !== receipt.manifest_sha256 ||
      digest(manifestBytes, 'sha512') !== receipt.manifest_sha512 ||
      packet.manifest_sha256 !== receipt.manifest_sha256 ||
      packet.manifest_sha512 !== receipt.manifest_sha512) {
    reject('The release manifest differs from its native authenticated identity');
  }
  const manifest = decode(manifestBytes);
  if (manifest?.schema !== 'ki.voynich.release-candidate.v1' || manifest.version !== 1 ||
      !same(manifest.files, receipt.files) || !same(manifest.directories, receipt.directories) ||
      manifest.plan?.schema !== 'ki.voynich.release-plan.v1' || manifest.plan.version !== 1 ||
      manifest.plan.source_revision !== sourceRevision ||
      manifest.plan.platform !== receipt.platform || manifest.plan.architecture !== receipt.architecture) {
    reject('The release manifest and native inventory disagree');
  }
  const files = new Map();
  const spellings = new Set();
  let total = 0;
  for (const item of manifest.files) {
    record(item);
    if (!['100644', '100755'].includes(item.mode) || item.path === PACKET_PATH ||
        spellings.has(item.path.toLowerCase())) reject('Release inventory has an ambiguous file entry');
    files.set(item.path, item);
    spellings.add(item.path.toLowerCase());
    total += item.bytes;
    if (total > 64 * 1024 * 1024 * 1024) reject('Release inventory exceeds its byte bound');
  }
  for (const directory of manifest.directories) {
    relative(directory);
    if (spellings.has(directory.toLowerCase())) reject('Release inventory has an ambiguous directory entry');
    spellings.add(directory.toLowerCase());
  }
  if (total !== manifest.total_bytes || total !== receipt.bytes) reject('Release inventory byte total is inconsistent');
  await session.check();
  return { manifest, files, packetBytes, packetRecord: {
    path: PACKET_PATH, mode: '100644', bytes: packetBytes.length,
    sha256: receipt.packet_sha256, sha512: receipt.packet_sha512,
  } };
}

async function preparePublication(tool, outer, sourceRevision, sessions, retained) {
  const admitted = await admittedManifest(outer, sourceRevision);
  const plan = admitted.manifest.plan;
  if (!Array.isArray(plan.entrypoints) || plan.entrypoints.length !== 0 ||
      !Array.isArray(plan.installers) || plan.installers.length === 0 || plan.installers.length > 64 ||
      !Array.isArray(plan.smoke_evidence) || plan.smoke_evidence.length > 128) {
    reject('Publication requires the admitted outer installer bundle');
  }
  const inner = await NativeSession.open(tool, path.join(outer.receipt.bundle, 'admitted-backend'));
  sessions.push(inner);
  inner.monitor();
  const backend = await admittedManifest(inner, sourceRevision);
  if (inner.receipt.platform !== outer.receipt.platform || inner.receipt.architecture !== outer.receipt.architecture) {
    reject('The inner backend and outer installers target different platforms');
  }
  const innerRecord = admitted.files.get('admitted-backend/' + PACKET_PATH);
  if (!innerRecord || innerRecord.bytes !== backend.packetBytes.length ||
      innerRecord.sha256 !== inner.receipt.packet_sha256 || innerRecord.sha512 !== inner.receipt.packet_sha512) {
    reject('The installed outer bundle does not contain the admitted backend packet');
  }
  const smoke = {};
  for (const name of plan.smoke_evidence) {
    relative(name);
    if (!name.endsWith('.json')) continue;
    const expected = admitted.files.get(name);
    if (!expected) reject('Smoke evidence is absent from the authenticated inventory');
    const { value } = await readAdmittedJson(outer.receipt.bundle, name, expected);
    if (value?.schema !== 'ki.voynich.release-smoke.v1') continue;
    const check = value.check;
    if (value.version !== 1 || !['backend-loopback', 'desktop-shell'].includes(check) ||
        Object.hasOwn(smoke, check) || value.source_revision !== sourceRevision ||
        value.platform !== plan.platform || value.architecture !== plan.architecture ||
        value.backend_manifest_sha512 !== inner.receipt.manifest_sha512 ||
        value.status !== 'PASSED' || value.exit_code !== 0 || !Number.isInteger(value.exit_code)) {
      reject('Publication requires the exact completed backend and desktop smoke records');
    }
    smoke[check] = 'PASSED';
  }
  if (Object.keys(smoke).length !== 2) reject('The required actual smoke observations are absent');
  const output = path.join(ROOT, 'out', 'publish');
  const names = [];
  const assets = [];
  const usedNames = new Set();
  async function retain(name, expected) {
    flatName(name);
    if (usedNames.has(name.toLowerCase())) reject('Finalized release names collide');
    usedNames.add(name.toLowerCase());
    const file = await RetainedFile.open(path.join(output, name));
    retained.push(file);
    const value = await file.matches(expected);
    const asset = { path: name, bytes: value.bytes, sha256: value.sha256, sha512: value.sha512, file };
    names.push(name);
    assets.push(asset);
    return asset;
  }
  for (const selected of plan.installers) {
    relative(selected);
    const name = selected.slice('installers/'.length);
    if (!selected.startsWith('installers/') || name.includes('/')) reject('Installer output name is not flat');
    const expected = admitted.files.get(selected);
    if (!expected) reject('A selected installer is absent from the authenticated inventory');
    await retain(name, expected);
  }
  await retain('PQC_RELEASE.json', admitted.packetRecord);
  const container = flatName('VoynichWorkbench-' + plan.platform + '-' + plan.architecture + '-custody.zip');
  if (usedNames.has(container.toLowerCase())) reject('The receiver custody archive name collides');
  const zip = await RetainedFile.open(path.join(output, container));
  retained.push(zip);
  const zipIdentity = await verifyReleaseZip(zip, admitted.manifest.directories, admitted.manifest.files, admitted.packetRecord);
  if (zipIdentity.bytes !== zip.size || !hex(zipIdentity.sha256, 64) || !hex(zipIdentity.sha512, 128)) {
    reject('The receiver custody container did not produce a bounded exact identity');
  }
  names.push(container);
  usedNames.add(container.toLowerCase());
  assets.push({ path: container, bytes: zipIdentity.bytes, sha256: zipIdentity.sha256,
    sha512: zipIdentity.sha512, file: zip });
  const publication = await RetainedFile.open(path.join(output, 'publication.json'), CONTROL_BYTES);
  retained.push(publication);
  const publicationBytes = await publication.read(0, publication.size);
  const observation = decode(publicationBytes, CONTROL_BYTES, true);
  const expectedObservation = {
    schema: 'ki.voynich.publication.v1', version: 1,
    manifest_sha512: outer.receipt.manifest_sha512,
    backend_manifest_sha512: inner.receipt.manifest_sha512,
    source_revision: sourceRevision, platform: plan.platform, architecture: plan.architecture,
    smoke, mathematical_authority: false,
    files: assets.map(({ path: name, bytes, sha256, sha512 }) => ({ path: name, bytes, sha256, sha512 })),
  };
  if (!same(observation, expectedObservation)) reject('Final publication metadata differs from admitted bytes and observed outcomes');
  if (usedNames.has('publication.json')) reject('The publication receipt name collides');
  names.push('publication.json');
  assets.push({ path: 'publication.json', bytes: publication.size,
    sha256: digest(publicationBytes, 'sha256'), sha512: digest(publicationBytes, 'sha512'), file: publication });
  const visible = await fs.readdir(output, { withFileTypes: true });
  if (visible.length !== names.length || visible.some(item => !item.isFile() || item.isSymbolicLink() || !names.includes(item.name))) {
    reject('The finalized publication directory contains unselected artifacts');
  }
  if (assets.length > MAX_ASSETS || assets.reduce((sum, asset) => sum + asset.bytes, 0) > MAX_PUBLICATION_BYTES) {
    reject('The finalized publication exceeds its bounded release batch');
  }
  await inner.check();
  await outer.check();
  return { assets, admitted, observation, inner };
}

function accountBytes(length) {
  sentBytes += length;
  if (!Number.isSafeInteger(sentBytes) || sentBytes > MAX_PUBLICATION_BYTES + 64 * 1024 * 1024) {
    reject('Publication network egress budget exhausted');
  }
}
function boundedWrite(request, block, end = false) {
  return new Promise((resolve, rejectPromise) => {
    const timer = setTimeout(() => {
      request.destroy();
      rejectPromise(new PublicationError('Publication socket write deadline exceeded'));
    }, 5_000);
    function done(error) {
      clearTimeout(timer);
      if (error) rejectPromise(new PublicationError('Publication socket write failed'));
      else resolve();
    }
    if (end) request.end(block, done);
    else request.write(block, done);
  });
}

async function request(context, token, authority, host, method, target, options = {}) {
  stopped();
  if (++requestCount > MAX_REQUESTS || !['GET', 'POST'].includes(method) ||
      !target.startsWith(API_PREFIX + '/') || target.length > 4096 || /[\r\n#]/.test(target) ||
      (host !== API_HOST && host !== UPLOAD_HOST) ||
      (host === UPLOAD_HOST && (method !== 'POST' || !/^\/repos\/seismicgear\/voynich-mcmc-annealer\/releases\/[1-9][0-9]*\/assets\?/.test(target)))) {
    reject('Publication request exceeds its enrolled endpoint or request bound');
  }
  const body = options.body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(options.body));
  if (body.length > RESPONSE_BYTES || (method === 'GET' && body.length) ||
      (options.asset && (body.length || !integer(options.asset.bytes, MAX_ASSET_BYTES)))) {
    reject('Publication request body is outside its bound');
  }
  await authority.check();
  if (activeRequests >= 2) reject('Publication permits at most two active connections');
  activeRequests += 1;
  let socket;
  try { socket = await hybridSocket(host, context, operation.signal); }
  catch (error) { activeRequests -= 1; throw error; }
  let httpRequest;
  let timer;
  let responseResolve;
  let responseReject;
  let responseSettled = false;
  const outcome = new Promise((resolve, rejectPromise) => { responseResolve = resolve; responseReject = rejectPromise; });
  outcome.catch(() => {});
  function fail() {
    if (responseSettled) return;
    responseSettled = true;
    responseReject(new PublicationError('GitHub rejected or interrupted the bounded publication request'));
    httpRequest?.destroy();
    socket.destroy();
  }
  const abort = () => fail();
  operation.signal.addEventListener('abort', abort, { once: true });
  try {
    await authority.guard(async () => {
      stopped();
      // This is the first construction of HTTP credentials. The socket above is
      // already authorized, fresh TLS 1.3 with the actual negotiated TLSGroup.
      const headers = {
        Host: host,
        Authorization: 'Bearer ' + token,
        Accept: 'application/vnd.github+json',
        'Accept-Encoding': 'identity',
        'User-Agent': 'KI-Voynich-Custody-Publisher/1',
        'X-GitHub-Api-Version': '2026-03-10',
        'Content-Length': String(options.asset ? options.asset.bytes : body.length),
        'Content-Type': options.asset ? contentType(options.asset.path) : 'application/json',
        Connection: 'close',
      };
      // Omit agent entirely. agent:false creates an Agent and would discard
      // the security boundary established by this already-handshaken socket.
      httpRequest = https.request({
        hostname: host, port: 443, method, path: target,
        createConnection: () => socket, headers,
        maxHeaderSize: 16 * 1024, insecureHTTPParser: false,
      });
      httpRequest.strictContentLength = true;
      httpRequest.once('socket', assigned => { if (assigned !== socket) fail(); });
      httpRequest.once('error', fail);
      httpRequest.setTimeout(NATIVE_MS + 10_000, fail);
      timer = setTimeout(fail, options.asset ? UPLOAD_MS : REQUEST_MS);
      httpRequest.once('response', response => {
        if (response.statusCode !== (options.status ?? 200) ||
            (response.headers['content-encoding'] && response.headers['content-encoding'] !== 'identity')) {
          response.destroy();
          fail();
          return;
        }
        const declared = response.headers['content-length'];
        const length = declared === undefined ? null : (/^(0|[1-9][0-9]*)$/.test(declared) ? Number(declared) : NaN);
        if (length !== null && !integer(length, RESPONSE_BYTES)) {
          response.destroy();
          fail();
          return;
        }
        let bytes = 0;
        const chunks = [];
        response.on('data', block => {
          bytes += block.length;
          if (bytes > RESPONSE_BYTES || (length !== null && bytes > length)) {
            response.destroy();
            fail();
          } else chunks.push(block);
        });
        response.once('aborted', fail);
        response.once('error', fail);
        response.once('end', () => {
          if (responseSettled) return;
          if (!response.complete || (length !== null && bytes !== length)) return fail();
          try {
            const value = decode(Buffer.concat(chunks), RESPONSE_BYTES);
            responseSettled = true;
            responseResolve({ value, headers: response.headers });
          } catch { fail(); }
        });
      });
      if (options.asset) {
        httpRequest.flushHeaders();
      } else {
        accountBytes(body.length + 8192);
        await boundedWrite(httpRequest, body, true);
      }
    });
    if (options.asset) {
      const asset = options.asset;
      const sha256 = createHash('sha256');
      const sha512 = createHash('sha512');
      const lastOffset = Math.max(0, asset.bytes - Math.min(CHUNK_BYTES, asset.bytes));
      let offset = 0;
      accountBytes(8192);
      while (offset < lastOffset) {
        stopped();
        const block = await asset.file.read(offset, Math.min(CHUNK_BYTES, lastOffset - offset));
        sha256.update(block);
        sha512.update(block);
        accountBytes(block.length);
        await boundedWrite(httpRequest, block);
        offset += block.length;
      }
      const last = await asset.file.read(lastOffset, asset.bytes - lastOffset);
      sha256.update(last);
      sha512.update(last);
      if (sha256.digest('hex') !== asset.sha256 || sha512.digest('hex') !== asset.sha512) {
        reject('The exact upload stream differs from the admitted publication artifact');
      }
      await asset.file.check();
      if (options.beforeCommit) await options.beforeCommit();
      // A complete asset cannot be accepted before this last block and exact
      // Content-Length. The shared authority lock covers only this bounded send.
      await authority.guard(async () => {
        stopped();
        accountBytes(last.length);
        await boundedWrite(httpRequest, last, true);
      });
    }
    const result = await outcome;
    await authority.check();
    return result;
  } finally {
    clearTimeout(timer);
    operation.signal.removeEventListener('abort', abort);
    httpRequest?.destroy();
    socket.destroy();
    activeRequests -= 1;
  }
}

function contentType(name) {
  const extension = path.extname(name).toLowerCase();
  if (extension === '.json') return 'application/json';
  if (extension === '.zip') return 'application/zip';
  if (extension === '.gz') return 'application/gzip';
  return 'application/octet-stream';
}


function argumentsFromOwner() {
  const values = new Map();
  const args = process.argv.slice(2);
  if (args.length !== 6) reject('Expected --bundle, --tag and --source-revision');
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index];
    const value = args[index + 1];
    if (!['--bundle', '--tag', '--source-revision'].includes(name) || !value || values.has(name)) {
      reject('Publisher arguments must be exact, explicit and unique');
    }
    values.set(name, value);
  }
  const bundle = absolute(values.get('--bundle'));
  const tag = values.get('--tag');
  const sourceRevision = values.get('--source-revision');
  if (!hex(sourceRevision, 40) || typeof tag !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(tag) ||
      tag.includes('..') || tag.includes('//') || tag.endsWith('/') ||
      tag.split('/').some(part => part.startsWith('.') || part.endsWith('.') || part.endsWith('.lock'))) {
    reject('Publisher source and tag must be exact immutable selections');
  }
  const bindings = [
    ['GITHUB_REPOSITORY', REPOSITORY], ['GITHUB_REF_TYPE', 'tag'],
    ['GITHUB_REF_NAME', tag], ['GITHUB_SHA', sourceRevision],
  ];
  for (const [name, expected] of bindings) {
    if (process.env[name] && process.env[name] !== expected) reject('Workflow identity differs from the owner-selected release');
  }
  if (process.env.GITHUB_REF && process.env.GITHUB_REF !== 'refs/tags/' + tag) {
    reject('Workflow ref differs from the exact owner-selected tag');
  }
  return { bundle, tag, sourceRevision };
}

function makeClient(context, token, authority) {
  return {
    async get(target) { return request(context, token, authority, API_HOST, 'GET', target); },
    async create(target, body) {
      return request(context, token, authority, API_HOST, 'POST', target, { body, status: 201 });
    },
    async upload(releaseId, asset, beforeCommit) {
      const target = API_PREFIX + '/releases/' + releaseId + '/assets?' +
        new URLSearchParams({ name: asset.path, label: assetLabel(asset) }).toString();
      return request(context, token, authority, UPLOAD_HOST, 'POST', target,
        { asset, beforeCommit, status: 201 });
    },
  };
}

async function sourceBinding(client, tag, sourceRevision) {
  const { value: reference } = await client.get(API_PREFIX + '/git/ref/tags/' + encodeURIComponent(tag));
  if (!reference || reference.ref !== 'refs/tags/' + tag ||
      !reference.object || !hex(reference.object.sha, 40)) reject('The exact release tag is unavailable');
  let selected = reference.object;
  const visited = new Set();
  for (let depth = 0; selected.type === 'tag'; depth += 1) {
    if (depth >= 8 || visited.has(selected.sha)) reject('Annotated release tag nesting exceeds its bound');
    visited.add(selected.sha);
    const { value } = await client.get(API_PREFIX + '/git/tags/' + selected.sha);
    if (!value || value.sha !== selected.sha || !value.object || !hex(value.object.sha, 40)) {
      reject('Annotated release tag has an invalid target');
    }
    selected = value.object;
  }
  if (selected.type !== 'commit' || selected.sha !== sourceRevision) {
    reject('The release tag does not select the authenticated source revision');
  }
  const { value: branch } = await client.get(API_PREFIX + '/git/ref/heads/release/consolidated');
  if (branch?.ref !== 'refs/heads/release/consolidated' ||
      branch.object?.type !== 'commit' || !hex(branch.object.sha, 40)) {
    reject('The mandated release branch is unavailable');
  }
  if (branch.object.sha !== sourceRevision) {
    const { value } = await client.get(API_PREFIX + '/compare/' + sourceRevision + '...' + branch.object.sha);
    if (value?.base_commit?.sha !== sourceRevision || value.merge_base_commit?.sha !== sourceRevision ||
        !['ahead', 'identical'].includes(value.status) || value.behind_by !== 0) {
      reject('The selected source is outside the current mandated release branch history');
    }
  }
}

function draftBody(options, publication, receipt) {
  const inventory = publication.assets.map(({ path: name, bytes, sha256, sha512 }) => ({ path: name, bytes, sha256, sha512 }));
  const marker = {
    schema: 'ki.voynich.draft-publication.v1', version: 1,
    repository: REPOSITORY, tag: options.tag, source_revision: options.sourceRevision,
    manifest_sha512: receipt.manifest_sha512, packet_sha512: receipt.packet_sha512,
    publication_sha512: digest(Buffer.from(canonical(inventory)), 'sha512'),
    mathematical_authority: false,
  };
  return 'Owner approval is required before this draft is published.\n\n' +
    'The attached installers, release packet, complete receiver custody archive and publication receipt retain their authenticated source identity.\n\n' +
    '<!-- ' + canonical(marker) + ' -->';
}

function draftIdentity(value, options, body, id = null) {
  if (!value || !Number.isSafeInteger(value.id) || value.id <= 0 ||
      (id !== null && value.id !== id) || value.tag_name !== options.tag ||
      value.target_commitish !== options.sourceRevision || value.name !== options.tag ||
      value.draft !== true || value.prerelease !== false || value.published_at !== null ||
      value.body !== body || value.immutable === true) {
    reject('Existing release is published or differs from this exact owner-approved draft');
  }
  return value.id;
}
async function currentDraft(client, id, options, body) {
  const { value } = await client.get(API_PREFIX + '/releases/' + id);
  draftIdentity(value, options, body, id);
  return value;
}
async function selectDraft(client, options, body) {
  let found = null;
  let complete = false;
  for (let page = 1; page <= 10; page += 1) {
    const { value, headers } = await client.get(API_PREFIX + '/releases?per_page=100&page=' + page);
    if (!Array.isArray(value) || value.length > 100) reject('GitHub returned an invalid bounded release listing');
    for (const item of value) {
      if (item?.tag_name !== options.tag) continue;
      if (found) reject('The selected tag has multiple release records');
      draftIdentity(item, options, body);
      found = item;
    }
    const next = typeof headers.link === 'string' && /;\s*rel="next"/.test(headers.link);
    if (!next && value.length < 100) { complete = true; break; }
    if (!next && value.length === 100) {
      // An explicit empty next page avoids treating a full page as proof of EOF.
      continue;
    }
  }
  if (!complete) reject('Release discovery exceeded its bounded page count');
  if (found) return found.id;
  await sourceBinding(client, options.tag, options.sourceRevision);
  const { value } = await client.create(API_PREFIX + '/releases', {
    tag_name: options.tag, target_commitish: options.sourceRevision,
    name: options.tag, body, draft: true, prerelease: false, generate_release_notes: false,
  });
  const id = draftIdentity(value, options, body);
  await sourceBinding(client, options.tag, options.sourceRevision);
  return id;
}
function assetLabel(asset) { return 'ki.voynich.sha512:' + asset.sha512; }
function assetIdentity(value, expected) {
  if (!value || !Number.isSafeInteger(value.id) || value.id <= 0 ||
      value.name !== expected.path || value.size !== expected.bytes || value.state !== 'uploaded' ||
      value.digest !== 'sha256:' + expected.sha256 || value.label !== assetLabel(expected)) {
    reject('Existing release asset differs from the exact admitted artifact; no asset was replaced');
  }
}
async function listAssets(client, id, expected) {
  const selected = new Map(expected.map(asset => [asset.path, asset]));
  const found = new Map();
  const { value, headers } = await client.get(API_PREFIX + '/releases/' + id + '/assets?per_page=100&page=1');
  if (!Array.isArray(value) || value.length > MAX_ASSETS ||
      (typeof headers.link === 'string' && /;\s*rel="next"/.test(headers.link))) {
    reject('Existing draft assets exceed the selected bounded inventory');
  }
  for (const asset of value) {
    const match = selected.get(asset?.name);
    if (!match || found.has(asset.name)) reject('Existing draft contains an unrelated or duplicate asset');
    assetIdentity(asset, match);
    found.set(asset.name, asset);
  }
  return found;
}

async function main() {
  const context = provider();
  const options = argumentsFromOwner();
  let token = process.env.GITHUB_TOKEN;
  delete process.env.GITHUB_TOKEN;
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096 || /[^\x21-\x7e]/.test(token)) {
    reject('A bounded GitHub publication token is required');
  }
  const sessions = [];
  const retained = [];
  const deadline = setTimeout(() => operation.abort(new PublicationError('Draft publication deadline exceeded')), 60 * 60_000);
  const cancel = () => operation.abort(new PublicationError('Draft publication cancelled'));
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  try {
    const tool = await custody.installedExecutable('', false);
    const resolved = await nativeOnce(tool, ['release-resolve', options.bundle]);
    if (resolved?.schema !== 'ki.voynich.release-resolve.v1' || resolved.version !== 1 ||
        !hex(resolved.manifest_sha512, 128)) reject('The selected release has no current protected installed copy');
    const installed = absolute(resolved.installed_bundle);
    const authority = await NativeSession.open(tool, installed);
    sessions.push(authority);
    if (authority.receipt.manifest_sha512 !== resolved.manifest_sha512) reject('Installed release changed during resolution');
    authority.monitor();
    const publication = await preparePublication(tool, authority, options.sourceRevision, sessions, retained);
    const client = makeClient(context, token, authority);
    await sourceBinding(client, options.tag, options.sourceRevision);
    const body = draftBody(options, publication, authority.receipt);
    const id = await selectDraft(client, options, body);
    await currentDraft(client, id, options, body);
    let assets = await listAssets(client, id, publication.assets);
    // One streaming asset plus one bounded control request keeps the entire
    // publisher within two connections, including final current-draft checks.
    for (const asset of publication.assets) {
      stopped();
      if (assets.has(asset.path)) continue;
      await sourceBinding(client, options.tag, options.sourceRevision);
      await currentDraft(client, id, options, body);
      await publication.inner.check();
      await asset.file.check();
      const { value } = await client.upload(id, asset, async () => {
        await sourceBinding(client, options.tag, options.sourceRevision);
        await currentDraft(client, id, options, body);
        await publication.inner.check();
      });
      assetIdentity(value, asset);
      await currentDraft(client, id, options, body);
      assets.set(asset.path, value);
    }
    await sourceBinding(client, options.tag, options.sourceRevision);
    await currentDraft(client, id, options, body);
    assets = await listAssets(client, id, publication.assets);
    if (assets.size !== publication.assets.length) reject('The draft does not contain the exact complete publication set');
    for (const file of retained) await file.check();
    await publication.inner.check();
    await authority.check();
    await authority.guard(async () => {
      process.stdout.write(JSON.stringify({
        schema: 'ki.voynich.draft-staged.v1', version: 1,
        state: 'DRAFT_AWAITING_OWNER_APPROVAL', repository: REPOSITORY,
        release_id: id, tag: options.tag, source_revision: options.sourceRevision,
        manifest_sha512: authority.receipt.manifest_sha512,
        files: publication.assets.map(asset => asset.path),
      }) + '\n');
    });
  } catch (error) {
    operation.abort(error);
    throw error;
  } finally {
    clearTimeout(deadline);
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
    for (const session of sessions.reverse()) await session.close();
    for (const file of retained.reverse()) { try { await file.close(); } catch {} }
    token = '';
  }
}

main().catch(error => {
  const message = error instanceof PublicationError ? error.message : 'Draft publication stopped at the authenticated custody boundary';
  process.stderr.write(message + '\n');
  process.exitCode = 1;
});
