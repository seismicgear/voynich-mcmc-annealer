// Admission for the one stored ZIP format emitted by release_bundle.py.
// The caller retains a no-follow descriptor and the current native release lease.
const MAX_MEMBERS = 16384;
const FILE_BYTES = 8 * 1024 * 1024 * 1024;
const BUNDLE_BYTES = 64 * 1024 * 1024 * 1024;
const PACKET_BYTES = 16 * 1024 * 1024;
const ZIP64_LIMIT = 0x7fffffff;
const UINT32_MAX = 0xffffffff;
const PACKET_PATH = 'release/PQC_RELEASE.json';

function reject() {
  throw new Error('The portable release container differs from the admitted native inventory');
}
function integer(value, maximum) {
  return Number.isSafeInteger(value) && value >= 0 && value <= maximum;
}
function hex(value, length) {
  return typeof value === 'string' && value.length === length && /^[0-9a-f]+$/.test(value);
}
function relative(value) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value) > 1024 ||
      value.startsWith('/') || /[\x00-\x1f\x7f\\:<>"|?*]/.test(value)) reject();
  const parts = value.split('/');
  if (parts.length > 48) reject();
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || Buffer.byteLength(part) > 255 ||
        /[. ]$/.test(part) || /^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)/i.test(part)) reject();
  }
  // Reject unpaired UTF-16 surrogates before encoding the exact native UTF-8 name.
  if (Buffer.from(value, 'utf8').toString('utf8') !== value) reject();
  return value;
}
function record(value, maximum = FILE_BYTES) {
  if (!value || typeof value !== 'object' || !integer(value.bytes, maximum) ||
      !hex(value.sha256, 64) || !hex(value.sha512, 128) ||
      !['100644', '100755'].includes(value.mode)) reject();
  relative(value.path);
  return value;
}
function inventory(directories, files, packetRecord) {
  if (!Array.isArray(directories) || !Array.isArray(files) || !files.length ||
      directories.length + files.length > MAX_MEMBERS) reject();
  record(packetRecord, PACKET_BYTES);
  if (packetRecord.path !== PACKET_PATH || packetRecord.mode !== '100644' || !packetRecord.bytes) reject();
  const names = new Set();
  const directoryNames = new Set();
  const entries = [];
  let prior = null;
  for (const name of directories) {
    relative(name);
    const encoded = Buffer.from(name, 'utf8');
    if (names.has(name) || (prior && Buffer.compare(prior, encoded) >= 0)) reject();
    prior = encoded;
    names.add(name);
    directoryNames.add(name);
    entries.push({ path: name + '/', directory: true, mode: '040755', bytes: 0, forceZip64: false });
  }
  prior = null;
  let total = 0;
  for (const value of files) {
    record(value);
    const encoded = Buffer.from(value.path, 'utf8');
    if (value.path === PACKET_PATH || names.has(value.path) ||
        (prior && Buffer.compare(prior, encoded) >= 0)) reject();
    prior = encoded;
    names.add(value.path);
    total += value.bytes;
    if (!integer(total, BUNDLE_BYTES)) reject();
    entries.push({ ...value, directory: false, forceZip64: true });
  }
  if (names.has(PACKET_PATH) || !directoryNames.has('release')) reject();
  names.add(PACKET_PATH);
  entries.push({ ...packetRecord, directory: false, forceZip64: false });
  for (const name of names) {
    const slash = name.lastIndexOf('/');
    if (slash >= 0 && !directoryNames.has(name.slice(0, slash))) reject();
  }
  for (const entry of entries) {
    entry.name = Buffer.from(entry.path, 'utf8');
    entry.flags = /[^\x00-\x7f]/.test(entry.path) ? 0x0800 : 0;
    entry.external = (Number.parseInt(entry.mode, 8) * 65536) >>> 0;
  }
  return { entries, payloadBytes: total + packetRecord.bytes };
}
function wide(bytes, offset, maximum) {
  const value = bytes.readBigUInt64LE(offset);
  if (value > BigInt(maximum)) reject();
  return Number(value);
}
function zip64(extra, values) {
  if (!values.length) {
    if (extra.length !== 0) reject();
    return;
  }
  if (extra.length !== 4 + values.length * 8 ||
      extra.readUInt16LE(0) !== 1 || extra.readUInt16LE(2) !== values.length * 8) reject();
  for (let i = 0; i < values.length; i++) {
    if (wide(extra, 4 + 8 * i, BUNDLE_BYTES + 128 * 1024 * 1024) !== values[i]) reject();
  }
}

/**
 * Admit the exact current native inventory and packet within the finalizer's ZIP.
 * file supplies size/read/hash/check over one retained descriptor; no extraction
 * or untrusted ZIP metadata can select a filesystem destination.
 */
export async function verifyReleaseZip(file, directories, files, packetRecord) {
  if (!file || typeof file.read !== 'function' || typeof file.hash !== 'function' ||
      typeof file.check !== 'function' || !integer(file.size, BUNDLE_BYTES + 128 * 1024 * 1024)) reject();
  const { entries, payloadBytes } = inventory(directories, files, packetRecord);
  // Both occurrences of each pathname, the largest permitted ZIP64 extra fields,
  // fixed records and the complete end records are included in this exact bound.
  const maximum = payloadBytes + entries.reduce((sum, item) =>
    sum + 30 + 46 + item.name.length * 2 + 20 + 28, 0) + 98;
  if (file.size < payloadBytes || file.size > maximum) reject();
  await file.check();
  let cursor = 0;
  async function take(length) {
    if (!integer(length, 4096) || !integer(cursor + length, file.size)) reject();
    const bytes = await file.read(cursor, length);
    if (!Buffer.isBuffer(bytes) || bytes.length !== length) reject();
    cursor += length;
    return bytes;
  }
  for (const entry of entries) {
    entry.offset = cursor;
    const local = await take(30);
    const localVersion = entry.forceZip64 ? 45 : 20;
    const extraLength = entry.forceZip64 ? 20 : 0;
    const localSize = entry.forceZip64 ? UINT32_MAX : entry.bytes;
    if (local.readUInt32LE(0) !== 0x04034b50 ||
        local.readUInt16LE(4) !== localVersion ||
        local.readUInt16LE(6) !== entry.flags ||
        local.readUInt16LE(8) !== 0 ||
        local.readUInt16LE(10) !== 0 || local.readUInt16LE(12) !== 33 ||
        local.readUInt32LE(18) !== localSize || local.readUInt32LE(22) !== localSize ||
        local.readUInt16LE(26) !== entry.name.length || local.readUInt16LE(28) !== extraLength) reject();
    const name = await take(entry.name.length);
    if (!name.equals(entry.name)) reject();
    const extra = await take(extraLength);
    zip64(extra, entry.forceZip64 ? [entry.bytes, entry.bytes] : []);
    if (!integer(cursor + entry.bytes, file.size)) reject();
    const actual = await file.hash(cursor, entry.bytes);
    if (!actual || actual.bytes !== entry.bytes || !integer(actual.crc, UINT32_MAX) ||
        actual.crc !== local.readUInt32LE(14)) reject();
    if (!entry.directory &&
        (actual.sha256 !== entry.sha256 || actual.sha512 !== entry.sha512)) reject();
    if (entry.directory && (entry.bytes !== 0 || actual.crc !== 0)) reject();
    entry.crc = actual.crc;
    cursor += entry.bytes;
  }

  const centralOffset = cursor;
  for (const entry of entries) {
    const central = await take(46);
    const bigSize = entry.bytes > ZIP64_LIMIT;
    const bigOffset = entry.offset > ZIP64_LIMIT;
    const values = [];
    if (bigSize) values.push(entry.bytes, entry.bytes);
    if (bigOffset) values.push(entry.offset);
    const extraLength = values.length ? 4 + values.length * 8 : 0;
    const version = entry.forceZip64 || values.length ? 45 : 20;
    if (central.readUInt32LE(0) !== 0x02014b50 ||
        central.readUInt16LE(4) !== ((3 << 8) | version) ||
        central.readUInt16LE(6) !== version ||
        central.readUInt16LE(8) !== entry.flags || central.readUInt16LE(10) !== 0 ||
        central.readUInt16LE(12) !== 0 || central.readUInt16LE(14) !== 33 ||
        central.readUInt32LE(16) !== entry.crc ||
        central.readUInt32LE(20) !== (bigSize ? UINT32_MAX : entry.bytes) ||
        central.readUInt32LE(24) !== (bigSize ? UINT32_MAX : entry.bytes) ||
        central.readUInt16LE(28) !== entry.name.length ||
        central.readUInt16LE(30) !== extraLength || central.readUInt16LE(32) !== 0 ||
        central.readUInt16LE(34) !== 0 || central.readUInt16LE(36) !== 0 ||
        central.readUInt32LE(38) !== entry.external ||
        central.readUInt32LE(42) !== (bigOffset ? UINT32_MAX : entry.offset)) reject();
    if (!(await take(entry.name.length)).equals(entry.name)) reject();
    zip64(await take(extraLength), values);
  }
  const centralBytes = cursor - centralOffset;
  const centralEnd = cursor;
  const needsZip64 = entries.length > 0xffff || centralOffset > ZIP64_LIMIT || centralBytes > ZIP64_LIMIT;
  if (needsZip64) {
    const end64 = await take(56);
    if (end64.readUInt32LE(0) !== 0x06064b50 || wide(end64, 4, 44) !== 44 ||
        end64.readUInt16LE(12) !== 45 || end64.readUInt16LE(14) !== 45 ||
        end64.readUInt32LE(16) !== 0 || end64.readUInt32LE(20) !== 0 ||
        wide(end64, 24, MAX_MEMBERS + 1) !== entries.length ||
        wide(end64, 32, MAX_MEMBERS + 1) !== entries.length ||
        wide(end64, 40, file.size) !== centralBytes ||
        wide(end64, 48, file.size) !== centralOffset) reject();
    const locator = await take(20);
    if (locator.readUInt32LE(0) !== 0x07064b50 || locator.readUInt32LE(4) !== 0 ||
        wide(locator, 8, file.size) !== centralEnd || locator.readUInt32LE(16) !== 1) reject();
  }
  const end = await take(22);
  if (end.readUInt32LE(0) !== 0x06054b50 || end.readUInt16LE(4) !== 0 ||
      end.readUInt16LE(6) !== 0 ||
      end.readUInt16LE(8) !== Math.min(entries.length, 0xffff) ||
      end.readUInt16LE(10) !== Math.min(entries.length, 0xffff) ||
      end.readUInt32LE(12) !== Math.min(centralBytes, UINT32_MAX) ||
      end.readUInt32LE(16) !== Math.min(centralOffset, UINT32_MAX) ||
      end.readUInt16LE(20) !== 0 || cursor !== file.size) reject();
  await file.check();
  const actual = await file.hash();
  if (!actual || actual.bytes !== file.size || !hex(actual.sha256, 64) || !hex(actual.sha512, 128)) reject();
  await file.check();
  return { bytes: actual.bytes, sha256: actual.sha256, sha512: actual.sha512 };
}
