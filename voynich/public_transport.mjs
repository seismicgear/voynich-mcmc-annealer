import tls from 'node:tls';
import https from 'node:https';
import { constants as cryptoConstants } from 'node:crypto';

const NODE_VERSION = '24.24.0';
const GROUP = 'X25519MLKEM768';
const HOSTS = new Set(['raw.githubusercontent.com', 'api.github.com', 'www.gutenberg.org']);
const MAX_BYTES = 32 * 1024 * 1024;

function reject(message) { throw new Error(message); }

function provider() {
  if (process.versions.node !== NODE_VERSION || process.execArgv.length !== 0) {
    reject('Corpus transport requires its enrolled Node runtime without injected flags');
  }
  const version = /^(\d+)\.(\d+)\.(\d+)/.exec(process.versions.openssl ?? '');
  if (!version || Number(version[1]) < 3 || (Number(version[1]) === 3 && Number(version[2]) < 5)) {
    reject('The compiled provider lacks the required hybrid TLS floor');
  }
  for (const name of [
    'NODE_OPTIONS', 'NODE_DEBUG', 'NODE_DEBUG_NATIVE', 'NODE_EXTRA_CA_CERTS',
    'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_USE_ENV_PROXY', 'NODE_PATH',
    'SSLKEYLOGFILE', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'OPENSSL_CONF', 'OPENSSL_MODULES',
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
    'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
  ]) {
    if (process.env[name]) reject('Corpus transport runtime overrides are forbidden');
  }
  const ca = tls.getCACertificates('bundled');
  if (!Array.isArray(ca) || ca.length === 0) reject('The compiled runtime has no bundled CA store');
  return tls.createSecureContext({
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
    secureOptions: cryptoConstants.SSL_OP_NO_TICKET, ca,
  });
}

function assertSocket(socket) {
  const key = socket.getEphemeralKeyInfo();
  if (!socket.authorized || socket.authorizationError ||
      socket.getProtocol() !== 'TLSv1.3' || socket.isSessionReused() ||
      socket.alpnProtocol !== 'http/1.1' || key?.type !== 'TLSGroup' || key.name !== GROUP ||
      !socket.getFinished()?.length || !socket.getPeerFinished()?.length) {
    reject('The active corpus connection did not complete a fresh authenticated hybrid handshake');
  }
}

async function hybridSocket(host, context, signal) {
  if (!HOSTS.has(host) || signal.aborted) reject('Corpus transport destination is unavailable');
  return new Promise((resolve, rejectPromise) => {
    let settled = false;
    const socket = tls.connect({
      host, port: 443, servername: host, secureContext: context,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
      rejectUnauthorized: true, checkServerIdentity: tls.checkServerIdentity,
      ALPNProtocols: ['http/1.1'], enableTrace: false, handshakeTimeout: 15_000,
    });
    const timer = setTimeout(() => fail(new Error('Corpus hybrid handshake deadline exceeded')), 15_000);
    const abort = () => fail(new Error('Corpus acquisition deadline exceeded'));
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
        assertSocket(socket);
        settled = true;
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
        socket.removeListener('error', fail);
        // Keep handshake-to-request errors contained until the request owns this socket.
        socket.on('error', () => {});
        resolve(socket);
      } catch (error) { fail(error); }
    });
  });
}

function singleHeader(response, name) {
  const values = [];
  for (let index = 0; index < response.rawHeaders.length; index += 2) {
    if (response.rawHeaders[index].toLowerCase() === name) values.push(response.rawHeaders[index + 1]);
  }
  if (values.length > 1 || values.some(value => value.length > 1024 || /[\x00-\x1f\x7f]/.test(value))) {
    reject('Corpus response metadata is ambiguous or exceeds its bound');
  }
  return values[0] ?? null;
}

async function get(url, context, maxBytes, signal) {
  const socket = await hybridSocket(url.hostname, context, signal);
  try {
    if (signal.aborted) reject('Corpus acquisition deadline exceeded');
    assertSocket(socket);
    return await new Promise((resolve, rejectPromise) => {
      let finished = false;
      let connected = false;
      let request;
      const abort = () => fail(new Error('Corpus acquisition deadline exceeded'));
      function fail(error) {
        if (finished) return;
        finished = true;
        signal.removeEventListener('abort', abort);
        request?.destroy();
        socket.destroy();
        rejectPromise(error);
      }
      // No request is constructed until the actual TLS socket passes its checks.
      // Omit agent: Node then honors this exact, already verified connection.
      request = https.request({
        protocol: 'https:', hostname: url.hostname, port: 443, method: 'GET',
        path: url.pathname, servername: url.hostname,
        createConnection: () => {
          if (connected) reject('Corpus transport cannot create a fallback connection');
          connected = true;
          assertSocket(socket);
          return socket;
        },
        maxHeaderSize: 16 * 1024, insecureHTTPParser: false,
        headers: { Host: url.hostname, 'User-Agent': 'Voynich-Research-Corpus/1',
                   Accept: '*/*', 'Accept-Encoding': 'identity', Connection: 'close' },
      }, response => {
        try {
          if (response.statusCode !== 200 || response.httpVersion !== '1.1') {
            reject('Corpus source returned an unsupported response or redirect');
          }
          const encoding = singleHeader(response, 'content-encoding');
          if (encoding !== null && encoding !== 'identity') reject('Encoded corpus responses are not admitted');
          const advertised = singleHeader(response, 'content-length');
          if (advertised !== null &&
              (!/^(0|[1-9][0-9]*)$/.test(advertised) || BigInt(advertised) > BigInt(maxBytes))) {
            reject('Corpus response exceeds its acquisition byte limit');
          }
          const etag = singleHeader(response, 'etag');
          const lastModified = singleHeader(response, 'last-modified');
          const chunks = [];
          let length = 0;
          response.on('data', chunk => {
            if (finished) return;
            length += chunk.length;
            if (length > maxBytes) {
              fail(new Error('Corpus response exceeds its acquisition byte limit'));
              return;
            }
            chunks.push(chunk);
          });
          response.once('error', fail);
          response.once('aborted', () => fail(new Error('Corpus response ended before completion')));
          response.once('end', () => {
            if (finished) return;
            try {
              if (!response.complete || response.rawTrailers.length !== 0 ||
                  (advertised !== null && BigInt(length) !== BigInt(advertised))) {
                reject('Corpus response is incomplete or contains unadmitted trailers');
              }
              finished = true;
              signal.removeEventListener('abort', abort);
              resolve({ bytes: Buffer.concat(chunks, length), etag, last_modified: lastModified });
            } catch (error) { fail(error); }
          });
          response.once('close', () => {
            if (!finished && !response.complete) fail(new Error('Corpus response closed before completion'));
          });
        } catch (error) {
          response.destroy();
          fail(error);
        }
      });
      request.once('socket', used => {
        try {
          if (used !== socket || !connected) reject('Corpus request changed its admitted TLS connection');
          assertSocket(used);
        } catch (error) { fail(error); }
      });
      request.once('error', fail);
      signal.addEventListener('abort', abort, { once: true });
      if (signal.aborted) { abort(); return; }
      request.end();
    });
  } finally {
    socket.destroy();
  }
}

async function input() {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 4096) reject('Corpus request exceeds its input bound');
    chunks.push(chunk);
  }
  const value = JSON.parse(Buffer.concat(chunks, length).toString('utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).sort().join(',') !== 'max_bytes,timeout_ms,url' ||
      typeof value.url !== 'string' || value.url.length > 2048 ||
      !Number.isInteger(value.max_bytes) || value.max_bytes < 0 || value.max_bytes > MAX_BYTES ||
      !Number.isInteger(value.timeout_ms) || value.timeout_ms < 1000 || value.timeout_ms > 120_000) {
    reject('Unsupported corpus acquisition request');
  }
  const url = new URL(value.url);
  if (url.href !== value.url || url.protocol !== 'https:' || !HOSTS.has(url.hostname) ||
      url.port || url.username || url.password || url.search || url.hash ||
      /[\x00-\x20\x7f\\]/.test(value.url)) {
    reject('Corpus acquisition is restricted to canonical public HTTPS origins');
  }
  return { ...value, url };
}

async function write(bytes) {
  await new Promise((resolve, rejectPromise) =>
    process.stdout.write(bytes, error => error ? rejectPromise(error) : resolve()));
}

async function main() {
  const request = await input();
  const context = provider();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), request.timeout_ms);
  try {
    const response = await get(request.url, context, request.max_bytes, controller.signal);
    const header = {
      schema: 'ki.voynich.public-response.v1', version: 1,
      url: request.url.href, bytes: response.bytes.length,
      etag: response.etag, last_modified: response.last_modified,
      transport: { runtime: 'node', version: process.versions.node, openssl: process.versions.openssl,
                   platform: process.platform, architecture: process.arch,
                   protocol: 'TLSv1.3', group: GROUP, resumed: false },
    };
    const encoded = Buffer.from(JSON.stringify(header) + '\n', 'utf8');
    if (encoded.length > 4096) reject('Corpus response metadata exceeds its wire bound');
    await write(encoded);
    await write(response.bytes);
  } finally {
    clearTimeout(timer);
  }
}

main().catch(() => {
  // Fixed diagnostics never echo response bytes, credentials, paths or server text.
  process.stderr.write('The public corpus transport rejected the acquisition.\n');
  process.exitCode = 1;
});
