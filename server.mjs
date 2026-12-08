import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createIdentity, signAuthorization, signDistributionDigest, validateIdentity } from './public/lib/provenance.mjs';
import { initNetwork, createLedger, verifyProof, validateManifest } from './ledger/index.mjs';
import { tip, verifyChain } from './ledger/protocol.mjs';
import { metricsContentType, renderMetrics } from './ops/metrics.mjs';

const root = fileURLToPath(new URL('.', import.meta.url));
const publicRoot = join(root, 'public');
const port = portNumber(process.env.PORT ?? 4317);
const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
const state = resolve(process.env.AEGIS_STATE ?? join(root, '.aegis'));
const types = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp',
  '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.ico': 'image/x-icon',
};

function portNumber(value) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1 || number > 65535) throw new Error('Invalid port number');
  return number;
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

async function jsonFile(path) {
  return JSON.parse(await readFile(path, 'utf8'));
}

async function demoNetwork() {
  await mkdir(state, { recursive: true, mode: 0o700 });
  const identityPath = join(state, 'issuer.json');
  let issuer;
  try {
    issuer = await jsonFile(identityPath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    issuer = createIdentity('Aegis Demo Authority');
    await writeFile(identityPath, JSON.stringify(issuer, null, 2), { mode: 0o600, flag: 'wx' });
  }
  const basePort = portNumber(process.env.AEGIS_VALIDATOR_BASE_PORT ?? 4321);
  const urls = Array.from({ length: 4 }, (_, index) => `http://127.0.0.1:${portNumber(basePort + index)}`);
  const networkDir = join(state, 'network');
  let manifest;
  try {
    manifest = await jsonFile(join(networkDir, 'trust-manifest.json'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    manifest = initNetwork({ directory: networkDir, senderPublicIdentity: issuer.publicIdentity });
  }
  validateManifest(manifest);
  ensureIssuer(issuer, manifest);
  // Four separate Node processes carry independent signing keys and replica directories.
  const { spawn } = await import('node:child_process');
  const processes = [];
  try {
    for (const [index, validator] of manifest.validators.entries()) {
      const child = spawn(process.execPath, [join(root, 'ledger/validator.mjs'), join(networkDir, 'trust-manifest.json'), validator.id, join(networkDir, validator.id), String(basePort + index), '127.0.0.1'], { stdio: 'inherit' });
      processes.push(child);
    }
    await Promise.all(urls.map((url, index) => waitUntilReady(url, manifest.validators[index].id)));
  } catch (error) {
    processes.forEach(child => child.kill());
    throw error;
  }
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => {
      processes.forEach(child => child.kill());
      process.exit(0);
    });
  }
  return { manifest, issuer, ledger: createLedger({ manifest, urls: Object.fromEntries(manifest.validators.map((validator, index) => [validator.id, urls[index]])), directory: join(networkDir, 'coordinator') }), demo: true };
}

async function waitUntilReady(url, validatorId) {
  const nonce = randomBytes(32).toString('hex');
  for (let attempt = 0; attempt < 50; attempt++) {
    try {
      const response = await fetch(`${url}/chain?nonce=${nonce}`, { signal: AbortSignal.timeout(400) });
      if (response.ok && (await response.json()).id === validatorId) return;
    } catch {
      // A newly started replica may need time to load its history.
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Validator failed to start at ${url}`);
}

function remoteLedger(endpoint, manifest) {
  const url = new URL(endpoint);
  if (!['http:', 'https:'].includes(url.protocol) || (url.pathname !== '/' || url.username || url.password || url.search || url.hash)) {
    throw new Error('AEGIS_RELAY must be an HTTP(S) origin');
  }
  async function relay(path, data) {
    let response;
    try {
      response = await fetch(new URL(path, url), {
        ...(data === undefined ? {} : { method: 'POST', body: JSON.stringify(data), headers: { 'content-type': 'application/json' } }),
        signal: AbortSignal.timeout(20000),
      redirect: 'error',
      });
    } catch {
      throw httpError(503, 'The offline ledger relay is unavailable');
    }
    const result = await response.json();
    if (!response.ok) throw httpError(response.status, result.error ?? 'Ledger relay rejected the request');
    return result;
  }
  return {
    async snapshot() {
      const state = await relay('/api/ledger');
      verifyChain(state.blocks, manifest);
      if (state.chainId !== manifest.chainId || state.head !== tip(state.blocks, manifest)) {
        throw httpError(422, 'Ledger relay reported an invalid chain head');
      }
      if (!Array.isArray(state.validators) || state.validators.length !== manifest.validators.length ||
        !state.validators.every(({ id, online, height }, index) => id === manifest.validators[index].id &&
          typeof online === 'boolean' && (online ? Number.isSafeInteger(height) && height >= 0 && height <= state.blocks.length : height === null)) ||
        state.readQuorum !== (state.validators.filter(validator => validator.online).length >= manifest.quorum)) {
        throw httpError(422, 'Ledger relay reported invalid validator status');
      }
      return state;
    },
    proof: sessionId => relay(`/api/proof?session=${encodeURIComponent(sessionId)}`),
    async commit(entry) {
      const { proof } = await relay('/api/commit', entry);
      return proof;
    },
    remote: true,
  };
}

function reply(response, code, value) {
  response.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  response.end(JSON.stringify(value));
}

async function readJson(request, limit) {
  if (request.headers['content-type']?.split(';')[0] !== 'application/json') throw httpError(415, 'Send application/json');
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw httpError(413, 'Request is too large');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString());
  } catch {
    throw httpError(400, 'Invalid JSON');
  }
}

function authorizationInput(body) {
  const { authorization, distributionDigest } = body ?? {};
  if (!/^[a-f0-9]{64}$/.test(distributionDigest) || authorization?.version !== 1 ||
    !/^[a-f0-9]{32}$/.test(authorization.distributionId) || !/^[a-f0-9]{64}$/.test(authorization.documentHash) ||
    !Array.isArray(authorization.recipients) || !authorization.recipients.length || authorization.recipients.length > 32 ||
    new Set(authorization.recipients.map(person => person?.id)).size !== authorization.recipients.length ||
    authorization.recipients.some(person => !/^[a-f0-9]{64}$/.test(person?.id) ||
      typeof person.name !== 'string' || !person.name.trim() || person.name.length > 64 ||
      !/^[A-Za-z0-9_-]{2603}$/.test(person.signingPublicKey))) {
    throw httpError(400, 'The sender authorization is incomplete or invalid');
  }
  return { authorization, distributionDigest };
}

function ensureIssuer(issuer, manifest) {
  if (issuer && (!validateIdentity(issuer) || issuer.publicIdentity.id !== manifest.sender.id)) {
    throw new Error('The issuing credential does not match the pinned network');
  }
}

const configured = process.env.AEGIS_MANIFEST;
if (process.env.AEGIS_RELAY && !configured) throw new Error('Set AEGIS_MANIFEST to pin the relay trust root');
const relayMode = process.env.AEGIS_RELAY_HOST;
const consoleBind = process.env.AEGIS_CONSOLE_BIND ?? '127.0.0.1';
if (consoleBind !== '127.0.0.1' && (consoleBind !== '0.0.0.0' || !configured || !process.env.AEGIS_RELAY || relayMode)) {
  throw new Error('A non-loopback console listener requires a pinned relay and a loopback-only port mapping');
}
if (relayMode && (!configured || process.env.AEGIS_RELAY)) throw new Error('A relay needs the pinned manifest and local coordinator state');
if (relayMode && process.env.AEGIS_ISSUER) throw new Error('Run the issuer console separately from the ledger relay');
const settings = configured ? {
  manifest: await jsonFile(configured),
  issuer: process.env.AEGIS_ISSUER ? await jsonFile(process.env.AEGIS_ISSUER) : null,
  demo: !relayMode && process.env.AEGIS_GUIDED_DEMO === '1' && Boolean(process.env.AEGIS_ISSUER),
} : await demoNetwork();
if (configured) {
  validateManifest(settings.manifest);
  ensureIssuer(settings.issuer, settings.manifest);
  if (!process.env.AEGIS_RELAY && !process.env.AEGIS_VALIDATOR_URLS) {
    throw new Error('Set AEGIS_RELAY or AEGIS_VALIDATOR_URLS for the pinned network');
  }
  settings.ledger = process.env.AEGIS_RELAY ? remoteLedger(process.env.AEGIS_RELAY, settings.manifest) :
    createLedger({ manifest: settings.manifest, urls: JSON.parse(process.env.AEGIS_VALIDATOR_URLS), directory: state });
}
const { manifest, issuer, ledger, demo } = settings;
const commitRequests = { certified: 0, rejected: 0 };
let observation;

function observeLedger() {
  observation ??= ledger.snapshot().finally(() => { observation = undefined; });
  return observation;
}

async function ledgerHealth() {
  try {
    return await observeLedger();
  } catch {
    return null;
  }
}

async function dispatch(request, response) {
  const host = request.headers.host;
  if (!relayMode && !allowedHosts.has(host)) throw httpError(403, 'Open the console from its loopback address');
  if (request.method === 'POST' && (relayMode ? request.headers.origin :
    request.headers.origin && request.headers.origin !== `http://${host}`)) {
    throw httpError(403, 'This machine rejected the request origin');
  }
  const url = new URL(request.url, `http://127.0.0.1:${port}`);
  const path = url.pathname;
  if (request.method === 'GET' && path === '/healthz') return reply(response, 200, { status: 'serving' });
  if (request.method === 'GET' && path === '/readyz') {
    const ready = (await ledgerHealth())?.readQuorum === true;
    return reply(response, ready ? 200 : 503, { status: ready ? 'ready' : 'quorum-unavailable' });
  }
  if (request.method === 'GET' && path === '/metrics') {
    const snapshot = await ledgerHealth();
    response.writeHead(200, { 'content-type': metricsContentType, 'cache-control': 'no-store' });
    return response.end(renderMetrics(snapshot, commitRequests));
  }
  if (path.startsWith('/api/')) {
    if (request.method === 'GET' && path === '/api/network' && !relayMode) {
      return reply(response, 200, { manifest, canIssue: Boolean(issuer), demo });
    }
    if (request.method === 'GET' && path === '/api/ledger') return reply(response, 200, await observeLedger());
    if (request.method === 'GET' && path === '/api/proof') {
      const id = url.searchParams.get('session');
      if (!/^[a-f0-9]{32}$/.test(id)) throw httpError(400, 'Invalid session fingerprint');
      const proof = await ledger.proof(id);
      if (!proof) throw httpError(404, 'This fingerprint does not appear on the verified ledger');
      verifyProof(proof, manifest);
      return reply(response, 200, proof);
    }
    if (request.method === 'POST' && path === '/api/verify-proof' && !relayMode) {
      const proof = await readJson(request, 12 * 1024 * 1024);
      try {
        return reply(response, 200, verifyProof(proof, manifest));
      } catch (error) {
        throw httpError(422, error.message);
      }
    }
    if (request.method === 'POST' && path === '/api/commit') {
      const entry = await readJson(request, 256 * 1024);
      try {
        const committed = await ledger.commit(entry);
        const proof = ledger.remote ? committed : await ledger.proof(entry.record.sessionId);
        const attribution = verifyProof(proof, manifest);
        commitRequests.certified++;
        return reply(response, 201, { proof, attribution });
      } catch (error) {
        commitRequests.rejected++;
        throw error;
      }
    }
    if (request.method === 'POST' && path === '/api/authorize' && !relayMode) {
      if (!issuer) throw httpError(403, 'This workstation has no distribution authority');
      const { authorization, distributionDigest } = authorizationInput(await readJson(request, 128 * 1024));
      return reply(response, 200, {
        authorizationSignature: signAuthorization(authorization, issuer.privateIdentity),
        signature: signDistributionDigest(distributionDigest, issuer.privateIdentity),
      });
    }
    throw httpError(404, 'Unknown console endpoint');
  }
  if (relayMode || !['GET', 'HEAD'].includes(request.method)) throw httpError(404, 'Resource not found');
  const requested = path === '/' ? '/index.html' : decodeURIComponent(path);
  const target = resolve(publicRoot, `.${requested}`);
  const contentType = types[extname(target)];
  if (!target.startsWith(`${publicRoot}/`) || !contentType) throw httpError(404, 'Resource not found');
  try {
    const bytes = await readFile(target);
    response.writeHead(200, { 'content-type': contentType, 'cache-control': 'no-cache' });
    response.end(request.method === 'HEAD' ? undefined : bytes);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'EISDIR') throw httpError(404, 'Resource not found');
    throw error;
  }
}

const server = createServer((request, response) => {
  response.setHeader('content-security-policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  response.setHeader('x-content-type-options', 'nosniff');
  response.setHeader('referrer-policy', 'no-referrer');
  dispatch(request, response).catch(error => {
    const status = error.status ?? 400;
    if (!response.headersSent) reply(response, status, { error: error.message || 'Request failed' });
    else response.end();
  });
});
server.listen(port, relayMode || consoleBind, () => {
  console.log(`Aegis ${relayMode ? 'ledger relay' : 'console'} ready at http://${relayMode || '127.0.0.1'}:${port}`);
});
