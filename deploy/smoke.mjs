import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { verifyProof } from '../ledger/index.mjs';
import { createIdentity, decryptDistribution, encryptDistribution, makeSamplePdf, verifyEvidence } from '../public/lib/provenance.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const origin = `http://127.0.0.1:${process.env.AEGIS_PORT || 4317}`;
const stopped = new Set();
const validatorIds = ['validator-1', 'validator-2', 'validator-3', 'validator-4'];

function compose(...args) {
  return execFileSync('docker', ['compose', '--profile', 'monitoring', ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 40000,
  });
}

async function request(path, data) {
  return fetch(origin + path, {
    method: data === undefined ? 'GET' : 'POST',
    headers: data === undefined ? undefined : { 'content-type': 'application/json' },
    body: data === undefined ? undefined : JSON.stringify(data),
    signal: AbortSignal.timeout(15000),
  });
}

async function json(path, data) {
  const response = await request(path, data);
  assert(response.ok, `${path} replied with ${response.status}: ${await response.clone().text()}`);
  return response.json();
}

async function eventually(description, check) {
  let lastError;
  const deadline = Date.now() + 45000;
  while (Date.now() < deadline) {
    try {
      if (await check()) return;
    } catch (error) {
      lastError = error;
    }
    await delay(500);
  }
  throw new Error(`Timed out waiting for ${description}${lastError ? ': ' + lastError.message : ''}`);
}

async function quorum(expected) {
  const online = 4 - stopped.size;
  await eventually(`${online} validators and ${expected ? 'ready' : 'unready'} quorum`, async () => {
    const readiness = await request('/readyz');
    if (readiness.status !== (expected ? 200 : 503)) return false;
    const audit = await json('/api/ledger');
    return audit.readQuorum === expected && audit.validators.filter(node => node.online).length === online;
  });
}

async function metric(query, value) {
  const collector = 'http://127.0.0.1:9090';
  await eventually(`Prometheus query ${query} to equal ${value}`, () => {
    const output = compose('exec', '-T', 'prometheus', 'promtool', 'query', 'instant', collector, query).trim();
    return output.split('\n').some(line => Number(line.match(/=> (\S+) @/)?.[1]) === value);
  });
}

function stopValidator(id) {
  compose('stop', id);
  stopped.add(id);
}

function restoreValidators() {
  if (!stopped.size) return;
  compose('start', ...stopped);
  stopped.clear();
}

try {
  await quorum(true);
  await metric('up{job="aegis-ledger"}', 1);
  const network = await json('/api/network');
  assert.equal(network.canIssue, true);
  assert.equal(network.demo, true);
  const manifest = network.manifest;
  const baseline = (await json('/api/ledger')).blocks.length;
  const recipient = createIdentity('Container Smoke Recipient');
  const partner = createIdentity('Container Smoke Partner');
  const envelope = await encryptDistribution({
    pdfBytes: await makeSamplePdf(),
    filename: 'compose-smoke.pdf',
    sender: manifest.sender,
    recipients: [recipient.publicIdentity, partner.publicIdentity],
    authorize: input => json('/api/authorize', input),
  });
  const first = await decryptDistribution({ envelope, recipient, sender: manifest.sender });
  const second = await decryptDistribution({ envelope, recipient: partner, sender: manifest.sender });

  stopValidator('validator-4');
  await quorum(true);
  const certified = await json('/api/commit', first.entry);
  assert.equal(certified.attribution.block.endorsements.length, 3);
  assert.equal(certified.attribution.block.header.height, baseline + 1);
  assert.equal(verifyProof(certified.proof, manifest).record.recipientId, recipient.publicIdentity.id);
  assert(await verifyEvidence(first.pdfBytes, certified.attribution.record));
  await metric('aegis_ledger_certified_blocks', baseline + 1);
  await metric('aegis_validator_online{validator="validator-4"}', 0);

  stopValidator('validator-3');
  await quorum(false);
  assert(!(await request('/api/commit', second.entry)).ok, 'A two-validator write must be rejected');
  await metric('aegis_ledger_read_quorum', 0);

  restoreValidators();
  await quorum(true);
  assert.equal((await json('/api/commit', second.entry)).attribution.block.header.height, baseline + 2);
  compose('restart', ...validatorIds, 'relay', 'console');
  // Re-run one-shot provisioning with existing state and verify its trust root.
  compose('run', '--rm', '--no-deps', 'provision');
  await quorum(true);
  assert.equal((await json('/api/network')).manifest.chainId, manifest.chainId);
  const proof = await json(`/api/proof?session=${first.record.sessionId}`);
  assert.equal(verifyProof(proof, manifest).block.hash, certified.attribution.block.hash);
  await metric('aegis_ledger_certified_blocks', baseline + 2);
  console.log('Compose verified signatures, a live Prometheus scrape, quorum loss and recovery, and persistent evidence after restart.');
} finally {
  restoreValidators();
}
