import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createIdentity, decryptDistribution, encryptDistribution, makeSamplePdf, verifyEvidence } from '../public/lib/provenance.mjs';
import { initNetwork, startValidator, verifyProof } from '../ledger/index.mjs';

const consoleScript = fileURLToPath(new URL('../server.mjs', import.meta.url));

async function reservePort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

async function startConsole(t, env) {
  const reservation = await reservePort();
  const port = reservation.address().port;
  const closed = once(reservation, 'close');
  reservation.close();
  await closed;
  const origin = `http://127.0.0.1:${port}`;
  const output = [];
  const child = spawn(process.execPath, [consoleScript], { env: { ...env, PORT: String(port) } });
  child.stderr.on('data', chunk => output.push(chunk));
  const exit = once(child, 'exit');
  t.after(async () => { child.kill(); await exit; });
  for (let attempt = 0; attempt < 100; attempt++) {
    if (child.exitCode !== null) break;
    try {
      if ((await fetch(`${origin}/api/ledger`, { signal: AbortSignal.timeout(400) })).ok) return origin;
    } catch {
      // Wait for the listener to become ready.
    }
    await delay(35);
  }
  throw new Error(`Offline console startup failed. ${Buffer.concat(output).toString()}`);
}

async function stopValidator(server) {
  if (!server.listening) return;
  const closed = once(server, 'close');
  server.close();
  await closed;
}

async function metrics(origin) {
  const response = await fetch(`${origin}/metrics`);
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^text\/plain; version=0\.0\.4\b/);
  const body = await response.text();
  assert.ok(body.endsWith('\n'));
  return body;
}

async function post(url, payload) {
  return fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
}

test('isolated issuer and recipient gateways exchange a signed distribution through a pinned relay', { timeout: 20000 }, async t => {
  const state = await mkdtemp(join(tmpdir(), 'aegis-relay-'));
  const validators = [];
  t.after(async () => {
    await Promise.all(validators.map(stopValidator));
    await rm(state, { recursive: true, force: true });
  });
  const issuer = createIdentity('Offline Issuing Authority');
  const recipient = createIdentity('Offline Recipient');
  const partner = createIdentity('Offline Partner');
  const manifest = initNetwork({ directory: state, senderPublicIdentity: issuer.publicIdentity });
  const issuerFile = join(state, 'issuer.json');
  await writeFile(issuerFile, JSON.stringify(issuer));
  const urls = {};
  for (const validator of manifest.validators) {
    const server = await startValidator({ directory: join(state, validator.id), manifest, id: validator.id, port: 0 });
    validators.push(server);
    urls[validator.id] = `http://127.0.0.1:${server.address().port}`;
  }
  const baseEnv = { AEGIS_MANIFEST: join(state, 'trust-manifest.json') };
  const relay = await startConsole(t, {
    ...baseEnv, AEGIS_RELAY_HOST: '127.0.0.1', AEGIS_STATE: join(state, 'coordinator'), AEGIS_VALIDATOR_URLS: JSON.stringify(urls),
  });
  const [senderConsole, recipientConsole] = await Promise.all([
    startConsole(t, { ...baseEnv, AEGIS_RELAY: relay, AEGIS_ISSUER: issuerFile, AEGIS_GUIDED_DEMO: '1' }),
    startConsole(t, { ...baseEnv, AEGIS_RELAY: relay }),
  ]);
  const issuingSettings = await (await fetch(`${senderConsole}/api/network`)).json();
  assert.equal(issuingSettings.canIssue, true);
  assert.equal(issuingSettings.demo, true);
  const recipientSettings = await (await fetch(`${recipientConsole}/api/network`)).json();
  assert.equal(recipientSettings.canIssue, false);
  assert.equal(recipientSettings.demo, false);
  assert.equal((await fetch(`${recipientConsole}/healthz`)).status, 200);
  assert.equal((await fetch(`${recipientConsole}/readyz`)).status, 200);
  assert.equal((await post(`${recipientConsole}/api/authorize`, {})).status, 403);

  const envelope = await encryptDistribution({
    pdfBytes: await makeSamplePdf(), filename: 'exercise.pdf', sender: issuer.publicIdentity,
    recipients: [recipient.publicIdentity, partner.publicIdentity],
    authorize: async input => {
      const response = await post(`${senderConsole}/api/authorize`, input);
      assert.equal(response.status, 200);
      return response.json();
    },
  });
  const { entry, pdfBytes } = await decryptDistribution({ envelope, recipient, sender: manifest.sender });
  const response = await post(`${recipientConsole}/api/commit`, entry);
  assert.equal(response.status, 201, await response.clone().text());
  const { proof, attribution } = await response.json();
  assert.equal(attribution.record.recipientId, recipient.publicIdentity.id);
  assert.equal(verifyProof(proof, manifest).record.sessionId, entry.record.sessionId);
  assert.equal(await verifyEvidence(pdfBytes, attribution.record), true);
  const duplicates = await post(`${recipientConsole}/api/commit`, entry);
  assert.equal(duplicates.status, 201);
  const audit = await (await fetch(`${recipientConsole}/api/ledger`)).json();
  assert.equal(audit.blocks.length, 1);
  assert.equal(audit.validators.filter(node => node.online).length, 4);
  assert.equal((await post(`${recipientConsole}/api/commit`, {})).status, 400);
  const healthyMetrics = await metrics(relay);
  assert.match(healthyMetrics, /^aegis_ledger_certified_blocks 1$/m);
  assert.match(healthyMetrics, /^aegis_decryption_commit_requests_total\{outcome="certified"\} 2$/m);
  assert.match(healthyMetrics, /^aegis_decryption_commit_requests_total\{outcome="rejected"\} 1$/m);
  assert.ok(!healthyMetrics.includes(recipient.publicIdentity.id));
  assert.ok(!healthyMetrics.includes('Offline Recipient'));
  assert.ok(!healthyMetrics.includes(entry.record.sessionId));

  await stopValidator(validators[3]);
  assert.equal((await fetch(`${recipientConsole}/readyz`)).status, 200);
  const degradedMetrics = await metrics(recipientConsole);
  assert.match(degradedMetrics, /^aegis_ledger_read_quorum 1$/m);
  assert.match(degradedMetrics, /^aegis_validator_online\{validator="validator-4"\} 0$/m);
  assert.doesNotMatch(degradedMetrics, /^aegis_validator_height\{validator="validator-4"\}/m);

  await stopValidator(validators[2]);
  assert.equal((await fetch(`${recipientConsole}/readyz`)).status, 503);
  assert.equal((await fetch(`${recipientConsole}/healthz`)).status, 200);
  const unavailableMetrics = await metrics(recipientConsole);
  assert.match(unavailableMetrics, /^aegis_ledger_read_quorum 0$/m);
  assert.doesNotMatch(unavailableMetrics, /^aegis_ledger_certified_blocks /m);
});
