import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createServer } from 'node:http';
import { createLedger, initNetwork, startValidator, verifyProof } from './index.mjs';
import { authorizationMessage, message, recordMessage } from './messages.mjs';
import { makeProposal, rawPublicKey } from './protocol.mjs';
import { loadKey } from './storage.mjs';

function identity(name) {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const kem = generateKeyPairSync('ml-kem-768').publicKey.export({ type: 'spki', format: 'der' });
  const keys = { name, kemPublicKey: kem.subarray(-1184).toString('base64url'), signingPublicKey: rawPublicKey(publicKey) };
  const id = createHash('sha256').update(message('IDENTITY', keys)).digest('hex');
  return { id, ...keys, privateKey };
}

function entryFor(sender, recipient, sessionId) {
  const { id, name, signingPublicKey } = recipient;
  const authorization = {
    version: 1, distributionId: '1'.repeat(32), documentHash: '2'.repeat(64),
    recipients: [{ id, name, signingPublicKey }],
  };
  const record = {
    version: 1, distributionId: authorization.distributionId, documentHash: authorization.documentHash,
    sessionId, recipientId: id, issuedAt: new Date().toISOString(), outputHash: '3'.repeat(64),
  };
  return {
    record, authorization,
    signature: sign(null, recordMessage(record), recipient.privateKey).toString('base64url'),
    authorizationSignature: sign(null, authorizationMessage(authorization), sender.privateKey).toString('base64url'),
  };
}

test('replicas enforce durable quorum, independent cryptographic proof and exact proposal retries', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'aegis-ledger-'));
  const services = [];
  t.after(async () => {
    await Promise.all(services.map(server => new Promise(resolve => server.close(resolve))));
    rmSync(directory, { force: true, recursive: true });
  });

  const sender = identity('Sender');
  const recipient = identity('Recipient');
  const manifest = initNetwork({ directory, senderPublicIdentity: sender });

  const urls = {};
  for (const { id } of manifest.validators) {
    const server = await startValidator({ manifest, id, port: 0, directory: join(directory, id) });
    services.push(server);
    urls[id] = `http://127.0.0.1:${server.address().port}`;
  }

  const privateDirectory = join(directory, 'coordinator');
  const ledger = createLedger({ manifest, urls, directory: privateDirectory, timeout: 500 });
  const first = entryFor(sender, recipient, 'a'.repeat(32));
  const second = entryFor(sender, recipient, 'b'.repeat(32));
  assert.equal((await ledger.snapshot()).blocks.length, 0);

  // A validator cannot replace its first durable vote with a conflicting one after restart.
  const key = loadKey(privateDirectory, manifest.coordinatorPublicKey);
  const proposal = makeProposal(first, [], manifest, key);
  const incoming = proposal => ({
    method: 'POST', headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ proposal, ancestry: [] }),
  });
  const initial = await fetch(urls['validator-4'] + '/vote', incoming(proposal));
  assert.equal(initial.status, 200);
  const initialVote = await initial.json();
  await new Promise(resolve => services[3].close(resolve));
  const restarted = await startValidator({
    manifest, id: 'validator-4', port: 0, directory: join(directory, 'validator-4'),
  });
  services.push(restarted);
  const restartedUrl = `http://127.0.0.1:${restarted.address().port}`;
  const retried = await fetch(restartedUrl + '/vote', incoming(proposal));
  assert.deepEqual(await retried.json(), initialVote);
  const conflict = makeProposal(second, [], manifest, key);
  const rejected = await fetch(restartedUrl + '/vote', incoming(conflict));
  assert.equal(rejected.status, 422);

  // The other three nodes can certify one block despite a withholding or unavailable member.
  await new Promise(resolve => restarted.close(resolve));
  const block = await ledger.commit(second);
  assert.equal(block.header.height, 1);
  assert.equal(block.endorsements.length, 3);
  assert.equal((await ledger.commit(second)).hash, block.hash);
  const proof = await ledger.proof(second.record.sessionId);
  assert.equal(verifyProof(proof, manifest).recipient.name, recipient.name);
  const modified = structuredClone(proof);
  modified.blocks[0].entry.record.outputHash = '4'.repeat(64);
  assert.throws(() => verifyProof(modified, manifest), /Ledger header/);
  const missingVote = structuredClone(proof);
  missingVote.blocks[0].endorsements.pop();
  assert.throws(() => verifyProof(missingVote, manifest), /three validator/);
  const wrongTrust = structuredClone(manifest);
  wrongTrust.sender.name = 'different trust root';
  assert.throws(() => verifyProof(proof, wrongTrust), /trust manifest fingerprint/i);
  const unauthorized = structuredClone(first);
  unauthorized.authorization.recipients[0].name = 'Falsified name';
  await assert.rejects(ledger.commit(unauthorized), /Sender authorization signature/);

  // A temporary write failure after endorsement leaves an exact proposal on disk.
  let allowCommit = false;
  const upstream = urls['validator-3'];
  const relay = createServer(async (request, response) => {
    if (request.url === '/commit' && !allowCommit) {
      request.resume();
      response.writeHead(503, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ error: 'Temporarily offline' }));
      return;
    }
    const chunks = [];
    for await (const data of request) chunks.push(data);
    const options = { method: request.method };
    if (request.method === 'POST') options.body = Buffer.concat(chunks);
    const forwarded = await fetch(upstream + request.url, options);
    response.writeHead(forwarded.status, { 'Content-Type': 'application/json' });
    response.end(await forwarded.text());
  });
  await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
  services.push(relay);
  urls['validator-3'] = `http://127.0.0.1:${relay.address().port}`;
  const stalled = createLedger({ manifest, urls, directory: privateDirectory, timeout: 500 });
  await assert.rejects(stalled.commit(first), /three durable replica confirmations/);
  allowCommit = true;
  const recovered = createLedger({ manifest, urls, directory: privateDirectory, timeout: 500 });
  const history = await recovered.recover();
  assert.equal(history.length, 2);
  assert.deepEqual(history[1].entry, first);
  assert.equal((await recovered.commit(first)).hash, history[1].hash);
});
