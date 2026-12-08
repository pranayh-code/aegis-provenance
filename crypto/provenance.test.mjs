import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPublicKey, verify } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  canonicalBytes,
  createIdentity,
  decryptDistribution,
  encryptDistribution,
  extractWatermark,
  makeSamplePdf,
  sha256Hex,
  signAuthorization,
  signDistributionDigest,
  validateIdentity,
  validatePublicIdentity,
  verifyAuthorization,
  verifyDistribution,
  verifyEvidence,
  verifyRecord,
} from '../public/lib/provenance.mjs';

const sender = createIdentity('Local issuer');
const alice = createIdentity('Alice Example');
const bob = createIdentity('Bob Example');
const packageInputs = {
  pdfBytes: await makeSamplePdf(),
  filename: 'breakwater.pdf',
  sender,
  recipients: [alice.publicIdentity, bob.publicIdentity],
};
const envelope = await encryptDistribution(packageInputs);
const open = (recipient, pkg = envelope) => decryptDistribution({ envelope: pkg, recipient, sender: sender.publicIdentity });

test('validates credential pairing and binds identity to both keys and name', () => {
  assert.ok(validateIdentity(alice));
  assert.ok(validatePublicIdentity(alice.publicIdentity));
  assert.equal(validatePublicIdentity({ ...alice.publicIdentity, name: 'Someone else' }), false);
  assert.equal(validateIdentity({ ...alice, privateIdentity: { ...bob.privateIdentity, id: alice.publicIdentity.id } }), false);
});

test('opens one encrypted payload with two recipients and fresh sessions on repeat', async () => {
  assert.equal(envelope.wraps.length, 2);
  assert.deepEqual(Object.keys(envelope.payload).sort(), ['ciphertext', 'iv']);
  assert.ok(verifyDistribution(envelope, sender.publicIdentity));
  const copies = await Promise.all([open(alice), open(bob), open(alice)]);
  assert.equal(new Set(copies.map(({ record }) => record.sessionId)).size, 3);
  assert.equal(new Set(copies.map(({ record }) => record.outputHash)).size, 3);
  for (const [index, { pdfBytes, record, entry }] of copies.entries()) {
    assert.equal(record.documentHash, sha256Hex(packageInputs.pdfBytes));
    assert.equal(record.sessionId, await extractWatermark(pdfBytes));
    assert.ok(await verifyEvidence(pdfBytes, record));
    assert.ok(verifyRecord(record, entry.signature, index === 1 ? bob.publicIdentity : alice.publicIdentity));
    assert.ok(verifyAuthorization(entry.authorization, entry.authorizationSignature, sender.publicIdentity));
  }
  await assert.rejects(() => open(createIdentity('Outside the roster')), /outside the authorized/);
  await assert.rejects(() => extractWatermark(packageInputs.pdfBytes), /No Aegis/);
});

test('rejects modified ciphertext, foreign issuer, altered record and transplanted token', async () => {
  const tamperedEnvelope = structuredClone(envelope);
  const original = tamperedEnvelope.payload.ciphertext;
  tamperedEnvelope.payload.ciphertext = (original[0] === 'A' ? 'B' : 'A') + original.slice(1);
  await assert.rejects(() => open(alice, tamperedEnvelope), /issuer verification/);
  assert.equal(verifyDistribution(envelope, bob.publicIdentity), false);

  const first = await open(alice);
  const second = await open(bob);
  assert.equal(verifyRecord({ ...first.record, recipientId: bob.publicIdentity.id }, first.signature, bob.publicIdentity), false);
  const decoder = new TextDecoder('latin1');
  const contents = decoder.decode(second.pdfBytes);
  const offset = contents.indexOf(second.record.sessionId);
  assert.notEqual(offset, -1);
  const transplanted = second.pdfBytes.slice();
  transplanted.set(new TextEncoder().encode(first.record.sessionId), offset);
  assert.equal(await extractWatermark(transplanted), first.record.sessionId);
  assert.equal(await verifyEvidence(transplanted, first.record), false);
});

test('limits offline issuance callback to authorization and a digest', async () => {
  let called = false;
  const externallySigned = await encryptDistribution({
    ...packageInputs,
    sender: sender.publicIdentity,
    authorize: async (inputs) => {
      called = true;
      assert.deepEqual(Object.keys(inputs).sort(), ['authorization', 'distributionDigest']);
      return {
        authorizationSignature: signAuthorization(inputs.authorization, sender.privateIdentity),
        signature: signDistributionDigest(inputs.distributionDigest, sender.privateIdentity),
      };
    },
  });
  assert.ok(called);
  assert.ok(verifyDistribution(externallySigned, sender.publicIdentity));
  await open(alice, externallySigned);
});

test('produces pure FIPS 204 signatures independently verified by Node crypto', async () => {
  const { record, signature } = await open(alice);
  const rawKey = Buffer.from(alice.publicIdentity.signingPublicKey, 'base64url');
  // SPKI with id-ml-dsa-65 (2.16.840.1.101.3.4.3.18) and a 1952-byte public key.
  const spki = Buffer.concat([Buffer.from('308207B2300B0609608648016503040312038207A100', 'hex'), rawKey]);
  const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const message = Buffer.concat([Buffer.from('AEGIS-PROVENANCE-DECRYPTION-v1\n'), canonicalBytes(record)]);
  assert.ok(verify(null, message, publicKey, Buffer.from(signature, 'base64url')));
});

const renderer = spawnSync('pdftoppm', ['-v'], { stdio: 'ignore' });
test('renders original and both marked copies to identical pixels', { skip: renderer.status !== 0 }, async () => {
  const temp = await mkdtemp(join(tmpdir(), 'aegis-render-'));
  try {
    const variants = [packageInputs.pdfBytes, (await open(alice)).pdfBytes, (await open(bob)).pdfBytes];
    const renders = [];
    for (const [index, pdfBytes] of variants.entries()) {
      const name = join(temp, String(index));
      await writeFile(`${name}.pdf`, pdfBytes);
      const command = spawnSync('pdftoppm', ['-r', '108', '-png', '-singlefile', `${name}.pdf`, name], { encoding: 'utf8' });
      assert.equal(command.status, 0, command.stderr);
      assert.doesNotMatch(command.stderr, /Syntax (Error|Warning)/);
      renders.push(await readFile(`${name}.png`));
    }
    assert.deepEqual(renders[0], renders[1]);
    assert.deepEqual(renders[0], renders[2]);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
