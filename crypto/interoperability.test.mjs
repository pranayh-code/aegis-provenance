import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  decapsulate, encapsulate, hkdfSync, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  canonicalBytes, createIdentity, decryptDistribution, encryptDistribution, extractWatermark,
  makeSamplePdf, signDistributionDigest, verifyEvidence, verifyRecord,
} from '../public/lib/provenance.mjs';

const issuer = createIdentity('Interop issuer');
const alice = createIdentity('Interop Alice');
const bob = createIdentity('Interop Bob');
const source = await makeSamplePdf();
const envelope = await encryptDistribution({
  pdfBytes: source,
  filename: 'interop.pdf',
  sender: issuer,
  recipients: [alice.publicIdentity, bob.publicIdentity],
});

const decode = value => Buffer.from(value, 'base64url');
const open = (recipient, candidate = envelope) => decryptDistribution({
  envelope: candidate, recipient, sender: issuer.publicIdentity,
});

// RFC 9935 wraps the 1184-byte public key in SPKI and the 2400-byte expanded private
// key in PKCS#8 with an inner OCTET STRING. Both use OID 2.16.840.1.101.3.4.4.2.
const spkiPrefix = Buffer.from('308204B2300B0609608648016503040402038204A100', 'hex');
const pkcs8Prefix = Buffer.from('30820978020100300B06096086480165030404020482096404820960', 'hex');

function decapsulationKey(recipient) {
  return createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, decode(recipient.privateIdentity.kemSecretKey)]),
    format: 'der',
    type: 'pkcs8',
  });
}

function protocolBytes(domain, value) {
  const sorted = Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]));
  return Buffer.from(`AEGIS-PROVENANCE-${domain}-v1\n${JSON.stringify(sorted)}`);
}

function wrapScope({ distributionId, documentHash, senderId }, recipientId) {
  return { distributionId, documentHash, senderId, recipientId };
}

function wrappingKey(sharedKey, { manifest, suite }, recipientId) {
  const context = protocolBytes('KEY', { ...wrapScope(manifest, recipientId), suite });
  return hkdfSync('sha256', sharedKey, manifest.distributionId, context, 32);
}

function decryptGcm({ ciphertext, iv }, key, aad) {
  const bytes = decode(ciphertext);
  const decipher = createDecipheriv('aes-256-gcm', key, decode(iv), { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(bytes.subarray(-16));
  return Buffer.concat([decipher.update(bytes.subarray(0, -16)), decipher.final()]);
}

function unwrapContentKey(recipient, wrap, kemKey = decapsulationKey(recipient)) {
  const sharedKey = decapsulate(kemKey, decode(wrap.encapsulation));
  const key = wrappingKey(sharedKey, envelope, wrap.recipientId);
  return decryptGcm(wrap, key, protocolBytes('WRAP', wrapScope(envelope.manifest, wrap.recipientId)));
}

test('OpenSSL decrypts the same Noble package using either authorized ML-KEM-768 wrap', () => {
  const [aliceWrap, bobWrap] = envelope.wraps;
  const aliceKey = unwrapContentKey(alice, aliceWrap);
  const bobKey = unwrapContentKey(bob, bobWrap);
  assert.deepEqual(aliceKey, bobKey);
  const recovered = decryptGcm(envelope.payload, bobKey, protocolBytes('PAYLOAD', envelope.manifest));
  assert.deepEqual(recovered, Buffer.from(source));
  assert.throws(() => unwrapContentKey(bob, aliceWrap));
});

test('the browser accepts an OpenSSL ML-KEM-768 wrap and rejects an invalid encapsulation', async () => {
  const [aliceWrap, bobWrap] = envelope.wraps;
  const contentKey = unwrapContentKey(alice, aliceWrap);
  const publicKey = createPublicKey({
    key: Buffer.concat([spkiPrefix, decode(bob.publicIdentity.kemPublicKey)]),
    format: 'der',
    type: 'spki',
  });
  const { ciphertext, sharedKey } = encapsulate(publicKey);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', wrappingKey(sharedKey, envelope, bobWrap.recipientId), iv);
  cipher.setAAD(protocolBytes('WRAP', wrapScope(envelope.manifest, bobWrap.recipientId)));
  const wrappedKey = Buffer.concat([cipher.update(contentKey), cipher.final(), cipher.getAuthTag()]);

  function signedPackage(encapsulation) {
    const { authorizationSignature, signature: _originalSignature, ...body } = envelope;
    const updated = {
      ...body,
      wraps: [aliceWrap, {
        recipientId: bobWrap.recipientId,
        encapsulation: encapsulation.toString('base64url'),
        iv: iv.toString('base64url'),
        ciphertext: wrappedKey.toString('base64url'),
      }],
    };
    const digest = createHash('sha256').update('AEGIS-PROVENANCE-ENVELOPE-v1\n')
      .update(canonicalBytes(updated)).digest('hex');
    return { ...updated, authorizationSignature, signature: signDistributionDigest(digest, issuer.privateIdentity) };
  }

  const { pdfBytes, record, signature } = await open(bob, signedPackage(ciphertext));
  assert.equal(record.documentHash, createHash('sha256').update(source).digest('hex'));
  assert.ok(verifyRecord(record, signature, bob.publicIdentity));
  assert.ok(await verifyEvidence(pdfBytes, record));

  const tampered = Buffer.from(ciphertext);
  tampered[0] ^= 1;
  // The new test signature keeps issuer verification valid. Authentication must fail
  // when the recipient tries to use the implicit-rejection key for the unchanged wrap.
  await assert.rejects(() => open(bob, signedPackage(tampered)), /could not authenticate or decrypt/);
});

const qpdf = process.env.AEGIS_QPDF || 'qpdf';
const qpdfProbe = spawnSync(qpdf, ['--version'], { encoding: 'utf8' });
const skipQpdf = !process.env.AEGIS_QPDF && qpdfProbe.error?.code === 'ENOENT' ? 'qpdf is not installed' : false;

function runQpdf(args) {
  const result = spawnSync(qpdf, args, { encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr || result.stdout);
}

test('qpdf validates both watermarked PDFs and a rewrite fails exact-byte verification', { skip: skipQpdf }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'aegis-qpdf-'));
  try {
    const copies = await Promise.all([open(alice), open(bob)]);
    const variants = [source, ...copies.map(copy => copy.pdfBytes)];
    for (const [index, pdfBytes] of variants.entries()) {
      const file = join(directory, `${index}.pdf`);
      await writeFile(file, pdfBytes);
      runQpdf(['--check', file]);
    }

    const exactCopy = await readFile(join(directory, '1.pdf'));
    assert.ok(await verifyEvidence(exactCopy, copies[0].record));
    const rewritten = join(directory, 'rewrite.pdf');
    runQpdf(['--stream-data=preserve', '--object-streams=generate', join(directory, '1.pdf'), rewritten]);
    runQpdf(['--check', rewritten]);
    const rewrittenBytes = await readFile(rewritten);
    assert.equal(await extractWatermark(rewrittenBytes), copies[0].record.sessionId);
    assert.equal(await verifyEvidence(rewrittenBytes, copies[0].record), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
