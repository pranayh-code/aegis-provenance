import { ml_dsa65, ml_kem768, sha256 } from './vendor.mjs';
import { extractWatermark, MAX_PDF_BYTES, validateDistributionPdf, watermarkPdf } from './pdf.mjs';

export { extractWatermark, makeSamplePdf, MAX_PDF_BYTES } from './pdf.mjs';

const encoder = new TextEncoder();
const hashPattern = /^[a-f0-9]{64}$/;
const tokenPattern = /^[a-f0-9]{32}$/;
const base64Pattern = /^[A-Za-z0-9_-]+$/;
const MAX_RECIPIENTS = 32;
const SUITE = 'ML-KEM-768+HKDF-SHA256+AES-256-GCM+ML-DSA-65';
const domains = Object.freeze({
  identity: 'AEGIS-PROVENANCE-IDENTITY-v1',
  authorization: 'AEGIS-PROVENANCE-AUTHORIZATION-v1',
  envelope: 'AEGIS-PROVENANCE-ENVELOPE-v1',
  signature: 'AEGIS-PROVENANCE-DISTRIBUTION-v1',
  record: 'AEGIS-PROVENANCE-DECRYPTION-v1',
  payload: 'AEGIS-PROVENANCE-PAYLOAD-v1',
  wrap: 'AEGIS-PROVENANCE-WRAP-v1',
  derive: 'AEGIS-PROVENANCE-KEY-v1',
});

function canonicalJson(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean'
      || (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new TypeError('Canonical data must be a JSON value.');
}

export function canonicalBytes(value) {
  return encoder.encode(canonicalJson(value));
}

function signedBytes(domain, value) {
  return encoder.encode(`${domain}\n${canonicalJson(value)}`);
}

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function sha256Hex(bytes) {
  return hex(sha256(bytes));
}

function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function encode64(bytes) {
  const parts = [];
  for (let index = 0; index < bytes.length; index += 0x8000) {
    parts.push(String.fromCharCode(...bytes.subarray(index, index + 0x8000)));
  }
  return btoa(parts.join('')).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode64(encoded) {
  const binary = atob(encoded.replaceAll('-', '+').replaceAll('_', '/'));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function validBytes(encoded, size) {
  if (typeof encoded !== 'string' || encoded.length !== Math.ceil((size * 8) / 6) || !base64Pattern.test(encoded)) return false;
  return encode64(decode64(encoded)) === encoded;
}

function hasKeys(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function validName(name) {
  return typeof name === 'string' && name.length > 0 && name.length <= 64
    && name.trim().normalize('NFC') === name && !/[\p{Cc}\p{Cf}]/u.test(name);
}

function validTimestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value)) return false;
  const parsed = new Date(value);
  return Number.isFinite(parsed.valueOf()) && parsed.toISOString() === value;
}

function validHash(value) {
  return typeof value === 'string' && hashPattern.test(value);
}

function validToken(value) {
  return typeof value === 'string' && tokenPattern.test(value);
}

export function createIdentity(displayName) {
  const name = typeof displayName === 'string' ? displayName.trim().normalize('NFC') : '';
  if (!validName(name)) throw new Error('Enter a name between 1 and 64 visible characters.');
  const kem = ml_kem768.keygen();
  const signing = ml_dsa65.keygen();
  const keys = { name, kemPublicKey: encode64(kem.publicKey), signingPublicKey: encode64(signing.publicKey) };
  const id = sha256Hex(signedBytes(domains.identity, keys));
  const privateIdentity = { id, kemSecretKey: encode64(kem.secretKey), signingSecretKey: encode64(signing.secretKey) };
  kem.secretKey.fill(0);
  signing.secretKey.fill(0);
  return { publicIdentity: { id, ...keys }, privateIdentity };
}

export function validatePublicIdentity(identity) {
  if (!hasKeys(identity, ['id', 'name', 'kemPublicKey', 'signingPublicKey'])) return false;
  const { id, ...keys } = identity;
  return validName(keys.name) && validHash(id)
    && validBytes(keys.kemPublicKey, ml_kem768.lengths.publicKey)
    && validBytes(keys.signingPublicKey, ml_dsa65.lengths.publicKey)
    && sha256Hex(signedBytes(domains.identity, keys)) === id;
}

export function validateIdentity(identity) {
  if (!validatePublicIdentity(identity?.publicIdentity)) return false;
  const { publicIdentity, privateIdentity } = identity;
  if (!hasKeys(privateIdentity, ['id', 'kemSecretKey', 'signingSecretKey']) || privateIdentity.id !== publicIdentity.id
      || !validBytes(privateIdentity.kemSecretKey, ml_kem768.lengths.secretKey)
      || !validBytes(privateIdentity.signingSecretKey, ml_dsa65.lengths.secretKey)) return false;
  const kemSecret = decode64(privateIdentity.kemSecretKey);
  const signingSecret = decode64(privateIdentity.signingSecretKey);
  try {
    return encode64(ml_kem768.getPublicKey(kemSecret)) === publicIdentity.kemPublicKey
      && encode64(ml_dsa65.getPublicKey(signingSecret)) === publicIdentity.signingPublicKey;
  } catch {
    return false;
  } finally {
    kemSecret.fill(0);
    signingSecret.fill(0);
  }
}

function signValue(domain, value, privateIdentity) {
  if (!validBytes(privateIdentity?.signingSecretKey, ml_dsa65.lengths.secretKey)) {
    throw new Error('Invalid private signing key.');
  }
  const key = decode64(privateIdentity.signingSecretKey);
  try {
    return encode64(ml_dsa65.sign(signedBytes(domain, value), key));
  } finally {
    key.fill(0);
  }
}

function verifyValue(domain, value, signature, publicIdentity) {
  if (!validBytes(signature, ml_dsa65.lengths.signature)
      || !validBytes(publicIdentity?.signingPublicKey, ml_dsa65.lengths.publicKey)) return false;
  try {
    return ml_dsa65.verify(decode64(signature), signedBytes(domain, value), decode64(publicIdentity.signingPublicKey));
  } catch {
    return false;
  }
}

function validAuthorization(authorization) {
  if (!hasKeys(authorization, ['version', 'distributionId', 'documentHash', 'recipients'])
      || authorization.version !== 1 || !validToken(authorization.distributionId)
      || !validHash(authorization.documentHash) || !Array.isArray(authorization.recipients)
      || authorization.recipients.length < 1 || authorization.recipients.length > MAX_RECIPIENTS) return false;
  const ids = new Set();
  for (const recipient of authorization.recipients) {
    if (!hasKeys(recipient, ['id', 'name', 'signingPublicKey']) || !validHash(recipient.id)
        || !validName(recipient.name) || !validBytes(recipient.signingPublicKey, ml_dsa65.lengths.publicKey)
        || ids.has(recipient.id)) return false;
    ids.add(recipient.id);
  }
  return true;
}

export function signAuthorization(authorization, privateIdentity) {
  if (!validAuthorization(authorization)) throw new Error('Invalid distribution authorization.');
  return signValue(domains.authorization, authorization, privateIdentity);
}

export function verifyAuthorization(authorization, signature, issuerPublicIdentity) {
  return validAuthorization(authorization)
    && verifyValue(domains.authorization, authorization, signature, issuerPublicIdentity);
}

export function signDistributionDigest(distributionDigest, privateIdentity) {
  if (!validHash(distributionDigest)) throw new Error('Invalid distribution digest.');
  return signValue(domains.signature, distributionDigest, privateIdentity);
}

function validRecord(record) {
  return hasKeys(record, ['version', 'distributionId', 'documentHash', 'sessionId', 'recipientId', 'issuedAt', 'outputHash'])
    && record.version === 1 && validToken(record.distributionId) && validHash(record.documentHash)
    && validToken(record.sessionId) && validHash(record.recipientId) && validTimestamp(record.issuedAt)
    && validHash(record.outputHash);
}

export function verifyRecord(record, signature, publicIdentity) {
  return validRecord(record) && record.recipientId === publicIdentity?.id
    && verifyValue(domains.record, record, signature, publicIdentity);
}

function normalizeFilename(filename) {
  return typeof filename === 'string'
    ? filename.split(/[\\/]/).pop().replace(/[\p{Cc}\p{Cf}:*?"<>|]/gu, '').trim().slice(0, 160) || 'document.pdf'
    : 'document.pdf';
}

function validEnvelope(body) {
  if (!hasKeys(body, ['version', 'suite', 'manifest', 'authorization', 'payload', 'wraps'])
      || body.version !== 1 || body.suite !== SUITE || !validAuthorization(body.authorization)) return false;
  const { manifest, authorization, payload, wraps } = body;
  if (!hasKeys(manifest, ['distributionId', 'documentHash', 'filename', 'senderId', 'recipientIds', 'createdAt'])
      || manifest.distributionId !== authorization.distributionId || manifest.documentHash !== authorization.documentHash
      || typeof manifest.filename !== 'string' || normalizeFilename(manifest.filename) !== manifest.filename
      || !validHash(manifest.senderId) || !validTimestamp(manifest.createdAt)
      || !Array.isArray(manifest.recipientIds) || manifest.recipientIds.length !== authorization.recipients.length
      || !manifest.recipientIds.every((id, index) => id === authorization.recipients[index].id)) return false;
  if (!hasKeys(payload, ['iv', 'ciphertext']) || !validBytes(payload.iv, 12)
      || typeof payload.ciphertext !== 'string' || payload.ciphertext.length < 24
      || payload.ciphertext.length > Math.ceil(((MAX_PDF_BYTES + 16) * 8) / 6)
      || payload.ciphertext.length % 4 === 1 || !base64Pattern.test(payload.ciphertext)) return false;
  return Array.isArray(wraps) && wraps.length === manifest.recipientIds.length
    && wraps.every((wrap, index) => (
      hasKeys(wrap, ['recipientId', 'encapsulation', 'iv', 'ciphertext'])
      && wrap.recipientId === manifest.recipientIds[index] && validBytes(wrap.iv, 12)
      && validBytes(wrap.encapsulation, ml_kem768.lengths.cipherText) && validBytes(wrap.ciphertext, 48)
    ));
}

function digestEnvelope(body) {
  return sha256Hex(signedBytes(domains.envelope, body));
}

export function verifyDistribution(envelope, senderPublicIdentity) {
  if (!validatePublicIdentity(senderPublicIdentity) || envelope === null || typeof envelope !== 'object') return false;
  const { signature, authorizationSignature, ...body } = envelope;
  return validEnvelope(body) && body.manifest.senderId === senderPublicIdentity.id
    && verifyAuthorization(body.authorization, authorizationSignature, senderPublicIdentity)
    && verifyValue(domains.signature, digestEnvelope(body), signature, senderPublicIdentity);
}

function aesKey(keyBytes, usages) {
  return globalThis.crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, usages);
}

function aesParameters(iv, additionalData) {
  return { name: 'AES-GCM', iv, additionalData, tagLength: 128 };
}

function scope(manifest) {
  return { distributionId: manifest.distributionId, documentHash: manifest.documentHash, senderId: manifest.senderId };
}

async function wrappingKey(sharedSecret, manifest, recipientId, usage) {
  const baseKey = await globalThis.crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: encoder.encode(manifest.distributionId),
      info: signedBytes(domains.derive, { ...scope(manifest), recipientId, suite: SUITE }),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

async function makeWrap(recipient, manifest, contentKey) {
  const recipientId = recipient.id;
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(decode64(recipient.kemPublicKey));
  const iv = randomBytes(12);
  try {
    const key = await wrappingKey(sharedSecret, manifest, recipientId, 'encrypt');
    const additionalData = signedBytes(domains.wrap, { ...scope(manifest), recipientId });
    const wrapped = await globalThis.crypto.subtle.encrypt(aesParameters(iv, additionalData), key, contentKey);
    return { recipientId, encapsulation: encode64(cipherText), iv: encode64(iv), ciphertext: encode64(new Uint8Array(wrapped)) };
  } finally {
    sharedSecret.fill(0);
  }
}

export async function encryptDistribution({ pdfBytes, filename, sender, recipients, authorize }) {
  const senderPublic = sender?.publicIdentity ?? sender;
  if (!validatePublicIdentity(senderPublic) || (!authorize && !validateIdentity(sender))) {
    throw new Error('Choose a valid issuing identity.');
  }
  if (!Array.isArray(recipients) || recipients.length < 1 || recipients.length > MAX_RECIPIENTS
      || !recipients.every(validatePublicIdentity) || new Set(recipients.map(({ id }) => id)).size !== recipients.length) {
    throw new Error('Choose between 1 and 32 distinct recipient identities.');
  }
  await validateDistributionPdf(pdfBytes);
  const manifest = {
    distributionId: hex(randomBytes(16)),
    documentHash: sha256Hex(pdfBytes),
    filename: normalizeFilename(filename),
    senderId: senderPublic.id,
    recipientIds: recipients.map(({ id }) => id),
    createdAt: new Date().toISOString(),
  };
  const authorization = {
    version: 1,
    distributionId: manifest.distributionId,
    documentHash: manifest.documentHash,
    recipients: recipients.map(({ id, name, signingPublicKey }) => ({ id, name, signingPublicKey })),
  };
  const iv = randomBytes(12);
  const contentKey = randomBytes(32);
  let payload;
  let wraps;
  try {
    const key = await aesKey(contentKey, ['encrypt']);
    const aad = signedBytes(domains.payload, manifest);
    const ciphertext = await globalThis.crypto.subtle.encrypt(aesParameters(iv, aad), key, pdfBytes);
    payload = { iv: encode64(iv), ciphertext: encode64(new Uint8Array(ciphertext)) };
    // Keep the key live until all asynchronous wrapping operations have completed.
    wraps = [];
    for (const recipient of recipients) wraps.push(await makeWrap(recipient, manifest, contentKey));
  } finally {
    contentKey.fill(0);
  }
  const body = { version: 1, suite: SUITE, manifest, authorization, payload, wraps };
  const distributionDigest = digestEnvelope(body);
  const { authorizationSignature, signature } = authorize
    ? await authorize({ authorization, distributionDigest })
    : {
      authorizationSignature: signAuthorization(authorization, sender.privateIdentity),
      signature: signDistributionDigest(distributionDigest, sender.privateIdentity),
    };
  const envelope = { ...body, authorizationSignature, signature };
  if (!verifyDistribution(envelope, senderPublic)) throw new Error('Issuer signatures could not be verified.');
  return envelope;
}

export async function decryptDistribution({ envelope, recipient, sender }) {
  if (!verifyDistribution(envelope, sender)) throw new Error('The encrypted package failed issuer verification.');
  if (!validateIdentity(recipient)) throw new Error('Choose a valid local recipient credential.');
  const { manifest, authorization, authorizationSignature, payload, wraps } = envelope;
  const recipientId = recipient.publicIdentity.id;
  const wrap = wraps.find((candidate) => candidate.recipientId === recipientId);
  const recipientBinding = authorization.recipients.find((candidate) => candidate.id === recipientId);
  if (!wrap || recipientBinding.signingPublicKey !== recipient.publicIdentity.signingPublicKey) {
    throw new Error('This identity is outside the authorized recipient list.');
  }

  const kemSecret = decode64(recipient.privateIdentity.kemSecretKey);
  let sharedSecret;
  let contentKey;
  let original;
  try {
    sharedSecret = ml_kem768.decapsulate(decode64(wrap.encapsulation), kemSecret);
    const key = await wrappingKey(sharedSecret, manifest, recipientId, 'decrypt');
    const wrapAad = signedBytes(domains.wrap, { ...scope(manifest), recipientId });
    contentKey = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      aesParameters(decode64(wrap.iv), wrapAad),
      key,
      decode64(wrap.ciphertext),
    ));
    const payloadAad = signedBytes(domains.payload, manifest);
    original = new Uint8Array(await globalThis.crypto.subtle.decrypt(
      aesParameters(decode64(payload.iv), payloadAad),
      await aesKey(contentKey, ['decrypt']),
      decode64(payload.ciphertext),
    ));
  } catch {
    throw new Error('The recipient could not authenticate or decrypt this package.');
  } finally {
    kemSecret.fill(0);
    sharedSecret?.fill(0);
    contentKey?.fill(0);
  }

  const sessionId = hex(randomBytes(16));
  // The lookup token is public to auditors. An independent PDF-only nonce prevents
  // reconstructing the exact signed output using only that token and the source PDF.
  const releaseNonce = hex(randomBytes(16));
  let pdfBytes;
  try {
    if (sha256Hex(original) !== manifest.documentHash) throw new Error('The decrypted document digest does not match.');
    pdfBytes = await watermarkPdf(original, sessionId, releaseNonce);
  } finally {
    original.fill(0);
  }
  const record = {
    version: 1,
    distributionId: manifest.distributionId,
    documentHash: manifest.documentHash,
    sessionId,
    recipientId,
    issuedAt: new Date().toISOString(),
    outputHash: sha256Hex(pdfBytes),
  };
  const signature = signValue(domains.record, record, recipient.privateIdentity);
  return {
    pdfBytes,
    record,
    signature,
    entry: { record, signature, authorization, authorizationSignature },
  };
}

export async function verifyEvidence(pdfBytes, record) {
  if (!validRecord(record)) return false;
  try {
    return await extractWatermark(pdfBytes) === record.sessionId && sha256Hex(pdfBytes) === record.outputHash;
  } catch {
    return false;
  }
}
