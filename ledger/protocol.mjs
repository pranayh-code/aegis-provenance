import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { authorizationMessage, canonicalJSON, message, recordMessage } from './messages.mjs';

export const validatorIds = Object.freeze(['validator-1', 'validator-2', 'validator-3', 'validator-4']);
export const quorum = 3;

const publicKeyPrefix = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const digestPattern = /^[0-9a-f]{64}$/;
const sessionPattern = /^[0-9a-f]{32}$/;

export function assert(condition, description) {
  if (!condition) throw new Error(description);
}

function hasFields(value, fields) {
  return value && !Array.isArray(value) && typeof value === 'object'
    && Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function isDate(value) {
  return matches(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
    && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

function isName(value) {
  return typeof value === 'string' && value.trim().normalize('NFC') === value
    && value.length > 0 && value.length <= 64 && !/[\p{Cc}\p{Cf}]/u.test(value);
}

function matches(value, pattern) {
  return typeof value === 'string' && pattern.test(value);
}

export function digest(value) {
  return createHash('sha256').update(canonicalJSON(value)).digest('hex');
}

export function rawPublicKey(key) {
  const der = key.export({ type: 'spki', format: 'der' });
  assert(key.asymmetricKeyType === 'ml-dsa-65' && der.subarray(0, publicKeyPrefix.length).equals(publicKeyPrefix),
    'Expected an ML-DSA-65 public key.');
  return der.subarray(publicKeyPrefix.length).toString('base64url');
}

function decode(value, length) {
  assert(typeof value === 'string' && value.length === Math.ceil(length * 4 / 3)
    && /^[A-Za-z0-9_-]+$/.test(value), 'Invalid base64url field.');
  const bytes = Buffer.from(value, 'base64url');
  assert(bytes.length === length && bytes.toString('base64url') === value, 'Invalid base64url encoding.');
  return bytes;
}

function publicKey(value) {
  const der = Buffer.concat([publicKeyPrefix, decode(value, 1952)]);
  return createPublicKey({ key: der, type: 'spki', format: 'der' });
}

function verifySignature(bytes, signature, key) {
  try {
    return verify(null, bytes, publicKey(key), decode(signature, 3309));
  } catch {
    return false;
  }
}

export function signMessage(domain, value, key) {
  return sign(null, message(domain, value), key).toString('base64url');
}

export function verifyMessage(domain, value, signature, key) {
  return verifySignature(message(domain, value), signature, key);
}

export function createManifest({ senderPublicIdentity, coordinatorPublicKey, validators }) {
  const sender = { id: senderPublicIdentity.id, name: senderPublicIdentity.name,
    kemPublicKey: senderPublicIdentity.kemPublicKey, signingPublicKey: senderPublicIdentity.signingPublicKey };
  const config = { version: 1, quorum, sender, coordinatorPublicKey, validators };
  const manifest = { ...config, chainId: digest(config) };
  validateManifest(manifest);
  return manifest;
}

export function validateManifest(manifest) {
  assert(hasFields(manifest, ['version', 'quorum', 'sender', 'coordinatorPublicKey', 'validators', 'chainId'])
    && manifest.version === 1 && manifest.quorum === quorum, 'Invalid ledger trust manifest.');
  const { chainId, ...config } = manifest;
  assert(chainId === digest(config), 'Trust manifest fingerprint mismatch.');
  assert(hasFields(config.sender, ['id', 'name', 'kemPublicKey', 'signingPublicKey'])
    && matches(config.sender.id, digestPattern) && isName(config.sender.name), 'Invalid pinned sender identity.');
  const { id, ...identity } = config.sender;
  assert(createHash('sha256').update(message('IDENTITY', identity)).digest('hex') === id,
    'Pinned sender ID does not match its public keys.');
  decode(identity.kemPublicKey, 1184);
  assert(Array.isArray(config.validators) && config.validators.length === validatorIds.length,
    'The trust manifest requires four validators.');
  config.validators.forEach((validator, index) => {
    assert(hasFields(validator, ['id', 'name', 'publicKey']) && validator.id === validatorIds[index]
      && isName(validator.name), 'Invalid validator identity.');
  });
  const keys = [config.sender.signingPublicKey, config.coordinatorPublicKey, ...config.validators.map(v => v.publicKey)];
  assert(new Set(keys).size === keys.length, 'Every ledger role requires a distinct signing key.');
  keys.forEach(publicKey);
  return manifest;
}

export function verifyEntry(entry, manifest) {
  assert(hasFields(entry, ['record', 'signature', 'authorization', 'authorizationSignature']),
    'Invalid provenance entry.');
  const { record, authorization } = entry;
  assert(hasFields(record, ['version', 'distributionId', 'documentHash', 'sessionId', 'recipientId', 'issuedAt', 'outputHash'])
    && record.version === 1 && matches(record.distributionId, sessionPattern) && matches(record.sessionId, sessionPattern)
    && [record.documentHash, record.recipientId, record.outputHash].every(value => matches(value, digestPattern))
    && isDate(record.issuedAt), 'Invalid decryption record.');
  assert(hasFields(authorization, ['version', 'distributionId', 'documentHash', 'recipients'])
    && authorization.version === 1 && record.distributionId === authorization.distributionId
    && record.documentHash === authorization.documentHash && Array.isArray(authorization.recipients)
    && authorization.recipients.length > 0 && authorization.recipients.length <= 32,
  'Decryption record does not match the sender authorization.');
  const ids = new Set();
  for (const recipient of authorization.recipients) {
    assert(hasFields(recipient, ['id', 'name', 'signingPublicKey']) && matches(recipient.id, digestPattern)
      && isName(recipient.name) && !ids.has(recipient.id), 'Invalid sender recipient list.');
    decode(recipient.signingPublicKey, 1952);
    ids.add(recipient.id);
  }
  const recipient = authorization.recipients.find(candidate => candidate.id === record.recipientId);
  assert(recipient, 'Recipient was not authorized by the sender.');
  assert(verifySignature(authorizationMessage(authorization), entry.authorizationSignature, manifest.sender.signingPublicKey),
    'Sender authorization signature failed verification.');
  assert(verifySignature(recordMessage(record), entry.signature, recipient.signingPublicKey),
    'Recipient signature failed verification.');
  return recipient;
}

export function tip(blocks, manifest) {
  return blocks.at(-1)?.hash ?? manifest.chainId;
}

export function makeProposal(entry, blocks, manifest, signingKey) {
  const header = {
    version: 1,
    chainId: manifest.chainId,
    height: blocks.length + 1,
    previousHash: tip(blocks, manifest),
    entryHash: digest(entry),
    proposedAt: new Date().toISOString(),
  };
  const hash = digest(header);
  return { header, hash, entry, proposalSignature: signMessage('PROPOSAL', { hash }, signingKey) };
}

export function verifyProposal(proposal, manifest, expectedHeight, previousHash, usedSessions) {
  assert(hasFields(proposal, ['header', 'hash', 'entry', 'proposalSignature']), 'Invalid ledger proposal.');
  const { header, hash, entry, proposalSignature } = proposal;
  assert(hasFields(header, ['version', 'chainId', 'height', 'previousHash', 'entryHash', 'proposedAt'])
    && header.version === 1 && header.chainId === manifest.chainId && header.height === expectedHeight
    && header.previousHash === previousHash && header.entryHash === digest(entry) && isDate(header.proposedAt)
    && hash === digest(header), 'Ledger header or previous block hash does not match.');
  assert(verifyMessage('PROPOSAL', { hash }, proposalSignature, manifest.coordinatorPublicKey),
    'Unrecognized ledger coordinator signature.');
  const recipient = verifyEntry(entry, manifest);
  assert(!usedSessions.has(entry.record.sessionId), 'Decryption session already appears in the ledger.');
  return recipient;
}

export function verifyEndorsement(endorsement, hash, manifest) {
  assert(hasFields(endorsement, ['validatorId', 'signature']), 'Malformed validator endorsement.');
  const validator = manifest.validators.find(candidate => candidate.id === endorsement.validatorId);
  assert(validator && verifyMessage('ENDORSEMENT', { hash }, endorsement.signature, validator.publicKey),
    'Validator endorsement failed verification.');
}

export function verifyChain(blocks, manifest) {
  assert(Array.isArray(blocks), 'Invalid ledger chain.');
  const usedSessions = new Set();
  const authorizedDistributions = new Map();
  let previousHash = manifest.chainId;
  for (const [index, block] of blocks.entries()) {
    assert(block && typeof block === 'object', 'Invalid ledger block.');
    const { endorsements, ...proposal } = block;
    verifyProposal(proposal, manifest, index + 1, previousHash, usedSessions);
    const ids = new Set();
    assert(Array.isArray(endorsements) && endorsements.length >= quorum
      && endorsements.length <= validatorIds.length, 'Block requires at least three validator endorsements.');
    for (const endorsement of endorsements) {
      verifyEndorsement(endorsement, block.hash, manifest);
      ids.add(endorsement.validatorId);
    }
    assert(ids.size === endorsements.length, 'Duplicate validator endorsements.');
    const { record, authorization } = block.entry;
    const authorizationDigest = digest(authorization);
    assert(!authorizedDistributions.has(record.distributionId)
      || authorizedDistributions.get(record.distributionId) === authorizationDigest,
    'Distribution ID is already bound to another authorization.');
    authorizedDistributions.set(record.distributionId, authorizationDigest);
    usedSessions.add(record.sessionId);
    previousHash = block.hash;
  }
  return blocks;
}

export function verifyProof(proof, pinnedManifest) {
  validateManifest(pinnedManifest);
  assert(hasFields(proof, ['version', 'chainId', 'sessionId', 'blocks']) && proof.version === 1
    && proof.chainId === pinnedManifest.chainId && matches(proof.sessionId, sessionPattern),
    'Evidence does not match the pinned ledger.');
  verifyChain(proof.blocks, pinnedManifest);
  const block = proof.blocks.at(-1);
  assert(block && block.entry.record.sessionId === proof.sessionId, 'Evidence lacks the requested decryption session.');
  return { recipient: verifyEntry(block.entry, pinnedManifest), record: block.entry.record, block };
}
