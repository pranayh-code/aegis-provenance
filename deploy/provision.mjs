import { createPublicKey } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createDirectory, createKey, loadKey, readOptionalJson, writeJson } from '../ledger/storage.mjs';
import { createManifest, rawPublicKey, validateManifest, validatorIds } from '../ledger/protocol.mjs';
import { createIdentity, validateIdentity } from '../public/lib/provenance.mjs';

const state = resolve(process.argv[2] ?? '/state');
const issuerDir = join(state, 'issuer');
const coordinatorDir = join(state, 'coordinator');
const trustDir = join(state, 'trust');
const issuerFile = join(issuerDir, 'issuer.json');
const manifestFile = join(trustDir, 'trust-manifest.json');
const names = ['Harbor', 'Meridian', 'Sentinel', 'Breakwater'];

function writeOrRead(file, value, mode) {
  try {
    writeJson(file, value, mode);
    return value;
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    return readOptionalJson(file);
  }
}

function signingKey(directory) {
  const keyFile = join(directory, 'private-key.pem');
  if (!existsSync(keyFile)) {
    try {
      return createKey(directory);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  return rawPublicKey(createPublicKey(readFileSync(keyFile)));
}

function hasLedgerHistory() {
  if (existsSync(join(coordinatorDir, 'pending.json'))) return true;
  return validatorIds.some(id => ['blocks', 'votes'].some(subdirectory => {
    const directory = join(state, id, subdirectory);
    return existsSync(directory) && readdirSync(directory).some(item => /^\d{10}\.json$/.test(item));
  }));
}

function verifyKeys(manifest) {
  validateManifest(manifest);
  const issuer = readOptionalJson(issuerFile);
  if (!validateIdentity(issuer) || issuer.publicIdentity.id !== manifest.sender.id) {
    throw new Error('The issuer key is missing or does not match the existing trust root');
  }
  loadKey(coordinatorDir, manifest.coordinatorPublicKey);
  for (const validator of manifest.validators) {
    loadKey(join(state, validator.id), validator.publicKey);
  }
}

function provision() {
  const existing = readOptionalJson(manifestFile);
  if (existing) {
    verifyKeys(existing);
    return existing;
  }
  if (hasLedgerHistory()) throw new Error('Restore the trust manifest before starting this ledger');

  createDirectory(issuerDir);
  createDirectory(trustDir);
  const issuer = readOptionalJson(issuerFile) ?? writeOrRead(issuerFile, createIdentity('Aegis Container Demo Authority'));
  if (!validateIdentity(issuer)) throw new Error('The issuer key is invalid');
  const coordinatorPublicKey = signingKey(coordinatorDir);
  const validators = validatorIds.map((id, index) => ({
    id,
    name: names[index],
    publicKey: signingKey(join(state, id)),
  }));
  const manifest = createManifest({ senderPublicIdentity: issuer.publicIdentity, coordinatorPublicKey, validators });
  const saved = writeOrRead(manifestFile, manifest, 0o644);
  verifyKeys(saved);
  return saved;
}

try {
  const manifest = provision();
  console.log(`Trust root ready · ${manifest.chainId}`);
} catch (error) {
  console.error(`Provisioning failed · ${error.message}`);
  process.exitCode = 1;
}
