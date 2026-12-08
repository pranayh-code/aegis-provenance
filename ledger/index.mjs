import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import {
  assert, createManifest, digest, makeProposal, quorum, tip, validateManifest, validatorIds,
  verifyChain, verifyEndorsement, verifyEntry, verifyMessage, verifyProposal,
} from './protocol.mjs';
import { createDirectory, createKey, loadKey, readOptionalJson, removeFile, writeJson } from './storage.mjs';
import { historyState } from './validator.mjs';

export { createManifest, validateManifest, verifyProof } from './protocol.mjs';
export { createKey } from './storage.mjs';
export { startValidator } from './validator.mjs';

const validatorNames = ['Harbor', 'Meridian', 'Sentinel', 'Breakwater'];

export function initNetwork({ directory, senderPublicIdentity }) {
  createDirectory(directory);
  const coordinatorPublicKey = createKey(join(directory, 'coordinator'));
  const validators = validatorIds.map((id, index) => ({
    id, name: validatorNames[index], publicKey: createKey(join(directory, id)),
  }));
  const manifest = createManifest({ senderPublicIdentity, coordinatorPublicKey, validators });
  writeJson(join(directory, 'trust-manifest.json'), manifest, 0o644);
  return manifest;
}

export function createLedger({ manifest, urls, directory, timeout = 2500 }) {
  manifest = validateManifest(structuredClone(manifest));
  const privateKey = loadKey(directory, manifest.coordinatorPublicKey);
  const pendingPath = join(directory, 'pending.json');
  const locations = manifest.validators.map(validator => ({
    ...validator, url: validatorUrl(urls[validator.id]),
  }));
  let queue = Promise.resolve();

  function serialize(operation) {
    const result = queue.then(operation);
    queue = result.catch(() => {});
    return result;
  }

  async function snapshot() {
    const nonce = randomBytes(32).toString('hex');
    const results = await Promise.all(locations.map(async validator => {
      try {
        const state = await fetchNode(validator, `/chain?nonce=${nonce}`);
        assert(state.id === validator.id, 'Validator responded with a different identity.');
        const blocks = verifyChain(state.blocks, manifest);
        assert(verifyMessage('CHAIN', historyState(blocks, manifest, validator.id, nonce),
          state.signature, validator.publicKey), 'Invalid signed ledger state.');
        return { id: validator.id, name: validator.name, online: true, height: blocks.length, blocks };
      } catch {
        return { id: validator.id, name: validator.name, online: false, height: null, blocks: [] };
      }
    }));
    const longest = results.reduce((best, state) => state.blocks.length > best.length ? state.blocks : best, []);
    for (const state of results) {
      assert(state.blocks.every((block, index) => block.hash === longest[index].hash),
        'Conflicting certified ledger histories detected.');
    }
    const validators = results.map(({ blocks, ...state }) => state);
    return {
      blocks: longest, validators, chainId: manifest.chainId, head: tip(longest, manifest),
      readQuorum: validators.filter(validator => validator.online).length >= quorum,
    };
  }

  async function fetchNode(validator, pathname, payload) {
    const options = { signal: AbortSignal.timeout(timeout), redirect: 'error' };
    if (payload !== undefined) {
      options.method = 'POST';
      options.headers = { 'Content-Type': 'application/json' };
      options.body = JSON.stringify(payload);
    }
    const response = await fetch(new URL(pathname, validator.url), options);
    const value = await response.json();
    assert(response.ok, value.error || `Validator returned HTTP ${response.status}.`);
    return value;
  }

  async function replicate(blocks) {
    const hash = blocks.at(-1).hash;
    const confirmations = await Promise.allSettled(locations.map(async validator => {
      const receipt = await fetchNode(validator, '/commit', { blocks });
      assert(receipt.validatorId === validator.id && verifyMessage('STORED', { hash },
        receipt.signature, validator.publicKey), 'Invalid durable storage confirmation.');
      return receipt;
    }));
    assert(confirmations.filter(result => result.status === 'fulfilled').length >= quorum,
      'Ledger requires three durable replica confirmations. Retry when validators are available.');
  }

  async function completePending(proposal, blocks) {
    const existing = blocks[proposal.header.height - 1];
    if (existing) {
      assert(existing.hash === proposal.hash, 'Pending proposal conflicts with a certified block.');
      await replicate(blocks);
      removeFile(pendingPath);
      return blocks;
    }

    const usedSessions = new Set(blocks.map(block => block.entry.record.sessionId));
    verifyProposal(proposal, manifest, blocks.length + 1, tip(blocks, manifest), usedSessions);
    const votes = await Promise.allSettled(locations.map(async validator => {
      const endorsement = await fetchNode(validator, '/vote', { ancestry: blocks, proposal });
      assert(endorsement.validatorId === validator.id, 'Validator returned a mismatched endorsement.');
      verifyEndorsement(endorsement, proposal.hash, manifest);
      return endorsement;
    }));
    const endorsements = votes.filter(result => result.status === 'fulfilled').map(result => result.value);
    assert(endorsements.length >= quorum, 'Ledger requires three validator endorsements. Retry when validators are available.');
    const certified = [...blocks, { ...proposal, endorsements }];
    verifyChain(certified, manifest);
    await replicate(certified);
    removeFile(pendingPath);
    return certified;
  }

  async function currentHistory() {
    const state = await snapshot();
    assert(state.readQuorum, 'At least three validators must be reachable for a ledger write.');
    const pending = readOptionalJson(pendingPath);
    return pending ? completePending(pending, state.blocks) : state.blocks;
  }

  function commit(entry) {
    entry = structuredClone(entry);
    return serialize(async () => {
      verifyEntry(entry, manifest);
      const blocks = await currentHistory();
      const { record, authorization } = entry;
      const existing = blocks.find(block => block.entry.record.sessionId === record.sessionId);
      if (existing) {
        assert(existing.header.entryHash === digest(entry), 'Decryption session was already used by a different record.');
        await replicate(blocks);
        return existing;
      }
      const matching = blocks.find(block => block.entry.record.distributionId === record.distributionId);
      assert(!matching || digest(matching.entry.authorization) === digest(authorization),
        'Distribution ID is already bound to another authorization.');
      const proposal = makeProposal(entry, blocks, manifest, privateKey);
      writeJson(pendingPath, proposal);
      return (await completePending(proposal, blocks)).at(-1);
    });
  }

  async function proof(sessionId) {
    const state = await snapshot();
    const index = state.blocks.findIndex(block => block.entry.record.sessionId === sessionId);
    if (index < 0) {
      assert(state.readQuorum, 'At least three validators must be reachable to establish that a session is missing.');
      return null;
    }
    return { version: 1, chainId: manifest.chainId, sessionId, blocks: state.blocks.slice(0, index + 1) };
  }

  return { snapshot, commit, proof, recover: () => serialize(currentHistory) };
}

function validatorUrl(value) {
  const url = new URL(value);
  assert((url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password
    && !url.search && !url.hash && url.pathname === '/', 'Validator URL must be an HTTP(S) origin.');
  return url.origin;
}
