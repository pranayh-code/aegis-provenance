import { createServer } from 'node:http';
import { readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  assert, digest, signMessage, tip, validateManifest, verifyChain, verifyProposal,
} from './protocol.mjs';
import { createDirectory, loadKey, readJson, readOptionalJson, writeJson } from './storage.mjs';

const fileName = height => String(height).padStart(10, '0') + '.json';
const maxBodySize = 64 * 1024 * 1024;

export function historyState(blocks, manifest, validatorId, nonce) {
  return { chainId: manifest.chainId, head: tip(blocks, manifest), height: blocks.length, validatorId, nonce };
}

export async function startValidator({ directory, manifest, id, host = '127.0.0.1', port }) {
  validateManifest(manifest);
  const validator = manifest.validators.find(item => item.id === id);
  assert(validator, 'Unknown validator ID.');
  const privateKey = loadKey(directory, validator.publicKey);
  const blockDir = join(directory, 'blocks');
  const lockDir = join(directory, 'votes');
  createDirectory(blockDir);
  createDirectory(lockDir);
  const blocks = readdirSync(blockDir).filter(name => /^\d{10}\.json$/.test(name)).sort()
    .map(name => readJson(join(blockDir, name)));
  verifyChain(blocks, manifest);

  function adopt(incoming) {
    verifyChain(incoming, manifest);
    assert(incoming.slice(0, blocks.length).every((block, index) => block.hash === blocks[index].hash),
      'Certified ledger histories disagree.');
    for (const block of incoming.slice(blocks.length)) {
      const filepath = join(blockDir, fileName(block.header.height));
      try {
        writeJson(filepath, block);
      } catch (error) {
        // A process restart can observe a completed durable write before its in-memory state advances.
        if (error.code !== 'EEXIST' || readJson(filepath).hash !== block.hash) throw error;
      }
      blocks.push(block);
    }
  }

  function vote({ ancestry, proposal }) {
    adopt(ancestry);
    assert(ancestry.length === blocks.length, 'Validator has a certified ledger tip newer than the proposal.');
    const sessions = new Set(blocks.map(block => block.entry.record.sessionId));
    verifyProposal(proposal, manifest, blocks.length + 1, tip(blocks, manifest), sessions);
    const { record, authorization } = proposal.entry;
    const matching = blocks.find(block => block.entry.record.distributionId === record.distributionId);
    assert(!matching || digest(matching.entry.authorization) === digest(authorization),
      'Distribution ID is already bound to another authorization.');
    const filepath = join(lockDir, fileName(proposal.header.height));
    const previousVote = readOptionalJson(filepath);
    if (previousVote) return repeatVote(previousVote, proposal.hash);
    const endorsement = { validatorId: id, signature: signMessage('ENDORSEMENT', { hash: proposal.hash }, privateKey) };
    try {
      writeJson(filepath, { hash: proposal.hash, endorsement });
      return endorsement;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      return repeatVote(readJson(filepath), proposal.hash);
    }
  }

  function repeatVote(lock, hash) {
    assert(lock.hash === hash, 'Validator already endorsed a conflicting proposal at this height.');
    return lock.endorsement;
  }

  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url, 'http://validator.local');
      let result;
      if (request.method === 'GET' && url.pathname === '/chain') {
        const nonce = url.searchParams.get('nonce');
        assert(nonce && /^[0-9a-f]{64}$/.test(nonce), 'Invalid ledger read challenge.');
        result = { id, blocks, signature: signMessage('CHAIN', historyState(blocks, manifest, id, nonce), privateKey) };
      } else if (request.method === 'POST' && url.pathname === '/vote') {
        result = vote(await requestBody(request));
      } else if (request.method === 'POST' && url.pathname === '/commit') {
        const incoming = await requestBody(request);
        adopt(incoming.blocks);
        const hash = incoming.blocks.at(-1)?.hash;
        assert(hash, 'A certified block is required.');
        result = { validatorId: id, signature: signMessage('STORED', { hash }, privateKey) };
      } else {
        return send(response, 404, { error: 'Unknown validator route.' });
      }
      send(response, 200, result);
    } catch (error) {
      send(response, 422, { error: error.message });
    }
  });
  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, host, resolveListen);
  });
  return server;
}

function send(response, status, body) {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(body));
}

async function requestBody(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    assert(length <= maxBodySize, 'Validator request exceeds the size limit.');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [manifestPath, id, directory, portText, host] = process.argv.slice(2);
  const port = Number(portText);
  if (!manifestPath || !id || !directory || !Number.isInteger(port) || port < 1 || port > 65535) {
    console.error('Usage: node ledger/validator.mjs <manifest.json> <validator-id> <directory> <port> [host]');
    process.exit(1);
  }
  try {
    const server = await startValidator({ directory, manifest: readJson(manifestPath), id, port, host });
    const address = server.address();
    console.log(`${id} listening on http://${address.address}:${address.port}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
