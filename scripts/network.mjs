import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createIdentity, validateIdentity } from '../public/lib/provenance.mjs';
import { createKey, createManifest, initNetwork } from '../ledger/index.mjs';

const [command, ...args] = process.argv.slice(2);
const readJson = async file => JSON.parse(await readFile(file, 'utf8'));
const writeJson = (file, value, mode = 0o644) => writeFile(file, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode });

async function makeIssuer(directory, name) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const issuer = createIdentity(name);
  await writeJson(join(directory, 'issuer.json'), issuer, 0o600);
  await writeJson(join(directory, 'issuer-public.json'), issuer.publicIdentity);
  return issuer;
}

try {
  if (command === 'init' && args[0]) {
    const directory = resolve(args[0]);
    const issuer = await makeIssuer(directory, args[1] || 'Aegis Offline Authority');
    initNetwork({ directory, senderPublicIdentity: issuer.publicIdentity });
    console.log(`Provisioned ${join(directory, 'trust-manifest.json')}`);
  } else if (command === 'issuer' && args[0]) {
    const directory = resolve(args[0]);
    const issuer = await makeIssuer(directory, args[1] || 'Aegis Offline Authority');
    if (!validateIdentity(issuer)) throw new Error('Issuer key generation failed verification');
    console.log(`Transfer only ${join(directory, 'issuer-public.json')}`);
  } else if (command === 'key' && args.length === 2) {
    const directory = resolve(args[0]);
    const [id, name] = args[1].split('=');
    if (!/^coordinator$|^validator-[1-4]$/.test(id)) throw new Error('Use coordinator or validator-1 through validator-4');
    const publicKey = createKey(directory);
    await writeJson(join(directory, 'public-key.json'), { id, name: name || id, publicKey });
    console.log(`Transfer only ${join(directory, 'public-key.json')}`);
  } else if (command === 'manifest' && args.length === 7) {
    const [output, issuerPublic, coordinatorPublic, ...validators] = args;
    const manifest = createManifest({
      senderPublicIdentity: await readJson(issuerPublic),
      coordinatorPublicKey: (await readJson(coordinatorPublic)).publicKey,
      validators: await Promise.all(validators.map(readJson)),
    });
    await writeJson(output, manifest);
    console.log(`Pinned network ID ${manifest.chainId}`);
  } else {
    throw new Error('Usage: network.mjs init <directory> [issuer name] | issuer <directory> [name] | key <directory> <id[=name]> | manifest <output> <issuer-pub> <coordinator-pub> <validator-1-pub> <validator-2-pub> <validator-3-pub> <validator-4-pub>');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
