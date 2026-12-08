import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createKey } from '../ledger/storage.mjs';

const script = fileURLToPath(new URL('./provision.mjs', import.meta.url));

function provision(directory) {
  return spawnSync(process.execPath, [script, directory], { encoding: 'utf8' });
}

test('container provisioning resumes an incomplete setup and preserves the trust root across retries', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'aegis-provision-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const coordinator = join(directory, 'coordinator');
  const coordinatorKey = createKey(coordinator);
  const manifestFile = join(directory, 'trust', 'trust-manifest.json');

  const initial = provision(directory);
  assert.equal(initial.status, 0, initial.stderr);
  const initialManifest = await readFile(manifestFile);
  assert.equal(JSON.parse(initialManifest).coordinatorPublicKey, coordinatorKey);
  const repeat = provision(directory);
  assert.equal(repeat.status, 0, repeat.stderr);
  assert.deepEqual(await readFile(manifestFile), initialManifest);

  const privateKey = join(coordinator, 'private-key.pem');
  await rename(privateKey, privateKey + '.backup');
  const absentKey = provision(directory);
  assert.equal(absentKey.status, 1);
  assert.deepEqual(await readFile(manifestFile), initialManifest);
  await assert.rejects(readFile(privateKey), { code: 'ENOENT' });

  await rename(manifestFile, manifestFile + '.backup');
  await writeFile(join(coordinator, 'pending.json'), '{}');
  const absentTrust = provision(directory);
  assert.equal(absentTrust.status, 1);
  assert.match(absentTrust.stderr, /Restore the trust manifest/);
  await assert.rejects(readFile(manifestFile), { code: 'ENOENT' });
});
