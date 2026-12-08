import {
  closeSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync,
  unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { assert, rawPublicKey } from './protocol.mjs';

export function syncDirectory(directory) {
  const fd = openSync(directory, 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function createDirectory(directory) {
  const absolute = resolve(directory);
  const firstNewDirectory = mkdirSync(absolute, { recursive: true, mode: 0o700 });
  if (!firstNewDirectory) return;
  for (let child = absolute; child !== firstNewDirectory; child = dirname(child)) {
    syncDirectory(dirname(child));
  }
  syncDirectory(dirname(firstNewDirectory));
}

export function writeOnce(filepath, content, mode = 0o600) {
  const directory = dirname(filepath);
  const temporary = join(directory, `.new-${randomUUID()}`);
  const fd = openSync(temporary, 'wx', mode);
  try {
    try {
      writeFileSync(fd, content);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    linkSync(temporary, filepath);
    syncDirectory(directory);
  } finally {
    unlinkSync(temporary);
  }
}

export function writeJson(filepath, data, mode) {
  writeOnce(filepath, JSON.stringify(data) + '\n', mode);
}

export function readJson(filepath) {
  return JSON.parse(readFileSync(filepath, 'utf8'));
}

export function readOptionalJson(filepath) {
  try {
    return readJson(filepath);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return null;
  }
}

export function removeFile(filepath) {
  unlinkSync(filepath);
  syncDirectory(dirname(filepath));
}

export function createKey(directory) {
  createDirectory(directory);
  const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65');
  writeOnce(join(directory, 'private-key.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
  return rawPublicKey(publicKey);
}

export function loadKey(directory, expectedPublicKey) {
  const key = createPrivateKey(readFileSync(join(directory, 'private-key.pem')));
  assert(rawPublicKey(createPublicKey(key)) === expectedPublicKey, 'Local signing key does not match the pinned trust manifest.');
  return key;
}
