import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dependencies = [
  '@noble/ciphers',
  '@noble/curves',
  '@noble/hashes',
  '@noble/post-quantum',
  '@pdf-lib/standard-fonts',
  '@pdf-lib/upng',
  'pako',
  'pdf-lib',
  'tslib',
];

const notices = dependencies.map((name) => {
  const folder = join('node_modules', name);
  const { version } = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'));
  const license = ['LICENSE', 'LICENSE.md', 'LICENSE.txt']
    .map((file) => join(folder, file))
    .find(existsSync);
  if (!license) throw new Error(`No license found for ${name}`);
  return `## ${name} ${version}\n\n${readFileSync(license, 'utf8').replace(/\r\n/g, '\n').trim()}\n`;
});

writeFileSync(
  '../public/lib/THIRD-PARTY-NOTICES.txt',
  `Aegis Provenance | Dependency notices\n\n${notices.join('\n')}`,
);
