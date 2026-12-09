import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';

const packageDir = new URL('../dist/npm/', import.meta.url);
await mkdir(packageDir, { recursive: true });

const files = [
  'embed/package.json',
  'embed/README.md',
  'embed/friend-links-element.js',
  'embed/friend-links.css',
  'LICENSE',
  'ADDITIONAL_TERMS.md',
];
await Promise.all(files.map(file => copyFile(
  new URL(`../${file}`, import.meta.url),
  new URL(file.split('/').at(-1), packageDir),
)));

const cssText = await readFile(new URL('../embed/friend-links.css', import.meta.url), 'utf8');
await writeFile(new URL('friend-links.js', packageDir), [
  "import { defineFriendLinks } from './friend-links-element.js';",
  `defineFriendLinks({ cssText: ${JSON.stringify(cssText)} });`,
  '',
].join('\n'));
