import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';

// Ship only the artwork Chrome uses, even if other exports sit beside it.
const { icons, action } = JSON.parse(readFileSync('manifest.json', 'utf8'));
mkdirSync('dist/icons', { recursive: true });
for (const file of new Set([...Object.values(icons), ...Object.values(action.default_icon)])) {
  copyFileSync(file, `dist/${file}`);
}
copyFileSync('manifest.json', 'dist/manifest.json');
