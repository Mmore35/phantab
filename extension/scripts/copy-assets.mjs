import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';

// Ship only the artwork Chrome uses, even if other exports sit beside it, then the manifest and the reload page.
const { icons, action } = JSON.parse(readFileSync('manifest.json', 'utf8'));
mkdirSync('dist/icons', { recursive: true });
for (const file of new Set([...Object.values(icons), ...Object.values(action.default_icon)])) {
  copyFileSync(file, `dist/${file}`);
}
for (const file of ['manifest.json', 'reload.html', 'guide.html', 'guide.css', 'guide.js']) copyFileSync(file, `dist/${file}`);
