// Renders brand.html into the README banner (WebP, about a tenth of the PNG's size) and the social preview (PNG, as
// GitHub's settings take it), at twice their size, with the Playwright that compat/ installs and the local Chrome:
//
//   (cd compat && npm install) && node docs/assets/source/render.mjs
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '../../../compat/package.json'));
const { chromium } = require('playwright');

const page = pathToFileURL(join(here, 'brand.html')).href;
const images = [
  { layout: 'banner', file: 'banner.webp', width: 1280, height: 400 },
  { layout: 'social', file: 'social-preview.png', width: 1280, height: 640 },
];

const browser = await chromium.launch({ channel: 'chrome' });
try {
  for (const { layout, file, width, height } of images) {
    const tab = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
    await tab.goto(`${page}?layout=${layout}`);
    await tab.evaluate(() => document.fonts.ready);
    const png = await tab.locator('#card').screenshot({ omitBackground: true });
    const bytes = file.endsWith('.webp') ? await toWebp(tab, png) : png;
    writeFileSync(join(here, '..', file), bytes);
    await tab.close();
    console.log(`docs/assets/${file}: ${bytes.length} bytes`);
  }
} finally {
  await browser.close();
}

/** Chrome's own encoder, through a canvas: lossy colour, exact transparency at the rounded corners. */
async function toWebp(tab, png) {
  const base64 = await tab.evaluate(async (source) => {
    const image = new Image();
    image.src = `data:image/png;base64,${source}`;
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    canvas.getContext('2d').drawImage(image, 0, 0);
    return canvas.toDataURL('image/webp', 0.92).split(',')[1];
  }, png.toString('base64'));
  return Buffer.from(base64, 'base64');
}
