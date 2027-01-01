import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = ['10.6028/NIST.FIPS.197-upd1', '10.17487/RFC9048', '10.1145/3243734.3243846', '10.48550/arXiv.1109.2066', '10.2478/popets-2019-0039'];
const official = ['35.206/35206-j00', '35.208/35208-j00', '33.501/33501-fk0', '33.220/33220-j10', '33.102/33102-j10'];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(10);
  const specs = section.locator('a[href^="https://www.3gpp.org/ftp/Specs/archive/"]');
  expect(await specs.evaluateAll((nodes) => nodes.map((node) => (node as HTMLAnchorElement).href))).toEqual(
    official.map((o) => `https://www.3gpp.org/ftp/Specs/archive/${o.startsWith('35') ? '35' : '33'}_series/${o}.zip`),
  );
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );

  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
