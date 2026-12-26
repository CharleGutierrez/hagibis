// Playwright Chromium E2E spec for CI (runs against ephemeral `hgb ide --port 4179`).
// Usage: HGB_E2E_URL=http://127.0.0.1:4179 HGB_E2E_TOKEN=... npx playwright test tests/e2e/web_ide.spec.mjs

import { test, expect } from '@playwright/test';

const BASE = process.env.HGB_E2E_URL || 'http://127.0.0.1:4179';
const TOKEN = process.env.HGB_E2E_TOKEN || '';

test('Web IDE loads Cognitive OS panel & L1-L15 pipelines without console errors', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(msg.text());
  });

  if (TOKEN) {
    await page.setExtraHTTPHeaders({ Authorization: `Bearer ${TOKEN}` });
  }
  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#cockpit-panel-cognitive-os')).toBeVisible();
  await expect(page.locator('#cog-eval-scorecard')).toBeVisible();
  expect(errors).toEqual([]);
});
