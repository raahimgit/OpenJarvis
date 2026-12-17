import assert from 'node:assert/strict';
import { $, browser } from '@wdio/globals';

const panelSelector = 'section[aria-label="Jarvis Core desktop tasks"]';

describe('OpenJarvis desktop task panel (real Tauri app)', () => {
  it('launches the application and renders the task panel in a truthful state', async () => {
    await browser.waitUntil(async () => await $(panelSelector).isDisplayed(), {
      timeout: 90_000,
      timeoutMsg: 'Tauri app did not reach the desktop task panel. Complete first-run setup or inspect WDIO failure logs.',
    });

    const panel = await $(panelSelector);
    assert.match(await panel.getText(), /Desktop task/);
    assert.equal(await panel.$('input[aria-label="Exact window title"]').isExisting(), true);

    const loading = await panel.$('[role="status"]');
    const alert = await panel.$('[role="alert"]');
    const taskCards = await panel.$$('article');
    const paragraphs = await panel.$$('p');
    let emptyState = false;
    for (const paragraph of paragraphs) {
      if ((await paragraph.getText()).includes('No desktop tasks yet.')) emptyState = true;
    }
    assert.ok(
      (await loading.isDisplayed())
      || (await alert.isDisplayed())
      || taskCards.length > 0
      || emptyState,
      'Task panel must show loading, a backend error, existing tasks, or an explicit empty state.',
    );

    const panelText = await panel.getText();
    assert.doesNotMatch(panelText, /execution complete|operation succeeded/i,
      'Rendering a proposal must never imply that approval or execution already occurred.');
  });
});

const isProposalReady = process.platform === 'win32'
  && typeof process.env.OPENJARVIS_WDIO_WINDOW_TITLE === 'string'
  && process.env.OPENJARVIS_WDIO_WINDOW_TITLE.trim().length > 0;

(isProposalReady ? describe : describe.skip)('OpenJarvis V2 proposal flow (real backend)', () => {
  it('submits through the task panel and observes the persisted pending V2 task', async () => {
    const panel = await $(panelSelector);
    await panel.waitForDisplayed();
    const cards = await panel.$$('article');
    const beforeCount = cards.length;
    const title = process.env.OPENJARVIS_WDIO_WINDOW_TITLE;
    const input = await panel.$('input[aria-label="Exact window title"]');
    await input.setValue(title);
    await panel.$('button[type="submit"]').click();

    await browser.waitUntil(async () => {
      const alert = await panel.$('[role="alert"]');
      if (await alert.isDisplayed()) {
        throw new Error(`Proposal request failed in the desktop panel: ${await alert.getText()}`);
      }
      return (await panel.$$('article')).length > beforeCount;
    }, {
      timeout: 20_000,
      timeoutMsg: 'A successful V2 proposal was not returned and displayed by the real backend.',
    });

    const after = await panel.$$('article');
    const newCard = after[after.length - 1];
    const text = await newCard.getText();
    assert.ok(text.includes(title), 'Persisted action card must display the selected exact target title.');
    assert.match(text, /ui\.window_activate/);
    assert.match(text, /Pending native review/);
    assert.match(text, /proposed/);
  });
});
