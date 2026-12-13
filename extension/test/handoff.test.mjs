import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { startWorker } from './fake-chrome.mjs';

const LOOK = { wallTitle: true, fields: { total: 0, empty: 0 }, usable: 0, frames: [{ src: 'https://challenges.cloudflare.com/x', shows: true }] };

// THREAT-MODEL SR-69: a page handed to its owner has no debugger attached, and its check is read with
// lookQuiet instead. Only such a tab can be read that way.
test('lookQuiet refuses a tab that was not handed to its owner', async () => {
  const fake = await startWorker();
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 1), { id: 1, error: 'Tab 5 was not handed to its owner; it is read through the debugger.' });
  await fake.op('attach', { tabId: 5 });
  await fake.op('detach', { tabId: 5 });
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 2), { id: 2, error: 'Tab 5 was not handed to its owner; it is read through the debugger.' });
  assert.equal(fake.callsOf('scripting.executeScript').length, 0);
});

test('a handed tab is detached and read in its main frame only', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('detach', { tabId: 5, handed: true }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: 5 }]]);
  fake.state.executeResults = [{ frameId: 0, result: LOOK }];
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 2), { id: 2, result: LOOK });
  const [injection] = fake.callsOf('scripting.executeScript').at(-1);
  // SR-68: never allFrames, so no script reaches a challenge frame.
  assert.deepEqual(injection.target, { tabId: 5 });
  assert.equal(injection.world, undefined, 'the isolated world, the default');
});

test('a handed tab attached again, or closed, is no longer read that way', async () => {
  const fake = await startWorker();
  await fake.op('detach', { tabId: 5, handed: true });
  await fake.op('attach', { tabId: 5 });
  assert.match((await fake.op('lookQuiet', { tabId: 5 })).error, /not handed/);
  await fake.op('detach', { tabId: 6, handed: true });
  fake.chrome.tabs.onRemoved.fire(6, { windowId: 1, isWindowClosing: false });
  assert.match((await fake.op('lookQuiet', { tabId: 6 })).error, /not handed/);
});

// The service's tests run look-quiet.js's text as it is (crates/phantab/tests/common/cdp_extension.rs):
// it must stay plain JavaScript, and the function must close over nothing but the page's globals.
test('look-quiet.js is plain JavaScript whose function needs only the page', () => {
  const source = readFileSync(new URL('../src/look-quiet.js', import.meta.url), 'utf8');
  assert.equal((source.match(/^export /gm) || []).length, 1);
  assert.doesNotMatch(source, /^import /m);
  class HTMLElement {}
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLFrameElement extends HTMLElement {}
  const document = { title: 'Just a moment...', querySelectorAll: () => [] };
  const context = vm.createContext({ document, HTMLElement, HTMLIFrameElement, HTMLFrameElement, chrome: { dom: { openOrClosedShadowRoot: () => null } } });
  const look = vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookQuiet(); })()`, context);
  assert.deepEqual(JSON.parse(JSON.stringify(look)), { wallTitle: true, looseTitle: false, captchaMark: false, typing: false, fields: { total: 0, empty: 0 }, usable: 0, frames: [], humanCheck: null });
});

// Under a loose title, what counts as a captcha's mark. The block is verify_state.js's own, word for
// word (the service's both_readers_read_a_title_alike), so these rows hold for the debugger's reader too.
test('a captcha mark is a name that says captcha, not reCAPTCHA, or a reCAPTCHA picture challenge that shows', () => {
  const source = readFileSync(new URL('../src/look-quiet.js', import.meta.url), 'utf8');
  class HTMLElement {}
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLFrameElement extends HTMLElement {}
  const box = (top, visibility) => ({ rect: { width: 400, height: 580, bottom: top + 580, right: 420 }, style: { visibility, display: 'block' } });
  const mark = (named, frame) => {
    const element = { id: named ?? '', tagName: 'DIV', disabled: false, getAttribute: () => null, ...box(0, 'visible') };
    const challenge = frame && { tagName: 'IFRAME', ...frame };
    for (const e of [element, challenge]) if (e) e.getBoundingClientRect = () => e.rect;
    const document = {
      title: 'One more step to your order',
      querySelectorAll: s => (s.startsWith('[id*="captcha" i]') && named ? [element] : s.startsWith('iframe[src*="/recaptcha/"]') && challenge ? [challenge] : []),
    };
    const context = vm.createContext({ document, HTMLElement, HTMLIFrameElement, HTMLFrameElement, scrollX: 0, scrollY: 0, getComputedStyle: e => e.style, chrome: { dom: { openOrClosedShadowRoot: () => null } } });
    return vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookQuiet(); })()`, context).captchaMark;
  };
  for (const named of ['captcha_image', 'nocaptcha', 'secure_captcha', 'picture-captcha', 'secureCaptcha', 'SECURE_CAPTCHA', 'before-captcha'])
    assert.equal(mark(named), true, named);
  for (const named of ['grecaptcha-badge', 'g-recaptcha', 'recaptcha-terms', 'googleRecaptcha', 'reCaptcha', 're-captcha', 'ReCaptchaBadge', 'g-recaptcha-response'])
    assert.equal(mark(named), false, named);
  assert.equal(mark(null, box(120, 'visible')), true, 'the picture challenge, shown');
  assert.equal(mark(null, box(-10000, 'hidden')), false, 'hidden, as it waits');
  assert.equal(mark(null, box(-10000, 'visible')), false, 'set above the page');
  assert.equal(mark(null, box(120, 'hidden')), false, 'in place and not shown');
});

// A picture's address says captcha on the check that asks for its letters, and on a post that shows what
// captchas look like. Only the first is a mark: the picture sits in a form with a field to type into.
test('a picture addressed as a captcha is a mark only in a form that asks for what it shows', () => {
  const source = readFileSync(new URL('../src/look-quiet.js', import.meta.url), 'utf8');
  class HTMLElement {}
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLFrameElement extends HTMLElement {}
  const shown = { rect: { width: 200, height: 60, bottom: 260, right: 220 }, style: { visibility: 'visible', display: 'block' } };
  const mark = (src, form, id = '') => {
    const picture = { id, tagName: 'IMG', disabled: false, getAttribute: name => (name === 'src' ? src : null), closest: () => form, ...shown };
    picture.getBoundingClientRect = () => picture.rect;
    const document = { title: 'Are you a robot? Introducing a check with no puzzle | Example Blog', querySelectorAll: s => (s.startsWith('[id*="captcha" i]') ? [picture] : []) };
    const context = vm.createContext({ document, HTMLElement, HTMLIFrameElement, HTMLFrameElement, scrollX: 0, scrollY: 0, getComputedStyle: e => e.style, chrome: { dom: { openOrClosedShadowRoot: () => null } } });
    return vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookQuiet(); })()`, context).captchaMark;
  };
  const field = { disabled: false, ...shown, getBoundingClientRect: () => shown.rect };
  const asking = { querySelectorAll: () => [field] };
  const search = { querySelectorAll: () => [] };
  assert.equal(mark('/captcha.php?k=3', asking), true, 'beside the field that asks for its letters');
  for (const src of ['/img/CAPTCHA.png', '/img/turkey_captcha.png', '/img/cat_captcha.png']) {
    assert.equal(mark(src, null), false, `${src} in an article`);
    assert.equal(mark(src, search), false, `${src} in a form with nothing to type into`);
  }
  assert.equal(mark('/img/reCAPTCHA_OldAPI.png', asking), false, 'named for reCAPTCHA');
  assert.equal(mark('/img/letters.png', null, 'captcha_image'), true, 'named by its id, wherever it sits');
});

// A title is a wall by itself only when no ordinary page has it. The words that ask whether you are
// human are that as the whole title; inside a longer one, as a post about such checks has them, they
// make a loose title, a check only beside a sign of one. The block is verify_state.js's own here too.
test('the words that ask whether you are human are a wall title whole and a loose one inside a longer title', () => {
  const source = readFileSync(new URL('../src/look-quiet.js', import.meta.url), 'utf8');
  class HTMLElement {}
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLFrameElement extends HTMLElement {}
  const titled = title => {
    const context = vm.createContext({ document: { title, querySelectorAll: () => [] }, HTMLElement, HTMLIFrameElement, HTMLFrameElement, chrome: { dom: { openOrClosedShadowRoot: () => null } } });
    const { wallTitle, looseTitle } = vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookQuiet(); })()`, context);
    return wallTitle ? 'wall' : looseTitle ? 'loose' : 'plain';
  };
  for (const title of ['Just a moment...', 'Just a moment…', 'Attention Required! | Cloudflare', 'Are you a robot?', 'Are you human?', ' Verify you are human ', 'Verifying you are a human...', 'ARE YOU A ROBOT', '— Are you human? —', 'Are you a robot? 🤖'])
    assert.equal(titled(title), 'wall', title);
  for (const title of [
    'Are you a robot? Introducing "No CAPTCHA reCAPTCHA" | Example Search Central Blog',
    'Example News - Are you a robot?',
    '「Are you a robot?」と表示される原因と対処法',
    'Are you a robot? Введение в капчу',
    'Verify you are human とは？',
    'Just a moment 请稍候',
    'Please verify you are human',
    'How we verify you are a human | Example Help',
    'Just a moment while we sign you in',
    'Security Checkup',
    'One more step to your order',
  ])
    assert.equal(titled(title), 'loose', title);
  for (const title of ['I, Robot (2004)', 'Human resources', 'Verify your email'])
    assert.equal(titled(title), 'plain', title);
});

// THREAT-MODEL SR-94: a hand-off's wake reads only a handed tab, only the phrases the service checked,
// and passes them as arguments: no code comes from the service.
test('lookFor refuses a tab that was not handed to its owner', async () => {
  const fake = await startWorker();
  const args = { tabId: 5, origin: 'https://shop.example', phrases: ['Order placed'] };
  assert.deepEqual(await fake.op('lookFor', args, 1), { id: 1, error: 'Tab 5 was not handed to its owner; it is read through the debugger.' });
  await fake.op('attach', { tabId: 5 });
  await fake.op('detach', { tabId: 5 });
  assert.match((await fake.op('lookFor', args, 2)).error, /not handed/);
  assert.equal(fake.callsOf('scripting.executeScript').length, 0);
});

test('lookFor reads a handed tab in its main frame, with the origin and phrases as arguments', async () => {
  const fake = await startWorker();
  await fake.op('detach', { tabId: 5, handed: true });
  const seen = { onOrigin: true, doc: 1700000000000.5, at: 1700000001000, via: 'navigate', complete: true, hits: [true, false] };
  fake.state.executeResults = [{ frameId: 0, result: seen }];
  const phrases = ['Order placed', 'Payment declined'];
  assert.deepEqual(await fake.op('lookFor', { tabId: 5, origin: 'https://shop.example', phrases }, 1), { id: 1, result: seen });
  const [injection] = fake.callsOf('scripting.executeScript').at(-1);
  assert.deepEqual(injection.target, { tabId: 5 }, 'never allFrames');
  assert.equal(injection.world, undefined, 'the isolated world, the default');
  assert.equal(injection.func.name, 'lookFor');
  assert.deepEqual(injection.args, ['https://shop.example', phrases]);
});

test('lookFor refuses an origin or phrases the service would not send', async () => {
  const fake = await startWorker();
  await fake.op('detach', { tabId: 5, handed: true });
  const bad = [
    [{ origin: 'file:///C:/x', phrases: ['Order placed'] }, /origin/],
    [{ origin: 'https://shop.example/cart', phrases: ['Order placed'] }, /origin/],
    [{ origin: 'javascript:alert(1)', phrases: ['Order placed'] }, /origin/],
    [{ origin: 'https://shop.example', phrases: [] }, /1 to 8/],
    [{ origin: 'https://shop.example', phrases: Array(9).fill('Order placed') }, /1 to 8/],
    [{ origin: 'https://shop.example', phrases: 'Order placed' }, /1 to 8/],
    [{ origin: 'https://shop.example', phrases: ['ok'] }, /3 to 100/],
    [{ origin: 'https://shop.example', phrases: ['x'.repeat(101)] }, /3 to 100/],
    [{ origin: 'https://shop.example', phrases: ['Order\nplaced'] }, /control/],
    [{ origin: 'https://shop.example', phrases: [{ toString: () => 'Order placed' }] }, /3 to 100/],
  ];
  for (const [args, error] of bad) assert.match((await fake.op('lookFor', { tabId: 5, ...args })).error, error, JSON.stringify(args));
  assert.equal(fake.callsOf('scripting.executeScript').length, 0);
});

// The service's tests run look-for.js's text as it is, and off the armed origin it must answer before it
// touches the document: here there is no document at all.
test('look-for.js is plain JavaScript that reads nothing off the armed origin', () => {
  const source = readFileSync(new URL('../src/look-for.js', import.meta.url), 'utf8');
  assert.equal((source.match(/^export /gm) || []).length, 1);
  assert.doesNotMatch(source, /^import /m);
  const context = vm.createContext({ location: { origin: 'https://elsewhere.example' } });
  const look = vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookFor('https://shop.example', ['Order placed']); })()`, context);
  assert.deepEqual(JSON.parse(JSON.stringify(look)), { onOrigin: false });
});

// A page with no body yet (still loading) answers that it found nothing and that its misses are unknown:
// the service never takes them as a phrase gone.
test('look-for.js answers an unread page as incomplete', () => {
  const source = readFileSync(new URL('../src/look-for.js', import.meta.url), 'utf8');
  const context = vm.createContext({
    location: { origin: 'https://shop.example' },
    performance: { timeOrigin: 1000.5, now: () => 20, getEntriesByType: () => [{ type: 'reload' }] },
    document: { body: null, designMode: 'off', readyState: 'loading' },
  });
  const look = vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookFor('https://shop.example', ['Order placed']); })()`, context);
  assert.deepEqual(JSON.parse(JSON.stringify(look)), { onOrigin: true, doc: 1000.5, at: 1020.5, via: 'reload', complete: false, hits: [false] });
});
