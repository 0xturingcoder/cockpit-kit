import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const templateRoot = path.resolve(import.meta.dirname, '..', 'skill', 'templates', 'cockpit-root');
const script = fs.readFileSync(path.join(templateRoot, 'cockpit-theme.js'), 'utf8');
const PAGE = 'https://cockpit.example.com/notes/page.html';

// Minimal DOM: a tree of elements with attributes, and a MutationObserver
// whose records are delivered by flush() instead of a microtask.
function fakeBrowser({ readyState = 'complete', observer = true } = {}) {
  const observers = [];
  const listeners = {};
  let writes = 0;

  function notify(record) {
    for (const entry of observers) {
      let node = record.target;
      while (node && node !== entry.root) node = node.parentNode;
      if (!node) continue;
      if (record.type === 'childList' && !entry.options.childList) continue;
      if (record.type === 'attributes' && !(entry.options.attributes && entry.options.attributeFilter.includes(record.attributeName))) continue;
      entry.queue.push(record);
    }
  }

  class Element {
    constructor(tag, attrs = {}, children = []) {
      this.nodeType = 1;
      this.tagName = tag.toUpperCase();
      this.attrs = new Map(Object.entries(attrs));
      this.children = [];
      this.parentNode = null;
      for (const child of children) this.append(child);
    }
    get href() {
      const value = this.attrs.get('href');
      if (value === undefined) return '';
      try { return new URL(value, PAGE).href; } catch { return value; }
    }
    hasAttribute(name) { return this.attrs.has(name); }
    getAttribute(name) { return this.attrs.get(name) ?? null; }
    setAttribute(name, value) {
      writes += 1;
      this.attrs.set(name, String(value));
      notify({ type: 'attributes', target: this, attributeName: name });
    }
    removeAttribute(name) {
      if (!this.attrs.delete(name)) return;
      writes += 1;
      notify({ type: 'attributes', target: this, attributeName: name });
    }
    append(child) {
      child.parentNode = this;
      this.children.push(child);
      notify({ type: 'childList', target: this, addedNodes: [child] });
    }
    closest(selector) {
      assert.equal(selector, '[data-same-tab]');
      let node = this;
      while (node && !node.hasAttribute('data-same-tab')) node = node.parentNode;
      return node;
    }
    querySelectorAll(selector) {
      if (selector !== 'a[href]') return [];
      return this.children.flatMap((child) => [
        ...(child.tagName === 'A' && child.hasAttribute('href') ? [child] : []),
        ...(child.querySelectorAll?.(selector) ?? []),
      ]);
    }
  }

  const body = new Element('body');
  const documentElement = new Element('html', {}, [body]);
  const document = {
    documentElement,
    readyState,
    addEventListener: (type, fn) => { (listeners[type] ??= []).push(fn); },
    querySelector: () => null,
    querySelectorAll: (selector) => documentElement.querySelectorAll(selector),
  };
  const window = { location: new URL(PAGE), URL, WeakMap, addEventListener() {} };
  if (observer) {
    window.MutationObserver = class {
      constructor(callback) { this.callback = callback; }
      observe(root, options) { observers.push({ root, options, callback: this.callback, queue: [] }); }
    };
  }
  const context = vm.createContext({ window, document });
  return {
    observerCount: () => observers.length,
    body,
    el: (tag, attrs, children) => new Element(tag, attrs, children),
    add(attrs, parent = body) {
      const link = new Element('a', attrs);
      parent.append(link);
      return link;
    },
    run() { vm.runInContext(script, context); },
    ready() { for (const fn of listeners.DOMContentLoaded ?? []) fn(); },
    flush() {
      for (let round = 0; observers.some((entry) => entry.queue.length); round += 1) {
        assert.ok(round < 10, 'observer keeps reacting to its own changes');
        for (const entry of observers) entry.callback(entry.queue.splice(0));
      }
    },
    writes: () => writes,
  };
}

const attrsOf = (link) => Object.fromEntries(link.attrs);

// Attributes of a link after the initial pass over a page containing it.
function processed(attrs, options) {
  const browser = fakeBrowser(options);
  const link = browser.add(attrs);
  browser.run();
  browser.flush();
  return attrsOf(link);
}

function assertUntouched(attrs) {
  assert.deepEqual(processed(attrs), attrs, JSON.stringify(attrs));
}

function assertNewTab(link) {
  assert.equal(link.getAttribute('target'), '_blank');
  assert.equal(link.getAttribute('rel'), 'noopener noreferrer');
}

test('external http, https, and protocol-relative links open in a new tab', () => {
  for (const href of ['http://example.com/', 'https://example.com/a?b#c', '//example.com/a', 'HTTPS://EXAMPLE.COM/']) {
    assert.deepEqual(processed({ href }), { href, target: '_blank', rel: 'noopener noreferrer' });
  }
});

test('a different port, scheme, or subdomain is a different origin', () => {
  for (const href of ['https://cockpit.example.com:8443/', 'http://cockpit.example.com/', 'https://www.cockpit.example.com/']) {
    assert.equal(processed({ href }).target, '_blank', href);
  }
  assertUntouched({ href: 'https://cockpit.example.com:443/' });
});

test('existing rel tokens are kept and merged without duplicates', () => {
  const rel = (value) => processed({ href: 'https://example.com/', rel: value }).rel;
  assert.equal(rel('nofollow'), 'nofollow noopener noreferrer');
  assert.equal(rel('noopener'), 'noopener noreferrer');
  assert.equal(rel('NoReferrer external'), 'NoReferrer external noopener');
  assert.equal(rel('NOOPENER NoReferrer'), 'NOOPENER NoReferrer');
  assert.equal(rel(''), 'noopener noreferrer');
});

test('same-site links and other schemes are untouched', () => {
  for (const href of [
    'https://cockpit.example.com/search/', '//cockpit.example.com/', '/inbox/', '../', 'other.html', '?q=1', '#top', '',
    'mailto:user@example.com', 'tel:+15550100', 'javascript:void(0)', 'data:text/plain,hi',
    'blob:https://example.com/00000000-0000-0000-0000-000000000000', 'https://',
  ]) assertUntouched({ href });
});

test('download links and links with a target other than _blank are untouched', () => {
  const href = 'https://example.com/file';
  assertUntouched({ href, download: '' });
  assertUntouched({ href, download: '', target: '_blank' });
  assertUntouched({ href: '/inbox/', target: '_blank' });
  // U+212A lowercases to "k" but is not an ASCII match for it.
  for (const target of ['_self', 'docs', '', '_blan\u212A']) assertUntouched({ href, target });
});

test('an existing target="_blank" is kept and gets noopener noreferrer', () => {
  const href = 'https://example.com/';
  for (const target of ['_blank', '_BLANK']) {
    assert.deepEqual(processed({ href, target }), { href, target, rel: 'noopener noreferrer' });
    assert.deepEqual(processed({ href, target, rel: 'nofollow' }), { href, target, rel: 'nofollow noopener noreferrer' });
    assertUntouched({ href, target, rel: 'noopener noreferrer' });
  }
});

test('data-same-tab is respected on links with target="_blank"', () => {
  const attrs = { href: 'https://example.com/', target: '_blank', rel: 'nofollow' };
  assertUntouched({ ...attrs, 'data-same-tab': '' });

  const browser = fakeBrowser();
  const section = browser.el('section', { 'data-same-tab': '' });
  browser.body.append(section);
  const link = browser.add(attrs, section);
  browser.run();
  browser.flush();
  assert.deepEqual(attrsOf(link), attrs);
  section.removeAttribute('data-same-tab');
  browser.flush();
  assert.deepEqual(attrsOf(link), { ...attrs, rel: 'nofollow noopener noreferrer' });
  section.setAttribute('data-same-tab', '');
  browser.flush();
  assert.deepEqual(attrsOf(link), attrs);
});

test('later changes to an author-written target="_blank" link remove only the added rel', () => {
  for (const target of ['_blank', '_BLANK']) {
    for (const [name, value] of [['data-same-tab', ''], ['download', ''], ['href', '/inbox/'], ['target', '_self']]) {
      const browser = fakeBrowser();
      const attrs = { href: 'https://example.com/', target, rel: 'nofollow noopener' };
      const link = browser.add(attrs);
      browser.run();
      browser.flush();
      assert.equal(link.getAttribute('rel'), 'nofollow noopener noreferrer');
      link.setAttribute(name, value);
      browser.flush();
      assert.deepEqual(attrsOf(link), { ...attrs, [name]: value }, `${target}: ${name}`);
    }
  }
});

test('a managed link later set to "_BLANK" keeps its target and rel', () => {
  const browser = fakeBrowser();
  const href = 'https://example.com/';
  const link = browser.add({ href });
  browser.run();
  browser.flush();
  link.setAttribute('target', '_BLANK');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href, target: '_BLANK', rel: 'noopener noreferrer' });

  link.setAttribute('data-same-tab', '');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href, target: '_BLANK', 'data-same-tab': '' }, 'a target the page rewrote is kept on release');
});

test('rel is split on ASCII whitespace only', () => {
  const rel = (value) => processed({ href: 'https://example.com/', rel: value }).rel;
  assert.equal(rel('noopener\u00A0noreferrer'), 'noopener\u00A0noreferrer noopener noreferrer');
  assert.equal(rel('noopener\t\n\f\r noreferrer'), 'noopener\t\n\f\r noreferrer');
});

test('data-same-tab opts out a link or everything inside an element', () => {
  const href = 'https://example.com/';
  assertUntouched({ href, 'data-same-tab': '' });

  const browser = fakeBrowser();
  const inner = browser.el('a', { href });
  const noClosest = browser.el('a', { href });
  noClosest.closest = undefined;
  browser.body.append(browser.el('section', { 'data-same-tab': '' }, [browser.el('p', {}, [inner, noClosest])]));
  browser.run();
  assert.deepEqual(attrsOf(inner), { href });
  assert.deepEqual(attrsOf(noClosest), { href });
});

test('running twice changes nothing more', () => {
  const browser = fakeBrowser();
  const link = browser.add({ href: 'https://example.com/', rel: 'nofollow' });
  browser.run();
  browser.flush();
  const first = attrsOf(link);
  const writes = browser.writes();
  link.setAttribute('href', 'https://example.com/');
  browser.flush();
  assert.equal(browser.writes(), writes + 1, 'reprocessing writes nothing');
  browser.run();
  browser.flush();
  assert.deepEqual(attrsOf(link), first);
});

test('links added later are handled, directly or inside a subtree', () => {
  const browser = fakeBrowser();
  browser.run();
  const direct = browser.add({ href: 'https://example.com/' });
  const nested = browser.el('a', { href: 'https://example.com/nested' });
  const local = browser.el('a', { href: '/inbox/' });
  browser.body.append(browser.el('div', {}, [browser.el('p', {}, [nested, local])]));
  browser.body.append({ nodeType: 3, textContent: 'text node' });
  browser.flush();
  assertNewTab(direct);
  assertNewTab(nested);
  assert.deepEqual(attrsOf(local), { href: '/inbox/' });
});

test('later attribute changes are followed in both directions', () => {
  const browser = fakeBrowser();
  const section = browser.el('section');
  browser.body.append(section);
  const link = browser.add({ href: '/inbox/', rel: 'nofollow' }, section);
  browser.run();

  link.setAttribute('href', 'https://example.com/');
  browser.flush();
  assert.equal(link.getAttribute('target'), '_blank');
  assert.equal(link.getAttribute('rel'), 'nofollow noopener noreferrer');

  link.setAttribute('href', '/search/');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href: '/search/', rel: 'nofollow' });

  link.setAttribute('href', 'https://example.com/');
  browser.flush();
  section.setAttribute('data-same-tab', '');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href: 'https://example.com/', rel: 'nofollow' });

  section.removeAttribute('data-same-tab');
  browser.flush();
  assert.equal(link.getAttribute('target'), '_blank');
  link.setAttribute('target', '_self');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href: 'https://example.com/', rel: 'nofollow', target: '_self' }, 'a target chosen by the page wins, and the rel tokens we added are removed');
});

test('dynamic download, href removal, and rel overwrite are handled', () => {
  const browser = fakeBrowser();
  const link = browser.add({ href: 'https://example.com/file', rel: 'nofollow' });
  const bare = browser.add({ href: 'https://example.com/bare', rel: 'noopener noreferrer' });
  browser.run();
  assert.equal(link.getAttribute('target'), '_blank');

  link.setAttribute('download', '');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href: 'https://example.com/file', rel: 'nofollow', download: '' });
  link.removeAttribute('download');
  browser.flush();
  assert.equal(link.getAttribute('target'), '_blank');

  link.setAttribute('rel', 'nofollow');
  browser.flush();
  assert.equal(link.getAttribute('rel'), 'nofollow noopener noreferrer', 'an overwritten rel is merged again');
  link.removeAttribute('href');
  browser.flush();
  assert.deepEqual(attrsOf(link), { rel: 'nofollow' });

  bare.setAttribute('href', '/inbox/');
  browser.flush();
  assert.deepEqual(attrsOf(bare), { href: '/inbox/', rel: 'noopener noreferrer' }, 'rel tokens the author wrote are kept on release');
});

test('data-same-tab on the link itself can be toggled later', () => {
  const browser = fakeBrowser();
  const link = browser.add({ href: 'https://example.com/' });
  browser.run();
  assertNewTab(link);
  link.setAttribute('data-same-tab', '');
  browser.flush();
  assert.deepEqual(attrsOf(link), { href: 'https://example.com/', 'data-same-tab': '' });
  link.removeAttribute('data-same-tab');
  browser.flush();
  assertNewTab(link);
});

test('including the script twice attaches one observer', () => {
  const browser = fakeBrowser();
  browser.run();
  browser.run();
  assert.equal(browser.observerCount(), 1);
});

test('waits for DOMContentLoaded while the page is loading', () => {
  const browser = fakeBrowser({ readyState: 'loading' });
  browser.run();
  const link = browser.add({ href: 'https://example.com/' });
  browser.flush();
  assert.equal(link.hasAttribute('target'), false);
  browser.ready();
  assertNewTab(link);
});

test('the initial pass works without MutationObserver', () => {
  assert.equal(processed({ href: 'https://example.com/' }, { observer: false }).target, '_blank');
});

test('SVG and misbehaving links are skipped without stopping the rest', () => {
  const browser = fakeBrowser();
  const svg = browser.add({ href: 'https://example.com/' });
  Object.defineProperty(svg, 'href', { value: { baseVal: 'https://example.com/' } });
  const broken = browser.add({ href: 'https://example.com/' });
  broken.setAttribute = () => { throw new Error('denied'); };
  const link = browser.add({ href: 'https://example.com/' });
  browser.run();
  assert.deepEqual(attrsOf(svg), { href: 'https://example.com/' });
  assertNewTab(link);
});

test('starter pages load the shared script', () => {
  for (const rel of ['index.html', 'design-system.html', 'inbox/index.html', 'search/index.html']) {
    const html = fs.readFileSync(path.join(templateRoot, rel), 'utf8');
    const head = html.slice(0, html.indexOf('</head>'));
    const src = `${rel.includes('/') ? '../' : './'}cockpit-theme.js`;
    assert.ok(head.includes(`<script src="${src}"></script>`), `${rel}: ${src} missing from <head>`);
  }
});
