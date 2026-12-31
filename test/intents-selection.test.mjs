// Runs the browser widget against a minimal DOM to check quote capture.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

const widget = fs.readFileSync(path.join(import.meta.dirname, '..', 'skill', 'templates', 'cockpit-root', 'cockpit-intents.js'), 'utf8');

async function loadWidget() {
  let selection = { text: '', anchorNode: null };
  const posts = [];
  let loseNextResponse = false;

  class Node {
    constructor(tag, text = '') {
      this.tag = tag; this.children = []; this.parentNode = null;
      this.attrs = {}; this.listeners = {}; this.value = ''; this.text = text;
    }
    get id() { return this.attrs.id; }
    set id(v) { this.attrs.id = String(v); }
    get className() { return this.attrs.class || ''; }
    set className(v) { this.attrs.class = v; }
    get textContent() { return this.text + this.children.map((c) => c.textContent).join(''); }
    set textContent(v) { for (const c of this.children) c.parentNode = null; this.children = []; this.text = String(v); }
    get firstChild() { return this.children[0] || null; }
    get isConnected() { return this === document.body || !!(this.parentNode && this.parentNode.isConnected); }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k]; }
    removeAttribute(k) { delete this.attrs[k]; }
    appendChild(c) { if (c.parentNode) c.remove(); c.parentNode = this; this.children.push(c); return c; }
    insertBefore(c, ref) {
      if (!ref) return this.appendChild(c);
      if (c.parentNode) c.remove();
      this.children.splice(this.children.indexOf(ref), 0, c); c.parentNode = this; return c;
    }
    remove() {
      if (!this.parentNode) return;
      const siblings = this.parentNode.children;
      siblings.splice(siblings.indexOf(this), 1); this.parentNode = null;
    }
    replaceWith(c) { const parent = this.parentNode; parent.insertBefore(c, this); this.remove(); }
    contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
    closest(selector) { for (let n = this; n; n = n.parentNode) if (matches(n, selector)) return n; return null; }
    all() { return this.children.flatMap((c) => [c, ...c.all()]); }
    querySelector(selector) { return this.all().find((n) => selector.split(',').some((s) => matches(n, s.trim()))) || null; }
    querySelectorAll(selector) { return this.all().filter((n) => selector.split(',').some((s) => matches(n, s.trim()))); }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    dispatch(type, extra = {}) {
      const event = { type, currentTarget: this, target: this, preventDefault() {}, ...extra };
      for (const fn of this.listeners[type] || []) fn(event);
    }
    focus() {
      document.activeElement = this;
      if (this.tag === 'textarea') selection = { text: '', anchorNode: this };
    }
    requestSubmit() { this.dispatch('submit'); }
  }
  function matches(n, selector) {
    const m = selector.match(/^([a-z0-9]*)?(?:\.([\w-]+))?(?:\[([^\]=]+)(?:="([^"]*)")?\])?$/i);
    if (!m || (!m[1] && !m[2] && !m[3])) return false;
    if (m[1] && n.tag !== m[1]) return false;
    if (m[2] && !n.className.split(/\s+/).includes(m[2])) return false;
    if (m[3]) {
      if (!(m[3] in n.attrs)) return false;
      if (m[4] !== undefined && n.attrs[m[3]] !== m[4]) return false;
    }
    return true;
  }

  const documentListeners = {};
  const document = {
    readyState: 'complete', hidden: false, currentScript: null, activeElement: null,
    head: new Node('head'), body: null,
    createElement: (tag) => new Node(tag),
    createTextNode: (text) => new Node('#text', text),
    addEventListener(type, fn) { (documentListeners[type] ||= []).push(fn); },
  };
  document.body = new Node('body');
  const paragraph = document.body.appendChild(new Node('p', 'First passage'));
  const item = document.body.appendChild(new Node('ul')).appendChild(new Node('li', 'Second passage'));

  const window = {
    crypto: webcrypto, addEventListener() {}, confirm: () => true,
    getSelection: () => ({ anchorNode: selection.anchorNode, toString: () => selection.text }),
    setTimeout() { return 1; }, clearTimeout() {},
  };
  async function fetch(url, options = {}) {
    let data;
    if (url.endsWith('/capabilities')) {
      data = { protocol_version: 1, csrf_token: 'test', features: { page_comments: true, capture: true }, type_hints: [] };
    } else if (options.method === 'POST') {
      posts.push(JSON.parse(options.body));
      if (loseNextResponse) { loseNextResponse = false; throw new Error('lost response'); }
      data = { intent_id: '12345678-0000-4000-8000-000000000000', status: 'Received', state: 'open' };
    } else {
      data = { items: [], next_cursor: null };
    }
    return { status: 200, ok: true, headers: { get: () => 'application/json' }, json: async () => data };
  }
  const flush = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
  vm.runInNewContext(widget, {
    window, document, fetch, URL, crypto: webcrypto,
    location: { protocol: 'https:', pathname: '/notes/page.html' },
  });
  await flush();
  const root = document.body.querySelector('.cockpit-intents');
  assert.ok(root, 'widget loaded');

  function click(label) {
    const b = root.all().find((n) => n.tag === 'button' && (n.attrs['aria-label'] === label || n.textContent === label));
    assert.ok(b, 'button ' + label);
    b.dispatch('click');
  }
  function control(label) {
    const l = root.all().find((n) => n.tag === 'label' && n.textContent === label);
    assert.ok(l, 'field ' + label);
    return root.all().find((n) => n.attrs.id && n.attrs.id === l.attrs.for);
  }
  const quote = () => control('Quoted text (optional)');
  const message = () => control('What should change or be checked?');
  function input(n, value) { n.value = value; n.dispatch('input'); }

  return {
    posts, root, flush, click,
    select(text, node = /Second/.test(text) ? item : paragraph) { selection = { text, anchorNode: node }; },
    clear() { selection = { text: '', anchorNode: null }; },
    open(text) { if (text === undefined) selection = { text: '', anchorNode: null }; else selection = { text, anchorNode: /Second/.test(text) ? item : paragraph }; click('Comment on this page'); },
    close() { click('Close'); },
    get quote() { return quote().value; },
    get message() { return message().value; },
    setQuote(v) { input(quote(), v); },
    setMessage(v) { input(message(), v); },
    loseNextResponse() { loseNextResponse = true; },
    async send(text = 'Test comment') {
      if (text !== null) input(message(), text);
      root.querySelector('.ci-form').requestSubmit();
      await flush();
    },
  };
}

const quoted = (post) => post.payload && post.payload.selected_text;

test('comments capture the current selection after every successful submission', async (t) => {
  const w = await loadWidget();
  w.open('First passage');
  assert.equal(w.quote, 'First passage');
  await w.send(); w.close();

  w.open('Second passage');
  assert.equal(w.quote, 'Second passage');
  await w.send();
  // The panel can stay open after sending.
  w.open('Third passage');
  assert.equal(w.quote, 'Third passage');
  await w.send(); w.close();

  w.open();
  assert.equal(w.quote, '', 'a sent quote does not carry into the next comment');
  assert.deepEqual(w.posts.map(quoted), ['First passage', 'Second passage', 'Third passage']);
});

test('reopening captures a selection after an empty open or replaces an earlier draft quote', async (t) => {
  const w = await loadWidget();
  w.open(); w.close();
  w.open('  First passage  ');
  assert.equal(w.quote, 'First passage');
  w.setMessage('Unsent draft'); w.close();

  w.open();
  assert.equal(w.quote, 'First passage');
  assert.equal(w.message, 'Unsent draft');
  w.close();

  w.click('Requests'); await w.flush();
  w.open('Second passage');
  assert.equal(w.quote, 'Second passage');
  assert.equal(w.message, 'Unsent draft');
  await w.send(null);
  assert.equal(quoted(w.posts[0]), 'Second passage');
  assert.equal(w.posts[0].operator_message, 'Unsent draft');
});

test('reopening without a page selection preserves manual quotes and ignores widget selections', async (t) => {
  const w = await loadWidget();
  w.open();
  w.setQuote('Manual quote'); w.close();
  w.open();
  assert.equal(w.quote, 'Manual quote');
  w.open('   ');
  assert.equal(w.quote, 'Manual quote');
  w.select('Widget text', w.root.querySelector('.ci-title'));
  w.click('Comment on this page');
  assert.equal(w.quote, 'Manual quote');
  w.setQuote(''); w.close();
  w.open();
  assert.equal(w.quote, '');
  w.close();
  w.open('x'.repeat(4100));
  assert.equal(w.quote.length, 4000);
});

test('a new selection does not change the retry of an unconfirmed submission', async (t) => {
  const w = await loadWidget();
  w.open('First passage');
  w.loseNextResponse();
  await w.send('Original comment');
  w.close();

  w.open('Second passage');
  assert.equal(w.quote, 'Second passage');
  assert.equal(w.message, 'Original comment');
  await w.send(null);
  assert.deepEqual(w.posts[1], w.posts[0]);
  assert.equal(w.quote, 'Second passage');

  await w.send(null);
  assert.equal(quoted(w.posts[2]), 'Second passage');
  assert.notEqual(w.posts[2].request_id, w.posts[0].request_id);
});
