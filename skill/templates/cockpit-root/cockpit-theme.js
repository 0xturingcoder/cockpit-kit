/*
 * cockpit-theme.js — shared page behavior: Light / Dark / System theme
 * preference, and external links that open in a new tab.
 *
 * Load this same-origin file synchronously in <head>, right after the
 * cockpit.css <link> and without defer/async:
 *
 *   <link rel="stylesheet" href="./cockpit.css">
 *   <script src="./cockpit-theme.js"></script>
 *
 * Because the script blocks parsing, it sets <html data-theme> before the
 * body is painted, so a stored choice never flashes the wrong palette.
 *
 * Theme:
 * - Preference lives in localStorage under "cockpit-theme": "light" or
 *   "dark". System is the default and is stored by removing the key.
 * - <html data-theme> is "system", "light", or "dark". cockpit.css maps
 *   "light" and "dark" to fixed palettes; anything else follows
 *   prefers-color-scheme, which the browser re-evaluates live when the
 *   OS appearance changes. Without JavaScript the attribute is absent and
 *   the media query alone decides.
 * - <meta name="color-scheme"> is kept in sync so form controls and
 *   scrollbars match. <meta name="theme-color">, when present, follows --bg.
 * - Any element with [data-cockpit-theme-switch] containing radio inputs
 *   named "cockpit-theme" becomes the switcher. It ships with the `hidden`
 *   attribute and is revealed here, so no-JS visitors never see a control
 *   that cannot work. Its [data-cockpit-theme-resolved] note should carry
 *   aria-live="polite" so screen readers hear which scheme System resolved to,
 *   including when the OS appearance changes.
 * - If storage is unavailable, a Light or Dark choice still holds for the
 *   rest of the page view, including across OS appearance changes.
 *
 * External links (separate block at the end of this file):
 * - Every <a href> to another http(s) origin gets target="_blank" and
 *   rel="noopener noreferrer" (merged into any existing rel). Links added
 *   after load are handled too.
 * - An external link that already has target="_blank" (in any letter case)
 *   keeps that target and gets the same rel tokens.
 * - Same-origin links, other schemes, links with a download attribute, and
 *   links with any other existing target are left alone.
 * - Opt out with data-same-tab on the link or any ancestor.
 *
 * No network access, no dependencies, no cookies.
 */
(function () {
  'use strict';
  var KEY = 'cockpit-theme';
  var CHOICES = ['system', 'light', 'dark'];
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  /* The active choice for this page. Kept in memory so a pinned choice
     survives OS appearance changes even when storage is unavailable. */
  var current = 'system';

  function read() {
    try {
      var value = window.localStorage.getItem(KEY);
      return CHOICES.indexOf(value) > 0 ? value : 'system';
    } catch (error) {
      return 'system';
    }
  }

  function write(choice) {
    try {
      if (choice === 'system') window.localStorage.removeItem(KEY);
      else window.localStorage.setItem(KEY, choice);
    } catch (error) {
      /* Storage unavailable (private mode, file://): apply for this page only. */
    }
  }

  function resolved(choice) {
    if (choice === 'light' || choice === 'dark') return choice;
    return media && media.matches ? 'dark' : 'light';
  }

  function setMeta(name, content) {
    var meta = document.querySelector('meta[name="' + name + '"]');
    if (meta && content) meta.setAttribute('content', content);
  }

  function syncSwitches(choice) {
    var inputs = document.querySelectorAll('[data-cockpit-theme-switch] input[name="cockpit-theme"]');
    for (var i = 0; i < inputs.length; i += 1) inputs[i].checked = inputs[i].value === choice;
    var notes = document.querySelectorAll('[data-cockpit-theme-switch] [data-cockpit-theme-resolved]');
    for (var j = 0; j < notes.length; j += 1) notes[j].textContent = choice === 'system' ? 'System is using ' + resolved(choice) : '';
  }

  function apply(choice) {
    current = choice;
    root.setAttribute('data-theme', choice);
    setMeta('color-scheme', choice === 'system' ? 'light dark' : choice);
    var bg = window.getComputedStyle ? window.getComputedStyle(root).getPropertyValue('--bg').trim() : '';
    setMeta('theme-color', bg);
    syncSwitches(choice);
  }

  apply(read());

  if (media) {
    var onChange = function () { if (current === 'system') apply('system'); };
    if (media.addEventListener) media.addEventListener('change', onChange);
    else if (media.addListener) media.addListener(onChange);
  }

  window.addEventListener('storage', function (event) {
    if (event.key === KEY || event.key === null) apply(read());
  });

  function wire() {
    var switches = document.querySelectorAll('[data-cockpit-theme-switch]');
    for (var i = 0; i < switches.length; i += 1) {
      switches[i].hidden = false;
      switches[i].addEventListener('change', function (event) {
        var target = event.target;
        if (!target || target.name !== 'cockpit-theme' || CHOICES.indexOf(target.value) < 0) return;
        write(target.value);
        apply(target.value);
      });
    }
    apply(current);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wire);
  else wire();
}());

/* External links open in a new tab. Independent of the theme code above. */
(function () {
  'use strict';
  if (!window.location || !window.URL || !window.WeakMap) return;
  /* Run once even if the script is included twice, so only one observer exists. */
  if (window.__cockpitExternalLinks) return;
  window.__cockpitExternalLinks = true;
  var REL = ['noopener', 'noreferrer'];
  /* Links managed here, mapped to { added, ownTarget }: the rel tokens we
     added, and whether we added the target. Lets a link go back to normal if
     its href, download, target, or opt-out changes later, without removing a
     target="_blank" the author wrote. */
  var managed = new window.WeakMap();

  function optedOut(link) {
    if (link.closest) return Boolean(link.closest('[data-same-tab]'));
    for (var node = link; node && node.hasAttribute; node = node.parentNode) {
      if (node.hasAttribute('data-same-tab')) return true;
    }
    return false;
  }

  function isExternal(link) {
    if (!link.hasAttribute('href')) return false;
    var url;
    try {
      url = new window.URL(link.href);
    } catch (error) {
      return false; /* Unparseable href. */
    }
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin !== window.location.origin;
  }

  /* Target keywords are ASCII case-insensitive. */
  function isBlank(link) {
    return /^_blank$/i.test(link.getAttribute('target') || '');
  }

  /* rel is split on ASCII whitespace only, as in HTML. */
  function relTokens(link) {
    return (link.getAttribute('rel') || '').split(/[\t\n\f\r ]+/).filter(Boolean);
  }

  function lower(token) {
    return token.toLowerCase();
  }

  /* Stops managing the link and removes only the target and rel tokens we added. */
  function release(link, state) {
    managed.delete(link);
    if (state.ownTarget && isBlank(link)) link.removeAttribute('target');
    if (!state.added.length) return;
    var kept = relTokens(link).filter(function (token) { return state.added.indexOf(lower(token)) < 0; });
    if (kept.length) link.setAttribute('rel', kept.join(' '));
    else if (link.hasAttribute('rel')) link.removeAttribute('rel');
  }

  /* Writes only when something is missing, so the observer settles after
     seeing our own changes. */
  function update(link) {
    var state = managed.get(link);
    var hasTarget = link.hasAttribute('target');
    if (hasTarget && !isBlank(link)) {
      if (state) release(link, state); /* The page chose its own target. */
      return;
    }
    /* We only write "_blank", so another spelling such as "_BLANK" is the page's. */
    if (state && hasTarget && link.getAttribute('target') !== '_blank') state.ownTarget = false;
    if (link.hasAttribute('download') || !isExternal(link) || optedOut(link)) {
      if (state) release(link, state);
      return;
    }
    if (!state) {
      state = { added: [], ownTarget: false };
      managed.set(link, state);
    }
    var tokens = relTokens(link);
    var present = tokens.map(lower);
    var missing = REL.filter(function (token) { return present.indexOf(token) < 0; });
    for (var i = 0; i < missing.length; i += 1) {
      if (state.added.indexOf(missing[i]) < 0) state.added.push(missing[i]);
    }
    if (missing.length) link.setAttribute('rel', tokens.concat(missing).join(' '));
    if (!hasTarget) {
      state.ownTarget = true;
      link.setAttribute('target', '_blank');
    }
  }

  function process(node) {
    try {
      /* SVG <a> has a non-string href and is skipped. */
      if (!node || String(node.tagName).toLowerCase() !== 'a' || typeof node.href !== 'string') return;
      update(node);
    } catch (error) {
      /* One odd link must not stop the rest of the page. */
    }
  }

  function scan(node) {
    process(node);
    if (!node || !node.querySelectorAll) return;
    var links = node.querySelectorAll('a[href]');
    for (var i = 0; i < links.length; i += 1) process(links[i]);
  }

  function onMutations(records) {
    for (var i = 0; i < records.length; i += 1) {
      var record = records[i];
      if (record.type === 'childList') {
        for (var j = 0; j < record.addedNodes.length; j += 1) scan(record.addedNodes[j]);
      } else if (record.attributeName === 'data-same-tab') {
        scan(record.target); /* May be an ancestor of many links. */
      } else {
        process(record.target);
      }
    }
  }

  function start() {
    scan(document);
    if (!window.MutationObserver) return;
    new window.MutationObserver(onMutations).observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['href', 'target', 'rel', 'download', 'data-same-tab'],
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
}());
