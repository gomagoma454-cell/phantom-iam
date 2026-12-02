'use strict';
// Minimal fake DOM smoke test for the UI layer of app.js (no browser available).
var assert = require('node:assert');
var fs = require('fs');
var path = require('path');

function mkClassList(e) {
  return {
    add: function (c) { if (!(' ' + e.className + ' ').includes(' ' + c + ' ')) e.className = (e.className + ' ' + c).trim(); },
    remove: function (c) { e.className = (' ' + e.className + ' ').replace(' ' + c + ' ', ' ').trim(); },
    contains: function (c) { return (' ' + e.className + ' ').includes(' ' + c + ' '); }
  };
}
function El(tag) {
  var e = this;
  e.tagName = tag.toUpperCase(); e.children = []; e.attrs = {}; e.listeners = {}; e.style = {}; e.className = ''; e.value = ''; e.disabled = false;
  e._text = ''; e.scrollTop = 0; e.parent = null; e.classList = mkClassList(e);
}
Object.defineProperty(El.prototype, 'textContent', {
  get: function () { return this._text + this.children.map(function (c) { return c.textContent; }).join(''); },
  set: function (v) { this._text = String(v); this.children = []; }
});
Object.defineProperty(El.prototype, 'innerHTML', {
  get: function () { return ''; },
  set: function () { this._text = ''; this.children = []; }
});
El.prototype.setAttribute = function (k, v) { this.attrs[k] = String(v); if (k === 'id') ids[v] = this; if (k === 'class') this.className = String(v); };
El.prototype.getAttribute = function (k) { return this.attrs[k]; };
El.prototype.appendChild = function (c) { if (c.isText) { this._text += c.data; return c; } c.parent = this; this.children.push(c); return c; };
El.prototype.removeChild = function (c) { var i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); return c; };
El.prototype.addEventListener = function (t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); };
El.prototype.fire = function (t, ev) { ev = ev || {}; ev.target = ev.target || this; ev.preventDefault = ev.preventDefault || function () {}; (this.listeners[t] || []).forEach(function (f) { f(ev); }); };
El.prototype.click = function () { this.fire('click'); };
El.prototype.select = function () {};
Object.defineProperty(El.prototype, 'id', { get: function () { return this.attrs.id; }, set: function (v) { this.setAttribute('id', v); } });

var ids = {};
var html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
var re = /<(\w+)[^>]*\bid="([^"]+)"/g, m, htmlIds = [];
while ((m = re.exec(html))) { var n = new El(m[1]); n.attrs.id = m[2]; ids[m[2]] = n; htmlIds.push(m[2]); }
ids.console.className = 'console';
var docListeners = {};
var downloads = [];
var clicks = [];
global.document = {
  getElementById: function (i) { return ids[i] || null; },
  createElement: function (t) { var e = new El(t); if (t === 'a') e.click = function () { downloads.push({ name: e.download, href: e.href }); }; return e; },
  createElementNS: function (ns, t) { return new El(t); },
  createTextNode: function (t) { return { isText: true, data: t }; },
  addEventListener: function (t, f) { (docListeners[t] = docListeners[t] || []).push(f); },
  body: new El('body'),
  execCommand: function () { clicks.push('execCommand'); return true; }
};
function key(k, target) { (docListeners.keydown || []).forEach(function (f) { f({ key: k, target: target || document.body, preventDefault: function () {} }); }); }

var blobs = [];
global.Blob = function (parts, opts) { this.parts = parts; this.type = opts.type; blobs.push(this); };
global.URL = { createObjectURL: function () { return 'blob:fake'; }, revokeObjectURL: function () {} };
var rafQ = [], now = 0;
global.requestAnimationFrame = function (f) { rafQ.push(f); return rafQ.length; };
global.cancelAnimationFrame = function () { rafQ = []; };
var timeouts = [];
global.setTimeout = function (f) { timeouts.push(f); return timeouts.length; };
function runSim(max) {
  var n = 0;
  while (rafQ.length && n++ < (max || 5000)) { var q = rafQ; rafQ = []; now += 250; q.forEach(function (f) { f(now); }); }
  return n;
}

require('../app.js');
var api = require('../app.js');
var pass = 0;
function t(name, fn) { fn(); pass++; console.log('ok   ' + name); }
function sel(k) { ids.preset.value = k; ids.preset.fire('change'); }
function bodyLines() { return ids['console-body'].children.length; }

t('all required control ids exist in index.html', function () {
  ['preset', 'json', 'error', 'analyze', 'format', 'reset', 'graph', 'score', 'gauge-arc', 'verdict', 'pathcount', 'paths', 'detail', 'sever', 'severall', 'restore', 'fix', 'copy',
    'simulate', 'speed', 'zin', 'zout', 'zreset', 'search', 'exp-md', 'exp-json', 'delta', 'compliance', 'console', 'console-toggle', 'console-body', 'tab-json', 'tab-terraform', 'tab-cli', 'pathdetail', 'chokelist']
    .forEach(function (i) { assert.ok(htmlIds.indexOf(i) >= 0, 'missing #' + i); });
  assert.ok(/role="tablist"/.test(html));
});

t('initial render: score, delta, compliance, choke badge', function () {
  assert.strictEqual(ids.score.textContent, '97');
  assert.strictEqual(ids.delta.textContent, '97 -> 97 (0 pts)');
  assert.ok(ids.compliance.children.length > 1);
  assert.ok(/CRITICAL CHOKE POINT/.test(ids.graph.textContent));
  assert.ok(ids.paths.children.length > 0);
});

t('every preset loads and renders', function () {
  var expect = { s3rds: 97, passrole: 91, hardened: 0, azure: 79, eks: 73 };
  Object.keys(expect).forEach(function (k) {
    sel(k);
    assert.strictEqual(ids.score.textContent, String(expect[k]), k);
    assert.ok(ids.delta.textContent.indexOf(expect[k] + ' -> ' + expect[k]) === 0);
  });
  sel('s3rds');
});

t('path click highlights, shows detail, S severs and updates delta and compliance', function () {
  var li = ids.paths.children[0];
  li.fire('click');
  assert.ok(/Hops: \d+/.test(ids.pathdetail.textContent) && /Exploitability: /.test(ids.pathdetail.textContent) && /Blast radius/.test(ids.pathdetail.textContent));
  assert.ok(ids.graph.textContent.length > 0);
  assert.strictEqual(ids.sever.disabled, false);
  var before = ids.compliance.children[0].textContent;
  key('s');
  var d = ids.delta.textContent;
  assert.ok(/^97 -> \d+ \(-\d+ pts\)$/.test(d), d);
  assert.ok(ids.delta.className.indexOf('down') >= 0);
  assert.notStrictEqual(ids.compliance.children[0].textContent, before);
  key('s');
  assert.strictEqual(ids.delta.textContent, '97 -> 97 (0 pts)');
  key('r');
  assert.strictEqual(ids.pathdetail.textContent, 'Click an attack path to highlight it.');
});

t('click path twice deselects', function () {
  ids.paths.children[0].fire('click');
  ids.paths.children[0].fire('click');
  assert.strictEqual(ids.sever.disabled, true);
});

t('sever all drives score to 0 and compliance to remediated', function () {
  ids.severall.click();
  assert.ok(/-97 pts/.test(ids.delta.textContent), ids.delta.textContent);
  assert.ok(/^0 GAP/.test(ids.compliance.children[0].textContent));
  ids.restore.click();
  assert.ok(/^\d+ GAP/.test(ids.compliance.children[0].textContent) && !/^0 GAP/.test(ids.compliance.children[0].textContent));
});

t('remediation tabs switch content and copy works', function () {
  ids.paths.children[0].fire('click');
  var j = ids.fix.textContent;
  ids['tab-terraform'].click();
  assert.ok(ids.fix.textContent !== j && /resource|#/.test(ids.fix.textContent));
  assert.strictEqual(ids['tab-terraform'].attrs['aria-selected'], 'true');
  ids['tab-cli'].click();
  assert.ok(/aws|az|kubectl|#/.test(ids.fix.textContent));
  ids.copy.click();
  Object.defineProperty(global, 'navigator', { configurable: true, value: { clipboard: { writeText: function (x) { clicks.push(x); return Promise.resolve(); } } } });
  ids.copy.click();
  assert.strictEqual(clicks[clicks.length - 1], ids.fix.textContent);
  ids['tab-json'].click();
  key('r');
});

t('Space on a focused button does not start the simulation; copy is disabled with no fix', function () {
  key('r');
  var before = ids.simulate.className;
  key(' ', { tagName: 'BUTTON' });
  assert.strictEqual(ids.simulate.className, before);
  assert.strictEqual(ids.copy.disabled, true);
});

t('node and edge selection', function () {
  var gnodes = ids.graph.children[0].children.filter(function (c) { return /node/.test(c.className); });
  assert.ok(gnodes.length > 0);
  gnodes[1].fire('click');
  assert.ok(ids.detail.textContent.length > 0);
  var edgeHit = ids.graph.children[0].children.filter(function (c) { return c.className === 'hit'; })[0];
  edgeHit.fire('click');
  assert.ok(/Technique/.test(ids.detail.textContent));
  key('r');
});

t('simulate breach runs to completion for each preset, logs lines with MITRE badges', function () {
  ['s3rds', 'passrole', 'azure', 'eks'].forEach(function (k) {
    sel(k);
    var before = bodyLines();
    ids.speed.click();
    assert.strictEqual(ids.speed.textContent, '2x');
    key(' ');
    assert.ok(ids.simulate.className.indexOf('running') >= 0);
    key(' '); // double start guard: toggles stop
    assert.ok(ids.simulate.className.indexOf('running') < 0);
    ids.simulate.click();
    runSim();
    assert.ok(bodyLines() > before + 2, k);
    assert.ok(/simulation complete/.test(ids['console-body'].textContent));
    assert.ok(/T\d{4}/.test(ids['console-body'].textContent));
    ids.speed.click();
    assert.strictEqual(ids.speed.textContent, '1x');
  });
});

t('simulate on hardened logs no viable path; reset cancels simulation', function () {
  sel('hardened');
  ids.simulate.click();
  assert.ok(/no viable path/.test(ids['console-body'].textContent));
  sel('s3rds');
  ids.simulate.click();
  key('r');
  assert.ok(ids.simulate.className.indexOf('running') < 0);
  assert.strictEqual(rafQ.length, 0);
});

t('exports create downloads with scenario key', function () {
  sel('azure');
  ids['exp-md'].click(); ids['exp-json'].click();
  assert.ok(downloads.some(function (d) { return /executive-report-azure\.md$/.test(d.name); }));
  assert.ok(downloads.some(function (d) { return /audit-findings-azure\.json$/.test(d.name); }));
  assert.ok(/Executive/.test(blobs[0].parts[0]));
  assert.doesNotThrow(function () { JSON.parse(blobs[1].parts[0]); });
});

t('zoom, reset view, search and Escape', function () {
  sel('s3rds');
  ids.zin.click();
  var tr = ids.graph.children[0].attrs.transform;
  assert.ok(/scale\(1\.25\)/.test(tr), tr);
  ids.zout.click();
  ids.zreset.click();
  assert.ok(/scale\(1\)/.test(ids.graph.children[0].attrs.transform));
  ids.graph.fire('wheel', { deltaY: -100 });
  assert.ok(/scale\(1\.15\)/.test(ids.graph.children[0].attrs.transform));
  ids.zreset.click();
  ids.graph.fire('pointerdown', { pointerId: 1, clientX: 10, clientY: 10 });
  ids.graph.fire('pointermove', { pointerId: 1, clientX: 40, clientY: 30 });
  ids.graph.fire('pointerup', { pointerId: 1 });
  assert.ok(/translate\(30,20\)/.test(ids.graph.children[0].attrs.transform));
  ids.zreset.click();
  ids.graph.fire('pointerdown', { pointerId: 1, clientX: 100, clientY: 100 });
  ids.graph.fire('pointerdown', { pointerId: 2, clientX: 200, clientY: 100 });
  ids.graph.fire('pointermove', { pointerId: 2, clientX: 300, clientY: 100 });
  assert.ok(/scale\(2\)/.test(ids.graph.children[0].attrs.transform), ids.graph.children[0].attrs.transform);
  ids.graph.fire('pointerup', { pointerId: 1 }); ids.graph.fire('pointerup', { pointerId: 2 });
  ids.zreset.click();
  ids.search.value = 'internet';
  ids.search.fire('input');
  assert.ok(ids.graph.children[0].children.some(function (c) { return /match/.test(c.className); }));
  key('Escape', ids.search);
  assert.ok(!ids.graph.children[0].children.some(function (c) { return /match/.test(c.className); }));
});

t('pointer capture only after movement threshold', function () {
  sel('s3rds');
  var captured = [];
  ids.graph.setPointerCapture = function (id) { captured.push(id); };
  ids.zreset.click();
  ids.graph.fire('pointerdown', { pointerId: 7, clientX: 50, clientY: 50 });
  ids.graph.fire('pointermove', { pointerId: 7, clientX: 52, clientY: 51 });
  ids.graph.fire('pointerup', { pointerId: 7 });
  assert.deepStrictEqual(captured, [], 'plain click must not capture');
  ids.graph.fire('pointerdown', { pointerId: 8, clientX: 50, clientY: 50 });
  ids.graph.fire('pointermove', { pointerId: 8, clientX: 80, clientY: 50 });
  ids.graph.fire('pointermove', { pointerId: 8, clientX: 90, clientY: 50 });
  ids.graph.fire('pointerup', { pointerId: 8 });
  assert.deepStrictEqual(captured, [8], 'captured once after threshold');
  delete ids.graph.setPointerCapture;
  ids.zreset.click();
});

t('shortcuts ignored while typing in textarea', function () {
  ids.severall.click();
  key('r', ids.json);
  assert.ok(/-97 pts/.test(ids.delta.textContent) || /-\d+ pts/.test(ids.delta.textContent));
  key('r');
  assert.strictEqual(ids.delta.textContent.split('(')[1], '0 pts)');
});

t('console toggle and editable label cannot inject markup', function () {
  ids['console-toggle'].click();
  assert.ok(ids.console.className.indexOf('collapsed') >= 0);
  ids['console-toggle'].click();
  var d = JSON.parse(ids.json.value);
  d.nodes[1].label = '<img src=x onerror=alert(1)>';
  ids.json.value = JSON.stringify(d);
  ids.analyze.click();
  assert.strictEqual(ids.error.textContent, '');
});

t('story panel ids exist and headings are present', function () {
  ['story-panel', 'story-left', 'story-right', 'story-analogy', 'story-steps', 'story-consequence', 'story-oneclick', 'story-status', 'case-title', 'case-badges', 'case-happened', 'case-impact', 'case-lesson']
    .forEach(function (i) { assert.ok(htmlIds.indexOf(i) >= 0, 'missing #' + i); });
  assert.ok(html.indexOf('What Is Actually Happening? (Plain-English Analogy)') >= 0);
  assert.ok(html.indexOf('Real-World Breach Precedent') >= 0);
  assert.strictEqual(Object.keys(api.PRESETS).length, 8);
  assert.strictEqual(ids.preset.children.length, 8);
});

t('every preset fills the story panel and the right case study', function () {
  var incident = { s3rds: /Accenture/, passrole: /Capital One/, hardened: /Zero-Trust/, azure: /SAS Token/, eks: /Tesla/, cicd: /Codecov/, confused: /Uber/, ransom: /Code Spaces/ };
  Object.keys(incident).forEach(function (k) {
    sel(k);
    assert.ok(ids['story-analogy'].textContent.length > 40, k + ' analogy');
    assert.ok(/What happens if you don't fix this\?/.test(ids['story-consequence'].textContent), k);
    assert.ok(/How to stop it in 1 click/.test(ids['story-oneclick'].textContent), k);
    assert.ok(incident[k].test(ids['case-title'].textContent), k + ' ' + ids['case-title'].textContent);
    assert.ok(ids['case-badges'].children.length >= 3, k + ' badges');
    assert.ok(ids['case-happened'].textContent.length > 40 && ids['case-impact'].textContent.length > 20 && ids['case-lesson'].textContent.length > 20, k);
    assert.ok(!/\u2014/.test(ids['story-left'].textContent + ids['story-right'].textContent));
  });
  sel('s3rds');
  assert.ok(/filing cabinet/.test(ids['story-analogy'].textContent) && /acme-backups/.test(ids['story-analogy'].textContent));
  sel('passrole');
  assert.ok(/\$270M/.test(ids['case-impact'].textContent));
});

t('selecting a node, edge or path changes the analogy; severing all celebrates; restore resets', function () {
  sel('s3rds');
  var base = ids['story-analogy'].textContent;
  var gn = ids.graph.children[0].children.filter(function (c) { return /node/.test(c.className); });
  gn[1].fire('click');
  var nodeText = ids['story-analogy'].textContent;
  assert.ok(nodeText !== base && /^Selected: /.test(nodeText), nodeText);
  var hit = ids.graph.children[0].children.filter(function (c) { return c.className === 'hit'; })[0];
  hit.fire('click');
  var edgeText = ids['story-analogy'].textContent;
  assert.ok(edgeText !== nodeText && /^Selected: /.test(edgeText), edgeText);
  ids.paths.children[0].fire('click');
  assert.ok(/^Selected attack path/.test(ids['story-analogy'].textContent));
  assert.ok(ids['story-steps'].children.length >= 2);
  ids.severall.click();
  assert.ok(/Breach path blocked/.test(ids['story-status'].textContent));
  assert.ok(/Breach path blocked!/.test(ids['story-consequence'].textContent));
  ids.restore.click();
  assert.ok(/Breach path open/.test(ids['story-status'].textContent));
  assert.ok(/What happens if you don't fix this\?/.test(ids['story-consequence'].textContent));
});

t('partial severing shows progress; custom JSON falls back to generic story', function () {
  sel('s3rds');
  ids.paths.children[0].fire('click');
  key('s');
  assert.ok(/Progress: \d+ of \d+/.test(ids['story-status'].textContent) || /blocked/.test(ids['story-status'].textContent), ids['story-status'].textContent);
  var d = JSON.parse(ids.json.value);
  d.nodes[0].label = 'custom-bucket';
  ids.json.value = JSON.stringify(d);
  ids.analyze.click();
  assert.ok(/custom architecture/.test(ids['case-title'].textContent));
  assert.ok(/custom-bucket|Internet/.test(ids['story-analogy'].textContent + ids['story-steps'].textContent));
  sel('s3rds');
});

console.log('all ' + pass + ' ui smoke tests passed');
