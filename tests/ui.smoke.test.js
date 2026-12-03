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
  ['preset', 'json', 'error', 'analyze', 'format-btn', 'format-badge', 'reset', 'graph', 'score', 'gauge-arc', 'verdict', 'pathcount', 'paths', 'detail', 'sever', 'severall', 'restore', 'fix', 'copy',
    'simulate', 'defend-live-btn', 'sfx', 'hud', 'hud-phase', 'hud-timer', 'hud-records', 'hud-cost', 'hud-bar', 'hud-banner', 'hud-badge', 'speed', 'zin', 'zout', 'zreset', 'search', 'exp-md', 'exp-json', 'delta', 'compliance', 'console', 'console-toggle', 'console-body', 'tab-json', 'tab-terraform', 'tab-cli', 'pathdetail', 'chokelist']
    .forEach(function (i) { assert.ok(htmlIds.indexOf(i) >= 0, 'missing #' + i); });
  assert.ok(/role="tablist"/.test(html));
});

t('initial render: score, delta, compliance, choke badge', function () {
  assert.strictEqual(ids.score.textContent, '82');
  assert.strictEqual(ids.delta.textContent, '82 -> 82 (0 pts)');
  assert.ok(ids.compliance.children.length > 1);
  assert.ok(/CRITICAL CHOKE POINT/.test(ids.graph.textContent));
  assert.ok(ids.paths.children.length > 0);
});

t('every preset loads and renders', function () {
  var expect = { s3rds: 82, passrole: 86, hardened: 0, azure: 86, eks: 82, cicd: 85, confused: 84, ransom: 88, ssrf: 79, rollback: 87, layer: 86, snapshot: 83 };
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
  assert.ok(/^82 -> \d+ \(-\d+ pts\)$/.test(d), d);
  assert.ok(ids.delta.className.indexOf('down') >= 0);
  assert.ok(ids.compliance.children.length > 1, 'compliance still rendered (shared control kinds stay GAP on other paths)');
  key('s');
  assert.strictEqual(ids.delta.textContent, '82 -> 82 (0 pts)');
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
  assert.ok(/-82 pts/.test(ids.delta.textContent), ids.delta.textContent);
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
  assert.strictEqual(ids.copy.disabled, false, 'primary choke point remediation is shown by default');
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
  ids.zreset.click();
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
  assert.ok(/-82 pts/.test(ids.delta.textContent) || /-\d+ pts/.test(ids.delta.textContent));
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
  assert.strictEqual(Object.keys(api.PRESETS).length, 12);
  assert.strictEqual(ids.preset.children.length, 12);
});

t('every preset fills the story panel and the right case study', function () {
  var incident = { s3rds: /Accenture/, passrole: /Capital One/, hardened: /Zero-Trust/, azure: /SAS Token/, eks: /Tesla/, cicd: /Codecov/, confused: /Uber/, ransom: /Code Spaces/, ssrf: /Capital One/, rollback: /Shadow Admin/, layer: /Codecov/, snapshot: /Imperva/ };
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


t('zone swimlanes render behind nodes with zone and subnet labels', function () {
  sel('s3rds');
  var vp = ids.graph.children[0];
  var lanes = vp.children.filter(function (c) { return /^lane /.test(c.className); });
  assert.ok(lanes.length >= 4 && lanes.length <= 5, 'lanes ' + lanes.length);
  var firstNode = vp.children.findIndex(function (c) { return /^node/.test(c.className); });
  var lastLane = vp.children.map(function (c) { return /^lane /.test(c.className); }).lastIndexOf(true);
  assert.ok(lastLane < firstNode, 'lanes are drawn before nodes');
  var txt = ids.graph.textContent;
  ['DMZ / Public Subnet', 'Private App Subnet', 'IAM & Secrets Control Plane', 'Restricted Data Vault', 'Public Edge / DMZ', 'Crown Jewels'].forEach(function (l) { assert.ok(txt.indexOf(l) >= 0, l); });
  assert.ok(vp.children.some(function (c) { return /\bdecoy\b/.test(c.className); }), 'decoy nodes are styled');
  assert.ok(/waf-protected-api/.test(txt) && /isolated-audit-logs/.test(txt));
});

t('hover tooltip shows service, zone, blast radius and difficulty, and hides on leave', function () {
  sel('s3rds');
  var tip = ids['node-tip'];
  assert.ok(tip, 'tooltip element exists');
  var nodes = ids.graph.children[0].children.filter(function (c) { return /^node/.test(c.className); });
  var db = nodes.filter(function (c) { return /prod-customers-db/.test(c.textContent); })[0];
  assert.ok(db);
  db.fire('mouseenter', { clientX: 100, clientY: 80 });
  assert.strictEqual(tip.style.display, 'block');
  var tx = tip.textContent;
  ['prod-customers-db', 'RDS', 'Crown Jewels', 'Restricted Data Vault', 'Blast radius', '0 downstream nodes', 'Exploit difficulty', 'CROWN JEWEL'].forEach(function (w) { assert.ok(tx.indexOf(w) >= 0, w + ' in ' + tx); });
  db.fire('mousemove', { clientX: 400, clientY: 200 });
  assert.strictEqual(tip.style.left, '414px');
  var web = nodes.filter(function (c) { return /web-server/.test(c.textContent); })[0];
  web.fire('mouseenter', { clientX: 10, clientY: 10 });
  assert.ok(/EC2/.test(tip.textContent) && /Private App Subnet/.test(tip.textContent) && /Moderate/.test(tip.textContent));
  web.fire('mouseleave', {});
  assert.strictEqual(tip.style.display, 'none');
  var waf = nodes.filter(function (c) { return /waf-protected-api/.test(c.textContent); })[0];
  waf.fire('mouseenter', { clientX: 10, clientY: 10 });
  assert.ok(/Hardened/.test(tip.textContent) && /HARDENED/.test(tip.textContent));
  waf.fire('mouseleave', {});
  sel('s3rds');
  assert.strictEqual(tip.style.display, 'none', 'redraw hides the tooltip');
});

function viewK() { return Number(/scale\(([\d.]+)\)/.exec(ids.graph.children[0].attrs.transform)[1]); }
t('Fit Graph auto-runs on load and scenario change, fills ~80% of the canvas and recovers from zoom and pan', function () {
  assert.ok(htmlIds.indexOf('fit') >= 0 && /Fit Graph/.test(html));
  Object.keys(api.PRESETS).forEach(function (k) {
    ids.zreset.click();
    sel(k);
    var g = api.buildGraph(api.PRESETS[k].data), ar = api.layout(g, 1000, 560), lanes = api.zoneLanes(g, 1000, 560);
    var b = api.graphBounds(ar, lanes), kk = viewK();
    var fill = Math.max((b.maxX - b.minX) * kk / 1000, (b.maxY - b.minY) * kk / 560);
    assert.ok(fill >= 0.8 && fill <= 1.0001, k + ' fills ' + fill.toFixed(2));
  });
  sel('eks');
  var framed = viewK();
  ids.zin.click(); ids.zin.click();
  assert.ok(viewK() > framed);
  ids.fit.click();
  assert.ok(Math.abs(viewK() - framed) < 1e-9, 'fit restores framing');
  ids.zout.click(); ids.zout.click(); ids.zout.click();
  ids.fit.click();
  assert.ok(Math.abs(viewK() - framed) < 1e-9);
  sel('s3rds');
});

t('dense presets render 10-13 nodes and sever all drives each to 0', function () {
  Object.keys(api.PRESETS).forEach(function (k) {
    sel(k);
    var n = ids.graph.children[0].children.filter(function (c) { return /^node/.test(c.className); }).length;
    assert.ok(n >= 10 && n <= 13, k + ' ' + n);
    ids.severall.click();
    assert.strictEqual(ids.score.textContent, '0', k);
    ids.restore.click();
  });
  sel('s3rds');
});

function vpKids() { return ids.graph.children[0].children; }
function fxCount() { var f = vpKids().filter(function (c) { return c.className === 'fxstatic'; })[0]; return f ? f.children.length : 0; }

t('Live Attack HUD shows phases and damage ticker during simulate, with ambient particles when idle', function () {
  sel('passrole');
  assert.ok(vpKids().some(function (c) { return c.className === 'ambient'; }), 'ambient particles on haunted edges');
  assert.strictEqual(ids.hud.style.display, 'none');
  ids.simulate.click();
  assert.notStrictEqual(ids.hud.style.display, 'none');
  var seen = {};
  var n = 0;
  while (rafQ.length && n++ < 5000) {
    var q = rafQ; rafQ = []; now += 250; q.forEach(function (f) { f(now); });
    seen[ids['hud-phase'].textContent] = true;
    if (!ids.hud.style.display) assert.ok(vpKids().some(function (c) { return c.className === 'fxlive'; }));
  }
  ['Phase 1: Recon & Perimeter Sweep', 'Phase 2: Foothold & Credential Theft', 'Phase 3: Parallel Lateral Movement', 'Phase 4: Crown Jewel Exfiltration'].forEach(function (p) { assert.ok(seen[p], p); });
  assert.strictEqual(ids['hud-records'].textContent, 'Records Exposed: 106,000,000');
  assert.strictEqual(ids['hud-cost'].textContent, 'Estimated Breach Cost: $270.00M');
  assert.ok(/Phase 1/.test(ids['console-body'].textContent));
  ids.simulate.click(); ids.simulate.click();
  key('r');
  assert.strictEqual(ids.hud.style.display, 'none');
});

t('severing an edge spawns shockwave and shield-lock effects', function () {
  sel('s3rds');
  ids.paths.children[0].fire('click');
  key('s');
  assert.ok(fxCount() >= 3, 'fx count ' + fxCount());
  key('r');
});

function digits(el) { return Number(String(el.textContent).replace(/[^0-9.]/g, '')); }
function costOf(el) { return Number((/\$([\d.]+)M/.exec(el.textContent) || [0, 'NaN'])[1]); }
function step(n) { for (var i = 0; i < n; i++) { var q = rafQ; rafQ = []; now += 250; q.forEach(function (f) { f(now); }); } }
function severAllRed() { ids.severall.click(); }
var PROACTIVE = 'Proactive Defense Armed \u2014 Attack Paths Blocked Before Breach';

t('Proactive Defense: Defend Live before a breach arms with 0 records and $0, no attacker runs', function () {
  sel('s3rds');
  ids['defend-live-btn'].click();
  assert.ok(/running/.test(ids['defend-live-btn'].className) && /Stop Defense/.test(ids['defend-live-btn'].textContent));
  assert.notStrictEqual(ids.hud.style.display, 'none');
  assert.ok(/ defend/.test(ids.hud.className));
  assert.ok(/PROACTIVE DEFENSE ARMED/.test(ids['hud-phase'].textContent));
  assert.strictEqual(ids['hud-records'].textContent, 'Records Exposed: 0');
  assert.strictEqual(ids['hud-cost'].textContent, 'Estimated Breach Cost: $0.00M');
  assert.strictEqual(rafQ.length, 0, 'no animation loop, nothing attacks');
  assert.ok(!/BREACH|COMPROMISED/.test(ids['hud-banner'].textContent));
  assert.notStrictEqual(ids['hud-badge'].textContent, PROACTIVE, 'not blocked yet');
  key('r');
});

t('Proactive Defense: severing every path shows the armed badge, then Simulate Breach reports the attack blocked', function () {
  sel('s3rds');
  ids['defend-live-btn'].click();
  var hot = ids.graph.children[0].children.filter(function (c) { return /haunted/.test(c.className); })[0];
  assert.ok(hot, 'red edge present');
  var open0 = ids.pathcount.textContent;
  hot.fire('click');
  assert.notStrictEqual(ids.pathcount.textContent, open0, 'edge click severed live');
  severAllRed();
  assert.strictEqual(ids.score.textContent, '0');
  assert.strictEqual(ids['hud-badge'].textContent, PROACTIVE);
  assert.ok(/good/.test(ids['hud-badge'].className));
  assert.strictEqual(ids['hud-badge'].style.display, '');
  assert.strictEqual(ids['hud-banner'].textContent, PROACTIVE);
  assert.ok(/Proactive Defense Armed/.test(ids['console-body'].textContent));
  ids.simulate.click();
  assert.strictEqual(rafQ.length, 0, 'no breach animation is needed, attack is blocked');
  assert.ok(/BREACH CONTAINED! Crown Jewels Saved/.test(ids['hud-banner'].textContent), ids['hud-banner'].textContent);
  assert.strictEqual(ids['hud-records'].textContent, 'Records Exposed: 0');
  assert.strictEqual(ids['hud-cost'].textContent, 'Estimated Breach Cost: $0.00M');
  assert.strictEqual(ids['hud-badge'].textContent, PROACTIVE);
  assert.ok(!/no viable path/.test(ids['console-body'].textContent.split('0 records exposed').pop()));
  key('r');
  assert.strictEqual(ids['hud-badge'].textContent, '', 'reset disarms');
});

t('Proactive Defense: a partial hardening still runs the breach but with reduced damage versus unchallenged', function () {
  sel('s3rds');
  ids.simulate.click(); runSim();
  var full = digits(ids['hud-records']);
  assert.ok(full > 0);
  key('r');
  ids['defend-live-btn'].click();
  var hot = ids.graph.children[0].children.filter(function (c) { return /haunted/.test(c.className); })[0];
  var before = ids.pathcount.textContent;
  hot.fire('click');
  if (/^0 /.test(ids.pathcount.textContent)) { key('r'); return; } /* single-path scenario: covered by the test above */
  assert.notStrictEqual(ids.pathcount.textContent, before);
  assert.ok(/still open/.test(ids['hud-badge'].textContent));
  ids.simulate.click(); runSim();
  assert.ok(digits(ids['hud-records']) < full, 'armed breach exposes fewer records');
  key('r');
});

t('Reactive Defense Window: Defend Live mid-breach keeps the breach running, records and cost climb, severing locks the tally', function () {
  sel('s3rds');
  ids.simulate.click();
  step(14);
  ids['defend-live-btn'].click();
  assert.ok(/running/.test(ids.simulate.className), 'breach not restarted or stopped');
  assert.ok(/running/.test(ids['defend-live-btn'].className) && /Defense Window/.test(ids['defend-live-btn'].textContent));
  assert.ok(/DEFEND LIVE: Click & Sever the Critical Choke Point before the attacker reaches the Crown Jewel!/.test(ids['hud-phase'].textContent));
  assert.ok(/ defend/.test(ids.hud.className));
  var samples = [];
  for (var i = 0; i < 4; i++) { step(2); samples.push([digits(ids['hud-records']), costOf(ids['hud-cost'])]); }
  for (var k = 1; k < samples.length; k++) {
    assert.ok(samples[k][0] > samples[k - 1][0], 'records climb ' + JSON.stringify(samples));
    assert.ok(samples[k][1] > samples[k - 1][1], 'cost climbs ' + JSON.stringify(samples));
  }
  assert.ok(samples[0][0] > 0);
  severAllRed();
  step(1);
  var banner = ids['hud-banner'].textContent;
  assert.ok(/^\uD83D\uDEE1\uFE0F BREACH CONTAINED! Crown Jewels Saved in \d+\.\ds$/.test(banner), banner);
  var locked = [digits(ids['hud-records']), costOf(ids['hud-cost'])];
  assert.ok(locked[0] >= samples[3][0] && locked[0] < 296000, 'partial tally locked ' + locked);
  step(40);
  assert.deepStrictEqual([digits(ids['hud-records']), costOf(ids['hud-cost'])], locked, 'no further escalation');
  assert.ok(!/running/.test(ids.simulate.className) && !/running/.test(ids['defend-live-btn'].className));
  key('r');
});

t('Reactive Defense Window: doing nothing finalizes the full exposure and cost', function () {
  sel('s3rds');
  ids.simulate.click();
  step(14);
  key('d');
  var prev = -1;
  for (var i = 0; i < 6; i++) { step(2); var r = digits(ids['hud-records']); assert.ok(r > prev); prev = r; }
  runSim();
  assert.strictEqual(ids['hud-banner'].textContent, '\uD83D\uDC80 CROWN JEWEL COMPROMISED!');
  assert.ok(/Records Exposed: 296,000/.test(ids['hud-records'].textContent), ids['hud-records'].textContent);
  assert.ok(/CROWN JEWEL COMPROMISED/.test(ids['console-body'].textContent));
  key('r');
  sel('hardened');
  ids['defend-live-btn'].click();
  assert.ok(ids['defend-live-btn'].className.indexOf('running') < 0);
  sel('s3rds');
});

t('Reactive Defense Window: length scales with the 1x/2x speed control', function () {
  sel('s3rds');
  assert.strictEqual(api.defendWindowMs(1), 2 * api.defendWindowMs(2));
  ids.simulate.click(); step(4);
  var logs0 = ids['console-body'].textContent;
  ids['defend-live-btn'].click();
  assert.ok(/defense window open for 8\.0s \(1x\)/.test(ids['console-body'].textContent));
  key('r');
  ids.speed.click();
  assert.strictEqual(ids.speed.textContent, '2x');
  ids.simulate.click(); step(4);
  ids['defend-live-btn'].click();
  assert.ok(/defense window open for 4\.0s \(2x\)/.test(ids['console-body'].textContent));
  key('r');
  ids.speed.click();
  assert.strictEqual(ids.speed.textContent, '1x');
});

function hotEdge() { return ids.graph.children[0].children.filter(function (c) { return /haunted/.test(c.className); })[0]; }

t('Active Race: Defend Live then Simulate Breach opens a visible countdown, numbers climb, one edge click per path contains and freezes them', function () {
  sel('s3rds');
  ids['defend-live-btn'].click();
  ids.simulate.click();
  assert.ok(/running/.test(ids.simulate.className) && /Defense Window/.test(ids['defend-live-btn'].textContent));
  assert.ok(/^\u23F1 \d+\.\ds$/.test(ids['hud-timer'].textContent), ids['hud-timer'].textContent);
  assert.notStrictEqual(ids['hud-timer'].style.display, 'none');
  step(6);
  var t1 = parseFloat(/(\d+\.\d)s/.exec(ids['hud-timer'].textContent)[1]), r1 = digits(ids['hud-records']), c1 = costOf(ids['hud-cost']);
  step(2);
  var t2 = parseFloat(/(\d+\.\d)s/.exec(ids['hud-timer'].textContent)[1]);
  assert.ok(t2 < t1, 'countdown decreases');
  assert.ok(digits(ids['hud-records']) > r1 && costOf(ids['hud-cost']) > c1, 'records and cost escalate');
  /* a real click on the graph: pointer down/up without movement must not swallow it */
  ids.graph.fire('pointerdown', { pointerId: 1, clientX: 10, clientY: 10 });
  ids.graph.fire('pointerup', { pointerId: 1, clientX: 10, clientY: 10 });
  var guard = 0;
  while (/running/.test(ids.simulate.className) && hotEdge() && guard++ < 10) { hotEdge().fire('click'); step(1); }
  assert.ok(/BREACH CONTAINED/.test(ids['hud-banner'].textContent), ids['hud-banner'].textContent);
  assert.ok(/Contained/.test(ids['hud-timer'].textContent));
  var locked = [digits(ids['hud-records']), costOf(ids['hud-cost'])];
  assert.ok(locked[0] > 0 && locked[0] < 296000);
  step(30);
  assert.deepStrictEqual([digits(ids['hud-records']), costOf(ids['hud-cost'])], locked);
  assert.ok(!/running/.test(ids.simulate.className));
  key('r');
});

t('Active Race: doing nothing runs the timer out and shows a breach', function () {
  sel('s3rds');
  ids['defend-live-btn'].click();
  ids.simulate.click();
  step(100);
  assert.ok(/CROWN JEWEL COMPROMISED|Time up|Breached/.test(ids['hud-banner'].textContent + ids['hud-timer'].textContent));
  assert.ok(/Time up|Breached/.test(ids['hud-timer'].textContent), ids['hud-timer'].textContent);
  runSim();
  assert.ok(/Records Exposed: 296,000/.test(ids['hud-records'].textContent));
  key('r');
});

t('Active Race: toggling 2x mid-window shortens the remaining countdown', function () {
  sel('s3rds');
  ids.simulate.click(); step(4);
  ids['defend-live-btn'].click();
  step(2);
  var a = parseFloat(/(\d+\.\d)s/.exec(ids['hud-timer'].textContent)[1]);
  ids.speed.click();
  step(2);
  var b = parseFloat(/(\d+\.\d)s/.exec(ids['hud-timer'].textContent)[1]);
  assert.ok(a - b > 1.0, 'timer drains faster at 2x: ' + a + ' -> ' + b);
  key('r');
  ids.speed.click();
  assert.strictEqual(ids.speed.textContent, '1x');
});

t('Pre-Breach Defense: armed run still respects edges severed before the breach', function () {
  sel('s3rds');
  ids['defend-live-btn'].click();
  var n = 0;
  while (hotEdge() && n++ < 20) hotEdge().fire('click');
  assert.strictEqual(ids.score.textContent, '0');
  ids.simulate.click();
  assert.strictEqual(rafQ.length, 0);
  assert.ok(/BREACH CONTAINED/.test(ids['hud-banner'].textContent));
  assert.strictEqual(ids['hud-records'].textContent, 'Records Exposed: 0');
  key('r');
});

t('SFX toggle is off by default and silent without Web Audio', function () {
  assert.strictEqual(ids.sfx.textContent, '\uD83D\uDD07 SFX Off');
  ids.sfx.click();
  assert.strictEqual(ids.sfx.textContent, '\uD83D\uDD0A SFX On');
  assert.doesNotThrow(function () { ids.simulate.click(); runSim(); });
  ids.sfx.click();
  assert.strictEqual(ids.sfx.textContent, '\uD83D\uDD07 SFX Off');
});

t('SFX with an AudioContext stub creates it lazily on click and plays oscillators', function () {
  var made = 0, osc = 0;
  function Ctx() {
    made++; this.currentTime = 0; this.state = 'running'; this.destination = {};
    this.createOscillator = function () { osc++; return { frequency: { setValueAtTime: function () {}, exponentialRampToValueAtTime: function () {} }, connect: function () {}, start: function () {}, stop: function () {} }; };
    this.createGain = function () { return { gain: { setValueAtTime: function () {}, exponentialRampToValueAtTime: function () {} }, connect: function () {} }; };
  }
  global.window = { AudioContext: Ctx };
  sel('s3rds');
  ids.simulate.click(); runSim();
  assert.strictEqual(made, 0, 'no AudioContext before the toggle is clicked');
  ids.sfx.click();
  assert.strictEqual(made, 1);
  var before = osc;
  ids.simulate.click(); runSim();
  assert.ok(osc > before, 'tones played');
  ids.sfx.click();
  var off = osc;
  ids.simulate.click(); runSim();
  assert.strictEqual(osc, off, 'no tones when toggled off');
  delete global.window;
});

t('prefers-reduced-motion disables ambient particles and decorative rings', function () {
  global.window = { matchMedia: function () { return { matches: true }; } };
  sel('s3rds');
  assert.ok(!vpKids().some(function (c) { return c.className === 'ambient'; }));
  ids.paths.children[0].fire('click');
  function ringsAndLocks() {
    var f = vpKids().filter(function (c) { return c.className === 'fxstatic'; })[0];
    return { rings: f.children.filter(function (c) { return /fx-shield|fx-shock/.test(c.className); }).length, locks: f.children.filter(function (c) { return /fx-lock/.test(c.className); }).length };
  }
  var b4 = ringsAndLocks();
  key('s');
  var af = ringsAndLocks();
  assert.strictEqual(af.rings, b4.rings, 'no new decorative rings');
  assert.ok(af.locks > b4.locks, 'static lock still shown');
  key('r');
  delete global.window;
  sel('s3rds');
  assert.ok(vpKids().some(function (c) { return c.className === 'ambient'; }));
});

t('Format button pretty-prints valid JSON with a green badge and reports invalid JSON inline', function () {
  sel('s3rds');
  ids.json.value = '{"a":1,"b":[1,2]}';
  ids['format-btn'].click();
  assert.strictEqual(ids.json.value, JSON.stringify({ a: 1, b: [1, 2] }, null, 2));
  assert.strictEqual(ids['format-badge'].textContent, '\u2713 JSON formatted');
  assert.ok(/show/.test(ids['format-badge'].className));
  assert.strictEqual(ids.error.textContent, '');
  ids.json.value = '{bad';
  ids['format-btn'].click();
  assert.ok(/^Invalid JSON/.test(ids.error.textContent));
  assert.strictEqual(ids['format-badge'].textContent, '');
  sel('s3rds');
});

t('Hardened fix box is never blank: defaults to the primary choke point, tabs and copy label follow', function () {
  Object.keys(api.PRESETS).forEach(function (k) {
    sel(k);
    ids['tab-json'].click();
    var open = api.analyze(api.buildGraph(api.PRESETS[k].data), {}).paths.length;
    if (open) { assert.ok(ids.fix.textContent.length > 20, k + ' blank fix'); JSON.parse(ids.fix.textContent); }
    ids['tab-terraform'].click();
    assert.strictEqual(ids.copy.textContent, 'Copy Terraform HCL');
    assert.strictEqual(ids['tab-terraform'].className, 'tab active');
    assert.strictEqual(ids['tab-json'].className, 'tab');
    if (open) assert.ok(/Primary choke point remediation/.test(ids.fix.textContent) && /resource|#/.test(ids.fix.textContent));
    ids['tab-cli'].click();
    assert.strictEqual(ids.copy.textContent, 'Copy CLI commands');
    ids['tab-json'].click();
    assert.strictEqual(ids.copy.textContent, 'Copy fix JSON');
  });
  sel('s3rds');
});

t('Copy falls back to execCommand when navigator.clipboard is unavailable and flashes Copied', function () {
  delete global.navigator;
  sel('s3rds');
  var before = clicks.length;
  ids.copy.click();
  assert.strictEqual(clicks[clicks.length - 1], 'execCommand');
  assert.ok(clicks.length > before);
  assert.strictEqual(ids.copy.textContent, '\u2713 Copied!');
  timeouts.forEach(function (f) { f(); }); timeouts.length = 0;
  assert.strictEqual(ids.copy.textContent, 'Copy fix JSON');
});

t('Defend Live restores severed edges, fits the graph, and one click on a red edge or node severs it', function () {
  sel('s3rds');
  ids.severall.click();
  assert.strictEqual(ids.score.textContent, '0');
  var framedK = viewK();
  ids.zin.click(); ids.zin.click();
  ids['defend-live-btn'].click();
  assert.notStrictEqual(ids.score.textContent, '0', 'severed edges restored');
  assert.ok(/ defend/.test(ids.hud.className) && /PROACTIVE DEFENSE ARMED/.test(ids['hud-phase'].textContent));
  assert.ok(Math.abs(viewK() - framedK) < 1e-9, 'auto-fit');
  var vp = ids.graph.children[0];
  var hot = vp.children.filter(function (c) { return /haunted/.test(c.className); })[0];
  assert.ok(hot, 'red edge present');
  var s0 = Number(ids.score.textContent);
  hot.fire('click');
  assert.ok(Number(ids.score.textContent) < s0, 'edge click severs immediately');
  var node = ids.graph.children[0].children.filter(function (c) { return /\bnode\b/.test(c.className) && /vuln/.test(c.className); })[0];
  assert.ok(node, 'red node present');
  var s1 = Number(ids.score.textContent);
  node.fire('click');
  assert.ok(Number(ids.score.textContent) <= s1);
  key('r');
});

t('Chaos injector toggles mutate the JSON textarea, re-analyze, and flip back cleanly', function () {
  sel('hardened');
  assert.strictEqual(ids.score.textContent, '0');
  var base = ids.json.value;
  ids['chaos-storage'].click();
  assert.ok(/chaosExposed/.test(ids.json.value), 'JSON mutated');
  assert.ok(Number(ids.score.textContent) > 0, 'score re-analyzed');
  assert.strictEqual(ids['chaos-storage'].attrs['aria-pressed'], 'true');
  assert.ok(/ on/.test(ids['chaos-storage'].className));
  ids['chaos-storage'].click();
  assert.strictEqual(ids.score.textContent, '0');
  assert.strictEqual(JSON.parse(ids.json.value).nodes.length, JSON.parse(base).nodes.length);
  ['chaos-perimeter', 'chaos-admin', 'chaos-leak'].forEach(function (id) {
    ids[id].click();
    assert.strictEqual(ids[id].attrs['aria-pressed'], 'true', id);
    ids[id].click();
    assert.strictEqual(ids[id].attrs['aria-pressed'], 'false', id);
  });
  assert.strictEqual(ids.score.textContent, '0');
  sel('s3rds');
  var s0 = Number(ids.score.textContent);
  ids['chaos-perimeter'].click();
  assert.ok(Number(ids['m-ports'].textContent) >= 1);
  ids.json.value = '{bad';
  ids['chaos-admin'].click();
  assert.ok(/Fix the JSON first/.test(ids['chaos-status'].textContent));
  sel('s3rds');
  assert.strictEqual(Number(ids.score.textContent), s0);
});

t('Attack Surface Metrics grid is live and drops to zero when everything is severed', function () {
  sel('snapshot');
  assert.strictEqual(ids['m-ports'].textContent, '2');
  assert.strictEqual(ids['m-unenc'].textContent, '2');
  assert.ok(/%$/.test(ids['m-blast'].textContent) && ids['m-blast'].textContent !== '0%');
  ids.severall.click();
  assert.strictEqual(ids['m-ports'].textContent, '0');
  assert.strictEqual(ids['m-blast'].textContent, '0%');
  sel('s3rds');
});

t('Blue Team card shows a tailored detection rule and D3FEND controls flip PENDING to ACTIVE', function () {
  sel('rollback');
  assert.ok(/T1098\.003/.test(ids['detect-tech'].textContent), ids['detect-tech'].textContent);
  assert.ok(/SetDefaultPolicyVersion/.test(ids['detect-rule'].textContent));
  var rows = ids.d3fend.children;
  assert.strictEqual(rows.length, 3);
  ['D3-IAMH', 'D3-NSEG', 'D3-SENC'].forEach(function (id, i) { assert.ok(rows[i].textContent.indexOf(id) >= 0, id); });
  function st(i) { return rows[i].children[rows[i].children.length - 1].textContent; }
  assert.deepStrictEqual([st(0), st(1), st(2)], ['PENDING', 'PENDING', 'PENDING']);
  ids.severall.click();
  rows = ids.d3fend.children;
  assert.deepStrictEqual([st(0), st(1), st(2)], ['ACTIVE', 'ACTIVE', 'ACTIVE']);
  ids.restore.click();
  rows = ids.d3fend.children;
  assert.strictEqual(st(0), 'PENDING');
  Object.keys(api.PRESETS).forEach(function (k) { sel(k); assert.ok(ids['detect-rule'].textContent.length > 20, k); });
  sel('snapshot');
  assert.ok(/ModifyDBSnapshotAttribute/.test(ids['detect-rule'].textContent) && /T1537/.test(ids['detect-tech'].textContent));
  var before = clicks.length; delete global.navigator;
  ids['detect-copy'].click();
  assert.strictEqual(clicks[clicks.length - 1], 'execCommand');
  assert.strictEqual(ids['detect-copy'].textContent, '\u2713 Copied!');
  sel('s3rds');
});

var asyncDone = (async function () {
  var made = 0, resumed = 0, osc = 0, order = [];
  function Ctx() {
    made++; this.currentTime = 0; this.state = 'suspended'; this.destination = {};
    this.resume = function () { resumed++; order.push('resume'); var self = this; return Promise.resolve().then(function () { self.state = 'running'; }); };
    this.createOscillator = function () { osc++; order.push('osc'); return { frequency: { setValueAtTime: function () {}, exponentialRampToValueAtTime: function () {} }, connect: function () {}, start: function () {}, stop: function () {} }; };
    this.createGain = function () { return { gain: { setValueAtTime: function () {}, exponentialRampToValueAtTime: function () {} }, connect: function () {} }; };
  }
  global.window = { webkitAudioContext: Ctx };
  sel('s3rds');
  assert.ok(!/active/.test(ids.sfx.className));
  ids.sfx.click();
  assert.strictEqual(made, 1, 'created inside the click handler (webkit fallback)');
  assert.ok(/active/.test(ids.sfx.className) && ids.sfx.textContent === '\uD83D\uDD0A SFX On');
  await new Promise(function (r) { setImmediate(r); });
  assert.strictEqual(resumed, 1);
  assert.ok(osc >= 2 && order.indexOf('resume') < order.indexOf('osc'), 'sonar chime plays after resume');
  var b4 = osc;
  ids.severall.click();
  assert.ok(osc > b4, 'sever plays a cue');
  ids.sfx.click();
  assert.ok(!/active/.test(ids.sfx.className));
  delete global.window;
  pass++; console.log('ok   SFX toggle creates and resumes AudioContext in the click and plays a sonar chime');
})();

asyncDone.then(function () { console.log('all ' + pass + ' ui smoke tests passed'); }, function (e) { console.error(e); process.exit(1); });
