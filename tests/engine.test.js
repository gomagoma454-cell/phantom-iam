'use strict';
var assert = require('node:assert');
var E = require('../app.js');

function load(key, mutate) {
  var d = JSON.parse(JSON.stringify(E.PRESETS[key].data));
  if (mutate) mutate(d);
  assert.strictEqual(E.validate(d), null);
  var g = E.buildGraph(d);
  return { g: g, a: E.analyze(g, {}) };
}
function sevAll(a) { var s = {}; Object.keys(a.vuln).forEach(function (id) { s[id] = true; }); return s; }

var tests = [];
function test(name, fn) { tests.push([name, fn]); }

test('preset scores are unchanged', function () {
  assert.strictEqual(load('s3rds').a.score, 97);
  assert.strictEqual(load('passrole').a.score, 91);
  assert.strictEqual(load('hardened').a.score, 0);
});

test('new presets have open paths and non-zero score', function () {
  ['azure', 'eks'].forEach(function (k) {
    var r = load(k);
    assert.ok(r.a.paths.length >= 1, k + ' has a path');
    assert.ok(r.a.score > 0, k + ' score');
  });
  var az = load('azure').a.paths[0].map(function (e) { return e.kind; });
  assert.deepStrictEqual(az, ['public-blob', 'leaked-creds', 'assume', 'rbac']);
  var eks = load('eks').a.paths[0].map(function (e) { return e.kind; });
  assert.deepStrictEqual(eks, ['open-sg', 'network', 'irsa', 'attach-policy']);
});

test('explicit Deny overrides Allow for attach-policy', function () {
  var r = load('eks', function (d) {
    d.iamPolicies[0].statements.push({ Effect: 'Deny', Action: 'iam:AttachRolePolicy', Resource: '*' });
  });
  assert.strictEqual(r.a.paths.length, 0);
  assert.strictEqual(r.a.score, 0);
});

test('iam:* grants attach-policy', function () {
  var r = load('eks', function (d) { d.iamPolicies[0].statements[0].Action = 'iam:*'; });
  assert.ok(r.g.edges.some(function (e) { return e.kind === 'attach-policy'; }));
  assert.ok(r.a.paths.length >= 1);
});

test('azure roleAssignments: unknown role grants nothing; bad principal is invalid', function () {
  var r = load('azure', function (d) { d.roleAssignments[0].role = 'Reader'; });
  assert.strictEqual(r.a.paths.length, 0);
  var d = JSON.parse(JSON.stringify(E.PRESETS.azure.data));
  d.roleAssignments[0].principal = 'nope';
  assert.ok(E.validate(d));
});

test('choke points on s3rds, eks, azure', function () {
  var s = load('s3rds').a.choke;
  assert.ok(s.top.indexOf('app-role') >= 0);
  assert.ok(s.nodes[0].count >= 2 && s.nodes[0].pathsEliminated === s.nodes[0].count);
  assert.ok(load('eks').a.choke.top.length >= 1);
  assert.ok(load('azure').a.choke.top.indexOf('vm') >= 0);
  assert.strictEqual(load('hardened').a.choke.top.length, 0);
  assert.strictEqual(load('s3rds').a.score, 97);
});

test('describePath metadata', function () {
  var r = load('azure'), d = E.describePath(r.a.paths[0], r.g);
  assert.strictEqual(d.hopCount, 4);
  assert.ok(['Low', 'Medium', 'High', 'Critical'].indexOf(d.exploitability) >= 0);
  assert.strictEqual(d.blastRadius.crownJewel, 'prod-kv-secrets');
  var p = load('passrole');
  assert.strictEqual(E.describePath(p.a.paths[0], p.g).exploitability, 'Critical');
});

test('MITRE table and mapping', function () {
  ['T1530', 'T1552.005', 'T1078.004', 'T1098.003'].forEach(function (id) {
    assert.ok(E.MITRE[id] && E.MITRE[id].name && E.MITRE[id].tactic, id);
  });
  var r = load('eks');
  var ids = [].concat.apply([], r.a.paths[0].map(function (e) { return E.mitreFor(e, r.g).map(function (t) { return t.id; }); }));
  assert.ok(ids.indexOf('T1098.003') >= 0 && ids.indexOf('T1078.004') >= 0);
  var az = load('azure');
  var azIds = [].concat.apply([], az.a.paths[0].map(function (e) { return E.mitreFor(e, az.g).map(function (t) { return t.id; }); }));
  assert.ok(azIds.indexOf('T1530') >= 0 && azIds.indexOf('T1552.005') >= 0 && azIds.indexOf('T1555.006') >= 0);
});

test('compliance status flips after severing', function () {
  ['s3rds', 'passrole', 'azure', 'eks'].forEach(function (k) {
    var r = load(k);
    var before = E.mapCompliance(r.g, r.a, {});
    assert.ok(before.length > 0);
    assert.ok(before.every(function (c) { return c.status === 'GAP'; }));
    var after = E.mapCompliance(r.g, r.a, sevAll(r.a));
    assert.ok(after.every(function (c) { return c.status === 'REMEDIATED'; }));
    var frameworks = before.map(function (c) { return c.framework; }).join('|');
    assert.ok(/NIST SP 800-53/.test(frameworks) && /SOC 2/.test(frameworks));
  });
  var r2 = load('azure'), one = {};
  one[r2.a.paths[0][0].id] = true;
  var part = E.mapCompliance(r2.g, r2.a, one);
  assert.ok(part.some(function (c) { return c.status === 'REMEDIATED'; }));
  assert.ok(part.some(function (c) { return c.status === 'GAP'; }));
});

test('remediation has three non-empty tabs for every edge kind', function () {
  var kinds = {};
  ['s3rds', 'passrole', 'hardened', 'azure', 'eks'].forEach(function (k) {
    var r = load(k);
    r.g.edges.forEach(function (e) {
      kinds[e.kind] = true;
      var m = E.remediation(e, r.g);
      ['json', 'terraform', 'cli'].forEach(function (t) { assert.ok(m[t] && m[t].length > 10, k + ' ' + e.id + ' ' + t); });
      JSON.parse(m.json);
      assert.ok(/resource "/.test(m.terraform), e.kind + ' has HCL resource');
      assert.ok(/^(aws|az|kubectl|curl|nc|#)/m.test(m.cli));
    });
    var node = r.g.nodes.filter(function (n) { return n.crownJewel; })[0];
    var nm = E.remediation(node, r.g, r.a);
    if (r.a.paths.length) assert.ok(nm.json && nm.terraform && nm.cli);
  });
  ['public-s3', 'public-blob', 'open-sg', 'network', 'leaked-creds', 'assume', 'passrole', 'assume-role', 'iam-data', 'irsa', 'attach-policy', 'rbac'].forEach(function (k) {
    assert.ok(kinds[k], 'covered kind ' + k);
  });
  var s = load('s3rds'), pub = s.g.edges.filter(function (e) { return e.kind === 'public-s3'; })[0];
  assert.ok(E.remediation(pub, s.g).cli.indexOf('acme-backups') > 0);
  assert.ok(/az storage container set-permission/.test(E.remediation(load('azure').g.edges.filter(function (e) { return e.kind === 'public-blob'; })[0], load('azure').g).cli));
});

test('audit findings and executive report', function () {
  var r = load('eks'), sev = {};
  var st = { graph: r.g, severed: sev, presetKey: 'eks', generatedAt: '2025-01-01T00:00:00Z' };
  var f = E.buildAuditFindings(st);
  ['metadata', 'initialScore', 'currentScore', 'paths', 'chokePoints', 'mitre', 'compliance', 'findings'].forEach(function (k) { assert.ok(k in f, k); });
  assert.strictEqual(f.initialScore, f.currentScore);
  assert.ok(f.findings.every(function (x) { return x.remediation.terraform && x.mitre.length; }));
  JSON.stringify(f);
  var md = E.buildExecutiveReport(st);
  assert.strictEqual(typeof md, 'string');
  ['## Executive Summary', '## Architecture Topology', '## Attack Paths', '## MITRE ATT&CK Mapping', '## Compliance Gaps', '## Remediation', '```hcl', '```json'].forEach(function (h) {
    assert.ok(md.indexOf(h) >= 0, h);
  });
  assert.ok(md.indexOf('\u2014') < 0);
  st.severed = sevAll(r.a);
  var f2 = E.buildAuditFindings(st);
  assert.strictEqual(f2.currentScore, 0);
  assert.ok(f2.initialScore > 0);
});

test('simulationEvents length equals hop count', function () {
  ['s3rds', 'passrole', 'azure', 'eks'].forEach(function (k) {
    var r = load(k);
    r.a.paths.forEach(function (p) {
      var ev = E.simulationEvents(p, r.g);
      assert.strictEqual(ev.length, p.length);
      ev.forEach(function (x, i) {
        assert.strictEqual(x.hop, i + 1);
        assert.ok(['CloudTrail', 'Azure Activity', 'K8s Audit', 'VPC Flow Logs', 'Azure NSG Flow Logs'].indexOf(x.source) >= 0);
        assert.ok(x.eventName && x.cli && typeof x.json === 'object');
      });
    });
  });
  var az = load('azure'), ev = E.simulationEvents(az.a.paths[0], az.g);
  assert.ok(ev.every(function (x) { return x.source === 'Azure Activity'; }));
  assert.strictEqual(ev[3].eventName, 'Microsoft.KeyVault/vaults/secrets/getSecret/action');
  var ek = load('eks'), ee = E.simulationEvents(ek.a.paths[0], ek.g);
  assert.strictEqual(ee[3].eventName, 'AttachRolePolicy');
  assert.strictEqual(ee[3].source, 'CloudTrail');
  assert.strictEqual(ee[2].source, 'K8s Audit');
});

test('Azure telemetry uses Azure operation names and az commands', function () {
  var az = load('azure'), ev = E.simulationEvents(az.a.paths[0], az.g);
  ev.forEach(function (x) {
    assert.ok(!/^(s3|sts|iam):/.test(x.eventName), x.eventName);
    assert.ok(!/^aws /.test(x.cli), x.cli);
  });
  assert.ok(/^az storage blob download/.test(ev[1].cli));
  assert.ok(/Microsoft\./.test(ev[1].eventName) && /Microsoft\./.test(ev[2].eventName));
});

test('network hops are flow logs, not K8s token creations; eventSource is a real service', function () {
  var ek = load('eks'), ee = E.simulationEvents(ek.a.paths[0], ek.g);
  assert.strictEqual(ee[0].source, 'VPC Flow Logs');
  assert.strictEqual(ee[1].source, 'VPC Flow Logs');
  assert.strictEqual(ee[0].json.dstport, 443);
  assert.strictEqual(ee[2].source, 'K8s Audit');
  ['s3rds', 'passrole', 'eks'].forEach(function (k) {
    var r = load(k);
    r.a.paths.forEach(function (p) {
      E.simulationEvents(p, r.g).forEach(function (x) {
        if (x.source === 'CloudTrail') assert.ok(/^(iam|s3|sts|rds-db|ec2)\.amazonaws\.com$/.test(x.json.eventSource), x.json.eventSource);
        assert.strictEqual(x.json.simulated, true);
      });
    });
  });
  var pr = load('passrole'), pe = E.simulationEvents(pr.a.paths[0], pr.g);
  var att = pe.filter(function (x) { return x.eventName === 'AttachRolePolicy'; });
  if (att.length) assert.strictEqual(att[0].json.eventSource, 'iam.amazonaws.com');
});

test('CIS AWS 5.2 only applies to admin ports', function () {
  function has52(r) { return E.mapCompliance(r.g, r.a, {}).some(function (c) { return c.control === '5.2'; }); }
  assert.strictEqual(has52(load('s3rds')), false, '443 ingress');
  assert.strictEqual(has52(load('eks')), false, 'eks 443 ingress');
  assert.strictEqual(has52(load('passrole')), true, 'port 22 bastion');
});

test('port all produces protocol -1 fixes, never port 0', function () {
  var r = load('s3rds', function (d) {
    d.securityGroups[0].ingress[0].port = 'all';
  });
  var e = r.g.edges.filter(function (x) { return x.kind === 'open-sg'; })[0];
  assert.strictEqual(e.port, 'all');
  var m = E.remediation(e, r.g);
  assert.ok(/--protocol all/.test(m.cli) && !/--port/.test(m.cli), m.cli);
  assert.ok(/ip_protocol\s+= "-1"/.test(m.terraform) && !/from_port/.test(m.terraform), m.terraform);
  var f = E.fixFor(e, r.g);
  assert.strictEqual(f.RevokeSecurityGroupIngress[0].IpProtocol, '-1');
  assert.strictEqual(f.AuthorizeSecurityGroupIngress[0].FromPort, undefined);
  var n = E.fixFor({ kind: 'network', port: 'all', from: e.from, to: e.to, sgId: 'sg-x' }, r.g);
  assert.strictEqual(n.AuthorizeSecurityGroupIngress[0].IpProtocol, '-1');
  var p22 = E.remediation({ kind: 'open-sg', port: 22, from: e.from, to: e.to, sgId: 'sg-x' }, r.g);
  assert.ok(/--protocol tcp --port 22/.test(p22.cli));
});

test('8 presets, scores unchanged, new presets have paths and sever to 0', function () {
  assert.deepStrictEqual(Object.keys(E.PRESETS), ['s3rds', 'passrole', 'hardened', 'azure', 'eks', 'cicd', 'confused', 'ransom']);
  assert.strictEqual(load('azure').a.score, 79);
  assert.strictEqual(load('eks').a.score, 73);
  var exp = { cicd: 83, confused: 73, ransom: 92 };
  ['cicd', 'confused', 'ransom'].forEach(function (k) {
    var r = load(k);
    assert.strictEqual(r.a.score, exp[k], k + ' score');
    assert.ok(r.a.paths.length >= 1, k + ' has a path');
    assert.ok(r.a.score > 0, k + ' score');
    assert.strictEqual(E.analyze(r.g, sevAll(r.a)).score, 0, k + ' severs to 0');
  });
});

test('every preset edge has MITRE tags, 3-format fixes and simulation events', function () {
  Object.keys(E.PRESETS).forEach(function (k) {
    var r = load(k);
    r.g.edges.forEach(function (e) {
      assert.ok(E.mitreFor(e, r.g).length >= 1, k + ' mitre ' + e.id);
      var m = E.remediation(e, r.g);
      assert.ok(m.json && m.terraform && m.cli, k + ' fix ' + e.id);
      assert.ok(!/^# (No Terraform|Review)/.test(m.terraform + m.cli), k + ' template ' + e.id);
      var ev = E.simulationEvents([e], r.g)[0];
      assert.ok(ev.eventName && ev.eventName !== 'Unknown' && ev.mitre && ev.cli, k + ' sim ' + e.id);
    });
  });
});

test('STORIES and CASE_STUDIES cover all presets with required fields and no em dash', function () {
  var keys = Object.keys(E.PRESETS);
  assert.deepStrictEqual(Object.keys(E.STORIES), keys);
  assert.deepStrictEqual(Object.keys(E.CASE_STUDIES), keys);
  keys.forEach(function (k) {
    var s = E.STORIES[k], c = E.CASE_STUDIES[k], g = load(k).g;
    ['analogy', 'consequence', 'oneClick', 'celebrate'].forEach(function (f) { assert.ok(typeof s[f] === 'string' && s[f].length > 20, k + ' story ' + f); });
    assert.ok(Array.isArray(s.steps) && s.steps.length >= 3, k + ' steps');
    if (s.oneClickEdge) assert.ok(g.edges.some(function (e) { return e.id === s.oneClickEdge; }), k + ' oneClickEdge exists');
    else assert.strictEqual(k, 'hardened');
    if (s.oneClickEdge) { var ch = E.analyze(g).choke.edges; var me = ch.filter(function (e) { return e.id === s.oneClickEdge; })[0]; assert.ok(me && me.count >= ch[0].count, k + ' oneClickEdge is a top choke edge'); }
    ['name', 'year', 'whatHappened', 'impact', 'lesson', 'fidelity'].forEach(function (f) { assert.ok(typeof c[f] === 'string' && c[f].length > 3, k + ' case ' + f); });
    assert.ok(Array.isArray(c.badges) && c.badges.length >= 2, k + ' badges');
    assert.ok(!/\u2014/.test(JSON.stringify([s, c])), k + ' em dash');
  });
  assert.ok(/Capital One/.test(E.CASE_STUDIES.passrole.name) && /\$270M/.test(E.CASE_STUDIES.passrole.impact));
  assert.ok(/potentially affected/.test(E.CASE_STUDIES.cicd.impact));
  var kinds = {};
  Object.keys(E.PRESETS).forEach(function (k) { load(k).g.edges.forEach(function (e) { kinds[e.kind] = 1; }); });
  Object.keys(kinds).forEach(function (kd) { assert.ok(E.EDGE_STORY[kd], 'edge story ' + kd); });
  assert.ok(E.NODE_STORY.internet && E.NODE_STORY.role);
});

var failed = 0;
tests.forEach(function (t) {
  try { t[1](); console.log('ok   ' + t[0]); }
  catch (err) { failed++; console.log('FAIL ' + t[0] + '\n  ' + (err && err.stack || err)); }
});
if (failed) { console.log(failed + ' test(s) failed'); process.exit(1); }
console.log('all ' + tests.length + ' tests passed');
