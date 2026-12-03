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

test('dense preset scores use the soft knee curve and hardened stays 0', function () {
  assert.strictEqual(load('s3rds').a.score, 82);
  assert.strictEqual(load('passrole').a.score, 86);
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
  assert.ok(!r.a.paths.some(function (p) { return p[p.length - 1].to === 'org-admin'; }), 'org-admin branch is closed');
  assert.strictEqual(r.a.paths.length, 2, 'metrics-pod branch to kms and stripe stays open');
});

test('iam:* grants attach-policy', function () {
  var r = load('eks', function (d) { d.iamPolicies[0].statements[0].Action = 'iam:*'; });
  assert.ok(r.g.edges.some(function (e) { return e.kind === 'attach-policy'; }));
  assert.ok(r.a.paths.length >= 1);
});

test('azure roleAssignments: unknown role grants nothing; bad principal is invalid', function () {
  var r = load('azure', function (d) { d.roleAssignments[0].role = 'Reader'; });
  assert.ok(!r.a.paths.some(function (p) { return p[p.length - 1].to === 'kv'; }), 'prod-kv-secrets is no longer reachable');
  assert.strictEqual(r.a.paths.length, 2);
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
  assert.strictEqual(load('s3rds').a.score, 82);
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
  r2.g.edges.forEach(function (e) { if (e.kind === 'public-blob') one[e.id] = true; });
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

test('12 presets, dense scores, new presets have paths and sever to 0', function () {
  assert.deepStrictEqual(Object.keys(E.PRESETS), ['s3rds', 'passrole', 'hardened', 'azure', 'eks', 'cicd', 'confused', 'ransom', 'ssrf', 'rollback', 'layer', 'snapshot']);
  assert.strictEqual(load('azure').a.score, 86);
  assert.strictEqual(load('eks').a.score, 82);
  var exp = { cicd: 85, confused: 84, ransom: 88, ssrf: 79, rollback: 87, layer: 86, snapshot: 83 };
  ['cicd', 'confused', 'ransom', 'ssrf', 'rollback', 'layer', 'snapshot'].forEach(function (k) {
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
  assert.ok(/Capital One/.test(E.CASE_STUDIES.ssrf.name) && /2019/.test(E.CASE_STUDIES.ssrf.year) && /IMDS/.test(E.STORIES.ssrf.oneClick));
  var kinds = {};
  Object.keys(E.PRESETS).forEach(function (k) { load(k).g.edges.forEach(function (e) { kinds[e.kind] = 1; }); });
  Object.keys(kinds).forEach(function (kd) { assert.ok(E.EDGE_STORY[kd], 'edge story ' + kd); });
  assert.ok(E.NODE_STORY.internet && E.NODE_STORY.role);
});


test('every preset is a dense 10-13 node topology with zones, decoys and crown jewels', function () {
  Object.keys(E.PRESETS).forEach(function (k) {
    var r = load(k), n = r.g.nodes.length;
    assert.ok(n >= 10 && n <= 13, k + ' has ' + n + ' nodes');
    r.g.nodes.forEach(function (x) { assert.ok(E.ZONES[E.zoneOf(x)], k + ' zone ' + x.id); });
    var used = {}; r.g.nodes.forEach(function (x) { used[E.zoneOf(x)] = true; });
    assert.ok(Object.keys(used).length >= 4, k + ' spans 4+ zones');
    var decoys = E.decoyNodes(r.g);
    assert.ok(decoys.length >= 1, k + ' has a decoy');
    r.a.paths.forEach(function (p) {
      p.forEach(function (e) { assert.ok(decoys.indexOf(e.to) < 0 && decoys.indexOf(e.from) < 0, k + ' decoy on a path'); });
    });
    r.g.edges.forEach(function (e) { assert.ok(decoys.indexOf(e.to) < 0 || e.from !== 'internet', k + ' internet reaches a decoy'); });
    var crowns = r.g.nodes.filter(function (x) { return x.crownJewel; });
    assert.ok(crowns.length >= 2, k + ' crown jewels');
    assert.ok(E.PRESETS[k].breach && typeof E.PRESETS[k].breach.records === 'number' && typeof E.PRESETS[k].breach.costM === 'number', k + ' breach data');
    if (k !== 'hardened') assert.ok(r.a.paths.length >= 3, k + ' has parallel attack vectors');
  });
  assert.strictEqual(load('hardened').a.paths.length, 0);
  assert.strictEqual(E.PRESETS.hardened.breach.costM, 0);
  assert.strictEqual(E.PRESETS.passrole.breach.costM, 270);
  var names = {};
  Object.keys(E.PRESETS).forEach(function (k) { load(k).g.nodes.forEach(function (x) { names[x.label] = true; }); });
  ['waf-protected-api', 'isolated-audit-logs', 'kms-master-keys', 'stripe-billing-vault', 'prod-customers-db'].forEach(function (l) { assert.ok(names[l], l); });
});

test('validate rejects unknown zones and zones carry into the graph', function () {
  var d = JSON.parse(JSON.stringify(E.PRESETS.s3rds.data));
  d.nodes[0].zone = 'moon';
  assert.ok(/unknown zone/.test(E.validate(d)));
  assert.strictEqual(load('s3rds').g.byId.proddb.zone, 'crown');
  assert.strictEqual(E.zoneOf({ id: 'x', type: 'role' }), 'identity');
  assert.strictEqual(E.zoneOf({ id: 'x', type: 'rds', crownJewel: true }), 'crown');
  assert.strictEqual(E.zoneOf({ id: 'internet', type: 'internet' }), 'edge');
  assert.deepStrictEqual(E.ZONE_ORDER, ['edge', 'compute', 'identity', 'data', 'crown']);
  assert.strictEqual(E.ZONES.edge.subnet, 'DMZ / Public Subnet');
  assert.strictEqual(E.ZONES.crown.subnet, 'Restricted Data Vault');
});

test('downstreamCount and exploitDifficulty', function () {
  var r = load('s3rds');
  assert.strictEqual(E.downstreamCount(r.g, 'proddb', {}), 0);
  assert.ok(E.downstreamCount(r.g, 'internet', {}) >= 6);
  assert.strictEqual(E.downstreamCount(r.g, 'app-role', {}), 1);
  var all = sevAll(r.a);
  assert.strictEqual(E.downstreamCount(r.g, 'internet', all), 0);
  assert.strictEqual(E.exploitDifficulty(r.g, 'internet', {}), 'N/A');
  assert.strictEqual(E.exploitDifficulty(r.g, 'waf-api', {}), 'Hardened');
  assert.strictEqual(E.exploitDifficulty(r.g, 'backups', {}), 'Easy');
  assert.strictEqual(E.exploitDifficulty(r.g, 'web', {}), 'Moderate');
  assert.strictEqual(E.exploitDifficulty(r.g, 'proddb', all), 'Hardened');
  var p = load('passrole');
  assert.strictEqual(E.exploitDifficulty(p.g, 'bastion', {}), 'Trivial');
  var ins = E.nodeInspector(r.g, 'proddb', {});
  assert.strictEqual(ins.zone, 'Crown Jewels');
  assert.strictEqual(ins.subnet, 'Restricted Data Vault');
  assert.strictEqual(ins.type, 'RDS');
  assert.ok(ins.icon && ins.crownJewel === true && ins.downstream === 0 && ins.difficulty);
  assert.strictEqual(E.nodeInspector(r.g, 'nope', {}), null);
});

test('layout places nodes in zone lanes without overlap and fitView frames them', function () {
  Object.keys(E.PRESETS).forEach(function (k) {
    var r = load(k), W = 1000, H = 560;
    var pos = E.layout(r.g, W, H), lanes = E.zoneLanes(r.g, W, H);
    assert.ok(lanes.length >= 4 && lanes.length <= 5, k + ' lanes');
    r.g.nodes.forEach(function (n) {
      var p = pos[n.id], lane = lanes.filter(function (l) { return l.zone === E.zoneOf(n); })[0];
      assert.ok(p && lane, k + ' ' + n.id);
      assert.ok(p.x - 68 >= lane.x && p.x + 68 <= lane.x + lane.w, k + ' ' + n.id + ' inside lane x');
      assert.ok(p.y - 22 >= lane.y && p.y + 22 <= lane.y + lane.h, k + ' ' + n.id + ' inside lane y');
    });
    var ids = Object.keys(pos);
    for (var i = 0; i < ids.length; i++) for (var j = i + 1; j < ids.length; j++) {
      var a = pos[ids[i]], b = pos[ids[j]];
      assert.ok(Math.abs(a.x - b.x) >= 136 || Math.abs(a.y - b.y) >= 44, k + ' overlap ' + ids[i] + ' ' + ids[j]);
    }
    var v = E.fitView(E.graphBounds(pos, lanes), W, H);
    assert.ok(v.k > 0.9 && v.k <= 1, k + ' fits at full size ' + v.k);
  });
  var big = E.fitView({ minX: 0, minY: 0, maxX: 2000, maxY: 1000 }, 1000, 500, 0);
  assert.strictEqual(big.k, 0.5);
  assert.strictEqual(big.x, 0);
  assert.strictEqual(big.y, 0);
  var small = E.fitView({ minX: 100, minY: 100, maxX: 200, maxY: 200 }, 1000, 500, 0);
  assert.strictEqual(small.k, 1);
  assert.strictEqual(small.x, 350);
  assert.strictEqual(small.y, 100);
  assert.ok(E.fitView({ minX: 0, minY: 0, maxX: 100000, maxY: 100000 }, 1000, 500, 0).k >= 0.3);
});

test('kms crown jewels produce iam-data edges with kms remediation', function () {
  var r = load('eks');
  var e = r.g.edges.filter(function (x) { return x.label === 'kms:Decrypt'; })[0];
  assert.ok(e && e.kind === 'iam-data' && e.to === 'kms');
  assert.ok(/kms:Decrypt/.test(E.remediation(e, r.g).json));
  assert.ok(/aws kms decrypt/.test(E.simulationEvents([e], r.g)[0].cli));
  assert.strictEqual(E.describePath([e], r.g).blastRadius.dataClass, 'Encryption keys');
});

test('buildPhasePlan returns 4 contiguous phases with hops, blocked decoy edges and crowns', function () {
  var r = load('s3rds');
  var paths = r.a.paths;
  var plan = E.buildPhasePlan(paths, r.g, {});
  assert.deepStrictEqual(plan.map(function (p) { return p.id; }), ['recon', 'foothold', 'lateral', 'exfil']);
  assert.ok(/^Phase 1: Recon & Perimeter Sweep$/.test(plan[0].label));
  for (var i = 1; i < 4; i++) assert.strictEqual(plan[i].startMs, plan[i - 1].endMs);
  assert.strictEqual(plan[1].hops.length, paths.length);
  var total = 0; paths.forEach(function (p) { total += p.length - 1; });
  assert.strictEqual(plan[2].hops.length, total);
  assert.ok(plan[3].crowns.length >= 1);
  assert.ok(plan[0].probes.length >= 1);
  var ph = E.phaseAt(plan, plan[2].startMs + 1);
  assert.strictEqual(ph.index, 2);
  assert.strictEqual(E.phaseAt(plan, plan[3].endMs + 5).done, true);
  assert.strictEqual(E.phaseAt(plan, 0).index, 0);
  var empty = E.buildPhasePlan([], r.g, {});
  assert.strictEqual(empty.length, 4);
});

test('damageAt scales records and cost with progress and clamps', function () {
  var b = E.PRESETS.passrole.breach;
  assert.deepStrictEqual(E.damageAt(b, 0), { records: 0, costM: 0, progress: 0 });
  var half = E.damageAt(b, 0.5);
  assert.strictEqual(half.records, 53000000);
  assert.strictEqual(half.costM, 135);
  var full = E.damageAt(b, 7);
  assert.strictEqual(full.records, b.records);
  assert.strictEqual(full.costM, b.costM);
  assert.strictEqual(E.damageAt(null, 1).records, 0);
  assert.strictEqual(E.damageAt(b, -1).records, 0);
});

test('defendTimeline and defendOutcome decide contained vs breached', function () {
  var r = load('s3rds'), p = r.a.paths[0];
  var tl = E.defendTimeline(p, 2500);
  assert.strictEqual(tl.length, p.length);
  assert.strictEqual(tl[0].startMs, 0);
  assert.strictEqual(tl[tl.length - 1].endMs, 2500 * p.length);
  assert.strictEqual(tl[1].startMs, tl[0].endMs);
  assert.strictEqual(E.defendOutcome({ paths: [{ blocked: false, reached: false }], elapsedMs: 100 }).status, 'running');
  var ok = E.defendOutcome({ paths: [{ blocked: true }, { blocked: true }], elapsedMs: 4200 });
  assert.strictEqual(ok.status, 'contained');
  assert.strictEqual(ok.responseMs, 4200);
  assert.strictEqual(ok.banner, '\uD83D\uDEE1\uFE0F BREACH CONTAINED! Crown Jewels Saved');
  var bad = E.defendOutcome({ paths: [{ blocked: true }, { reached: true }], elapsedMs: 9000 });
  assert.strictEqual(bad.status, 'breached');
  assert.strictEqual(bad.responseMs, null);
  assert.strictEqual(bad.banner, '\uD83D\uDC80 CROWN JEWEL COMPROMISED!');
  assert.strictEqual(E.defendOutcome({ paths: [] }).status, 'running');
});

test('sfxPlan maps events to tone parameters and ignores unknown events', function () {
  ['recon', 'zap', 'shield', 'chime'].forEach(function (ev) {
    var plan = E.sfxPlan(ev);
    assert.ok(plan.length >= 1, ev);
    plan.forEach(function (t) { assert.ok(t.freq > 0 && t.dur > 0 && t.gain > 0 && t.gain < 0.2 && t.delay >= 0 && typeof t.type === 'string'); });
  });
  assert.deepStrictEqual(E.sfxPlan('nope'), []);
});

var failed = 0;
test('reaction window is 5 effective seconds: 5 s of wall time at 1x, 2.5 s at 2x, and falls back to 1x', function () {
  assert.strictEqual(E.reactionWindowSec, 5);
  assert.strictEqual(E.REACTION_FULL_MS, 5000);
  assert.strictEqual(E.reactionWallMs(1), 5000);
  assert.strictEqual(E.reactionWallMs(2), 2500);
  assert.strictEqual(E.reactionWallMs(0), 5000);
  assert.strictEqual(E.reactionWallMs(undefined), 5000);
});

test('reactionShare is a smooth non-linear curve: low for early clicks, high near 5 s, monotonic and bounded', function () {
  var prev = -1;
  for (var i = 0; i <= 50; i++) { var v = E.reactionShare(i * 100, 5000); assert.ok(v >= prev && v >= 0 && v <= 1); prev = v; }
  assert.strictEqual(E.reactionShare(-5, 5000), 0);
  assert.strictEqual(E.reactionShare(9999, 5000), 1);
  assert.strictEqual(E.reactionShare(2500, 5000), 0.5);
  assert.ok(E.reactionShare(500, 5000) < 0.03, 'a 0.5 s click stays very low');
  assert.ok(E.reactionShare(1500, 5000) < 0.22, 'a 1.5 s click stays low (linear would be 0.3)');
  assert.ok(E.reactionShare(4000, 5000) > 0.85, 'a 4 s click is much higher (linear would be 0.8)');
  assert.ok(E.reactionShare(4500, 5000) > 0.95);
  assert.ok(E.reactionShare(4000, 5000) > 4 * E.reactionShare(1000, 5000));
  var b = { records: 106000000, costM: 270 }, half = E.damageAt(b, E.reactionShare(2500, 5000));
  assert.strictEqual(half.records, 53000000);
  assert.strictEqual(half.costM, 135);
  assert.strictEqual(E.damageAt(null, E.reactionShare(2500, 5000)).records, 0);
});

test('reactiveDefense: earlier clicks expose less, a click at 5 s or later is the full attack', function () {
  var early = E.reactiveDefense(0, 5000), mid = E.reactiveDefense(2000, 5000), late = E.reactiveDefense(4800, 5000), atLimit = E.reactiveDefense(5000, 5000), after = E.reactiveDefense(9000, 5000);
  assert.ok(early.share > 0 && early.share < mid.share && mid.share < 1, JSON.stringify([early, mid]));
  assert.strictEqual(early.share, E.reactionShare(E.CONTAIN_MS, 5000));
  assert.strictEqual(mid.endMs, 2000 + E.CONTAIN_MS);
  assert.ok(late.full && late.share === 1, 'containment time pushes a late click to full');
  assert.ok(atLimit.full && after.full && after.share === 1);
  assert.ok(!early.full && !mid.full);
  assert.strictEqual(E.reactiveDefense(2500, 5000, 0).share, 0.5, 'zero containment time is exactly the curve value');
  assert.ok(E.reactiveDefense(1000, 3000, 0).share > E.reactiveDefense(1000, 5000, 0).share, 'a faster attack makes the same click later');
});

test('every scenario has an attack type with maxRecords and maxCost, and early clicks expose far less than late ones', function () {
  var types = {};
  Object.keys(E.PRESETS).forEach(function (k) {
    var p = E.attackProfile(k);
    assert.ok(E.ATTACK_TYPES[p.type], k + ' has a known attack type');
    assert.ok(p.label && p.vector, k);
    assert.strictEqual(p.maxRecords, E.PRESETS[k].breach.records, k);
    assert.strictEqual(p.maxCost, E.PRESETS[k].breach.costM, k);
    assert.ok(/^(case-study|modeled)$/.test(p.recordsSource) && /^(case-study|modeled)$/.test(p.costSource), k);
    types[p.type] = true;
    var br = { records: p.maxRecords, costM: p.maxCost };
    var early = E.damageAt(br, E.reactiveDefense(1000, 5000).share), late = E.damageAt(br, E.reactiveDefense(4000, 5000).share), full = E.damageAt(br, E.reactiveDefense(5000, 5000).share);
    assert.strictEqual(full.records, p.maxRecords, k);
    assert.strictEqual(full.costM, p.maxCost, k);
    if (k === 'hardened') { assert.strictEqual(p.type, 'none'); assert.strictEqual(late.records, 0); return; }
    assert.ok(early.records < late.records && late.records < full.records + 1, k + ' records');
    assert.ok(early.costM < late.costM && late.costM <= full.costM, k + ' cost');
    assert.ok(early.records < 0.25 * p.maxRecords && late.records > 0.7 * p.maxRecords, k + ' early low, late high');
  });
  ['public_leak', 'ssrf_imds', 'iam_escalation', 'ransomware', 'db_exfil'].forEach(function (t) { assert.ok(types[t], 'scenario for ' + t); });
  assert.strictEqual(E.attackProfile('ssrf').recordsSource, 'case-study');
  assert.strictEqual(E.attackProfile('ssrf').costSource, 'case-study');
  assert.strictEqual(E.attackProfile('snapshot').recordsSource, 'modeled');
  assert.strictEqual(E.attackProfile('snapshot').costSource, 'modeled');
});

test('interceptHop cuts a path at its second hop, or the only hop', function () {
  assert.strictEqual(E.interceptHop(1), 0);
  assert.strictEqual(E.interceptHop(2), 1);
  assert.strictEqual(E.interceptHop(6), 1);
  var path = load('s3rds').a.paths[0];
  assert.ok(E.interceptHop(path.length) < path.length - 1 || path.length === 1, 'never the crown jewel hop');
});

test('armed Defend Live strings are exported', function () {
  assert.ok(/ATTACK BLOCKED/.test(E.BANNER_BLOCKED) && !/COMPROMISED/.test(E.BANNER_BLOCKED));
  assert.strictEqual(E.BADGE_ARMED, 'DEFENSE ARMED \u2014 PRE-BREACH SHIELD ACTIVE');
  assert.ok(/armed/i.test(E.ARMED_PROMPT));
});

test('preset risk scores and Zero-Trust zero paths are unchanged by the defend modes', function () {
  assert.strictEqual(load('s3rds').a.score, 82);
  assert.strictEqual(load('passrole').a.score, 86);
  assert.strictEqual(load('hardened').a.paths.length, 0);
});

test('node toggles: secure on/off round trip restores the original data and path counts', function () {
  var cases = [['s3rds', 'backups', 'blockPublic'], ['s3rds', 'web', 'imdsv2'], ['s3rds', 'web', 'closeIngress'], ['passrole', 'dev-role', 'leastPrivilege'], ['azure', 'blob', 'blockPublic'], ['snapshot', 'snap-prod', 'closeIngress']];
  cases.forEach(function (c) {
    var d0 = JSON.parse(JSON.stringify(E.PRESETS[c[0]].data)), base = E.analyze(E.buildGraph(d0), {});
    var on = E.applyNodeToggle(d0, c[1], c[2], true);
    assert.ok(on.changed, c.join());
    var a1 = E.analyze(E.buildGraph(on.data), {});
    assert.ok(a1.paths.length < base.paths.length && a1.score < base.score, c.join() + ' paths ' + base.paths.length + '->' + a1.paths.length);
    assert.strictEqual(E.applyNodeToggle(on.data, c[1], c[2], true).changed, false, 'idempotent');
    var off = E.applyNodeToggle(on.data, c[1], c[2], false);
    assert.ok(off.changed);
    var a2 = E.analyze(E.buildGraph(off.data), {});
    assert.strictEqual(a2.paths.length, base.paths.length, c.join() + ' restored');
    assert.strictEqual(a2.score, base.score);
    assert.deepStrictEqual(JSON.parse(JSON.stringify(d0)), E.PRESETS[c[0]].data, 'input not mutated');
  });
});

test('node toggles: IMDSv2 removes the instance credential edge, encryption flips the metric, field names are the ones the engine reads', function () {
  var d = JSON.parse(JSON.stringify(E.PRESETS.ssrf.data));
  var web = d.nodes.filter(function (n) { return n.id === 'web'; })[0];
  assert.deepStrictEqual(E.nodeToggles(web, d).map(function (t) { return t.key + ':' + t.on; }), ['imdsv2:false', 'closeIngress:false']);
  var r = E.applyNodeToggle(d, 'web', 'imdsv2', true).data;
  assert.strictEqual(r.nodes.filter(function (n) { return n.id === 'web'; })[0].metadataOptions.httpTokens, 'required');
  assert.ok(!E.buildGraph(r).edges.some(function (e) { return e.id === 'web>ec2-role:assume'; }));
  var enc = E.applyNodeToggle(d, 'pii', 'encryption', true).data;
  assert.strictEqual(enc.nodes.filter(function (n) { return n.id === 'pii'; })[0].encrypted, true);
  var g = E.buildGraph(enc);
  assert.strictEqual(E.attackSurface(enc, g, E.analyze(g, {}), {}).unencrypted, E.attackSurface(d, E.buildGraph(d), E.analyze(E.buildGraph(d), {}), {}).unencrypted - 1);
  var pub = E.applyNodeToggle(E.PRESETS.s3rds.data, 'backups', 'blockPublic', true).data;
  assert.strictEqual(pub.nodes.filter(function (n) { return n.id === 'backups'; })[0].publicRead, false);
  var az = E.applyNodeToggle(E.PRESETS.azure.data, 'blob', 'blockPublic', true).data;
  assert.strictEqual(az.nodes.filter(function (n) { return n.id === 'blob'; })[0].publicAccess, 'None');
  assert.deepStrictEqual(E.nodeToggles({ id: 'x', type: 'kms' }, d), []);
  assert.strictEqual(E.applyNodeToggle(d, 'nope', 'imdsv2', true).changed, false);
});

test('IMDSv2 toggle is offered only for EC2 nodes with an attached role', function () {
  var d = JSON.parse(JSON.stringify(E.PRESETS.ssrf.data));
  var web = d.nodes.filter(function (n) { return n.id === 'web'; })[0];
  assert.ok(E.nodeToggles(web, d).some(function (t) { return t.key === 'imdsv2'; }));
  var bare = { id: 'x', type: 'ec2', identity: 'some-identity' };
  assert.ok(!E.nodeToggles(bare, d).some(function (t) { return t.key === 'imdsv2'; }));
});

test('countermeasures and advisories select matching exploitable edges only', function () {
  var q = load('passrole');
  var rev = E.countermeasureEdges(q.g, q.a, {}, 'revoke');
  assert.ok(rev.length && rev.every(function (e) { return E.COUNTERMEASURES.revoke.kinds.indexOf(e.kind) >= 0 && q.a.hot[e.id]; }));
  var sev = {}; rev.forEach(function (e) { sev[e.id] = true; });
  assert.strictEqual(E.countermeasureEdges(q.g, q.a, sev, 'revoke').length, 0);
  assert.ok(E.countermeasureEdges(q.g, q.a, {}, 'isolate', 'bastion').every(function (e) { return e.from === 'bastion' || e.to === 'bastion'; }));
  var s = load('s3rds'), adv = E.advisoryTargets(s.g, s.a, 'storage');
  assert.ok(adv.count > 0 && adv.nodes.backups && !adv.nodes.internet);
  assert.strictEqual(E.advisoryTargets(load('hardened').g, load('hardened').a, 'storage').count, 0);
  Object.keys(E.ADVISORIES).forEach(function (k) { assert.ok(E.PRESETS[E.ADVISORIES[k].preset], k); assert.ok(E.advisoryTargets(load(E.ADVISORIES[k].preset).g, load(E.ADVISORIES[k].preset).a, k).count > 0, k + ' matches its preset'); });
});

test('toggle feature leaves all 12 preset scores unchanged', function () {
  var expect = { s3rds: 82, passrole: 86, hardened: 0, azure: 86, eks: 82, cicd: 85, confused: 84, ransom: 88, ssrf: 79, rollback: 87, layer: 86, snapshot: 83 };
  Object.keys(expect).forEach(function (k) { assert.strictEqual(load(k).a.score, expect[k], k); });
});

test('12 scenarios: Zero-Trust keeps 0 open paths and the 4 new scenarios cover SSRF, policy rollback, layer poisoning and RDS snapshots', function () {
  assert.strictEqual(Object.keys(E.PRESETS).length, 12);
  assert.strictEqual(load('hardened').a.paths.length, 0);
  assert.strictEqual(load('hardened').a.score, 0);
  var rb = load('rollback');
  assert.ok(rb.g.edges.some(function (e) { return e.kind === 'attach-policy' && e.label === 'iam:SetDefaultPolicyVersion'; }));
  assert.ok(load('ssrf').g.edges.some(function (e) { return e.kind === 'assume' && e.from === 'web'; }));
  assert.ok(load('layer').a.paths.length >= 6);
  assert.ok(load('snapshot').g.byId['snap-prod'].encrypted === false);
});

test('chaos injector adds and removes exactly what it injected, and never touches decoys', function () {
  Object.keys(E.PRESETS).forEach(function (k) {
    E.CHAOS_KEYS.forEach(function (key) {
      var d0 = JSON.parse(JSON.stringify(E.PRESETS[k].data));
      var on = E.applyChaos(d0, key, true);
      if (on.changed) {
        assert.strictEqual(E.chaosActive(on.data)[key], true, k + ' ' + key + ' active');
        assert.strictEqual(E.validate(on.data), null, k + ' ' + key + ' still valid');
        var g = E.buildGraph(on.data);
        g.edges.forEach(function (e) { assert.ok(E.decoyNodes(g).indexOf(e.to) < 0 || e.from !== 'internet', k + ' ' + key + ' decoy exposed'); });
        var off = E.applyChaos(on.data, key, false);
        assert.deepStrictEqual(off.data, d0, k + ' ' + key + ' round trip');
      }
    });
  });
  var h = JSON.parse(JSON.stringify(E.PRESETS.hardened.data));
  var base = load('hardened').a.score;
  ['storage', 'perimeter', 'admin', 'leak'].forEach(function (k) {
    var r = E.applyChaos(h, k, true);
    assert.ok(r.changed, 'hardened ' + k);
  });
  var all = h;
  ['storage', 'perimeter', 'admin', 'leak'].forEach(function (k) { all = E.applyChaos(all, k, true).data; });
  var ga = E.buildGraph(all), aa = E.analyze(ga);
  assert.ok(aa.score > base && aa.paths.length > 0, 'chaos opens paths in the hardened design');
  assert.strictEqual(E.validate(all), null);
});

test('attack surface metrics, D3FEND statuses and detection rules react to the topology', function () {
  var r = load('snapshot'), m = E.attackSurface(E.PRESETS.snapshot.data, r.g, r.a, {});
  assert.strictEqual(m.ports, 2);
  assert.strictEqual(m.unencrypted, 2);
  assert.ok(m.blastPct > 0 && m.blastPct <= 100);
  var sev = sevAll(r.a);
  var m2 = E.attackSurface(E.PRESETS.snapshot.data, r.g, E.analyze(r.g, sev), sev);
  assert.strictEqual(m2.ports, 0);
  assert.strictEqual(m2.blastPct, 0);
  var rb = load('rollback');
  assert.ok(E.attackSurface(E.PRESETS.rollback.data, rb.g, rb.a, {}).overPrivileged >= 1);
  var before = E.d3fendStatus(r.g, r.a, {});
  assert.deepStrictEqual(before.map(function (c) { return c.id; }), ['D3-IAMH', 'D3-NSEG', 'D3-SENC']);
  assert.ok(before.every(function (c) { return c.status === 'PENDING'; }));
  var after = E.d3fendStatus(r.g, r.a, sev);
  assert.ok(after.every(function (c) { return c.status === 'ACTIVE'; }));
  var partial = {}; partial['internet>snap-prod:open-sg'] = true; partial['internet>snap-analytics:open-sg'] = true;
  var mid = E.d3fendStatus(r.g, r.a, partial);
  assert.strictEqual(mid[1].status, 'ACTIVE');
  assert.strictEqual(mid[0].status, 'PENDING');
  var want = { s3rds: 'T1078.004', ssrf: 'T1552.005', rollback: 'T1098.003', layer: 'T1195.002', snapshot: 'T1537' };
  Object.keys(want).forEach(function (k) {
    var q = load(k), d = E.detectionFor(k, q.g, q.a);
    assert.strictEqual(d.technique.id, want[k], k);
    assert.ok(/MITRE ATT&CK/.test(d.query) && /filter/.test(d.query) && !/\u2014/.test(d.query), k + ' query');
  });
  Object.keys(E.PRESETS).forEach(function (k) {
    var q = load(k), d = E.detectionFor(k, q.g, q.a);
    if (k === 'hardened') assert.strictEqual(d.technique, null); else assert.ok(d.technique && d.query.length > 40, k);
  });
});

test('untoggling closed ingress or least privilege reverts only what the inspector applied and never injects stand-in rules', function () {
  var d0 = JSON.parse(JSON.stringify(E.PRESETS.s3rds.data));
  /* Nothing applied: a secure node cannot be toggled off. */
  var sec = E.applyNodeToggle(d0, 'web', 'closeIngress', true).data;
  var hand = JSON.parse(JSON.stringify(sec));
  delete hand.securityGroups.filter(function (g) { return g.closedIngress; })[0].closedIngress;
  assert.strictEqual(E.applyNodeToggle(hand, 'web', 'closeIngress', false).changed, false, 'no stash, no-op');
  var hard = JSON.parse(JSON.stringify(E.PRESETS.hardened.data));
  hard.nodes.filter(function (n) { return n.sg; }).forEach(function (n) {
    var r = E.applyNodeToggle(hard, n.id, 'closeIngress', false);
    assert.strictEqual(r.changed, false, 'hardened ' + n.id);
  });
  var role = d0.nodes.filter(function (n) { return n.type === 'role'; })[0].id;
  var lp = E.applyNodeToggle(d0, 'dev-role', 'leastPrivilege', true).data;
  var lpHand = JSON.parse(JSON.stringify(lp));
  lpHand.iamPolicies.forEach(function (p) { delete p.removedStatements; });
  var r2 = E.applyNodeToggle(lpHand, 'dev-role', 'leastPrivilege', false);
  assert.strictEqual(r2.changed, false);
  assert.ok(!/QuickWildcardAdmin/.test(JSON.stringify(r2.data)));
  /* Hand edit adds an unrelated rule: untoggle restores only the stashed one. */
  var pd = JSON.parse(JSON.stringify(E.PRESETS.passrole.data)), on = E.applyNodeToggle(pd, 'dev-role', 'leastPrivilege', true).data;
  on.iamPolicies.filter(function (p) { return p.role === 'dev-role'; })[0].statements.push({ Sid: 'Mine', Effect: 'Allow', Action: 's3:GetObject', Resource: '*' });
  var back = E.applyNodeToggle(on, 'dev-role', 'leastPrivilege', false).data;
  assert.ok(/Mine/.test(JSON.stringify(back)) && !/QuickWildcardAdmin/.test(JSON.stringify(back)));
  assert.ok(role);
});

test('IMDSv2 toggle stays on EC2 nodes with a role and no preset enforces it, so baselines are unchanged', function () {
  Object.keys(E.PRESETS).forEach(function (k) {
    E.PRESETS[k].data.nodes.forEach(function (n) { assert.ok(!n.metadataOptions || n.type === 'ec2', k + ' ' + n.id); });
  });
  assert.strictEqual(load('ssrf').a.score, 79);
  assert.strictEqual(load('s3rds').a.score, 82);
});

tests.forEach(function (t) {
  try { t[1](); console.log('ok   ' + t[0]); }
  catch (err) { failed++; console.log('FAIL ' + t[0] + '\n  ' + (err && err.stack || err)); }
});
if (failed) { console.log(failed + ' test(s) failed'); process.exit(1); }
console.log('all ' + tests.length + ' tests passed');