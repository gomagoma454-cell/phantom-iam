/* BlastRadius - Haunted Cloud Attack Path Analyzer. Vanilla JS, no dependencies. */
(function (root) {
  'use strict';

  var TYPE_LABEL = { internet: 'Internet Entry', s3: 'S3 Bucket', ec2: 'EC2', lambda: 'Lambda', role: 'IAM Role', rds: 'RDS', alb: 'Load Balancer' };

  /* ---------- presets ---------- */
  var PRESETS = {
    s3rds: {
      title: 'Exposed S3 to RDS Crown Jewels',
      data: {
        name: 'Exposed S3 to RDS Crown Jewels',
        nodes: [
          { id: 'backups', type: 's3', label: 'acme-backups', arn: 'arn:aws:s3:::acme-backups', publicRead: true, contains: ['app-role'] },
          { id: 'web', type: 'ec2', label: 'web-server', sg: 'sg-web', role: 'app-role' },
          { id: 'app-role', type: 'role', label: 'app-role', arn: 'arn:aws:iam::111122223333:role/app-role' },
          { id: 'proddb', type: 'rds', label: 'prod-customers-db', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*', sg: 'sg-db', crownJewel: true }
        ],
        securityGroups: [
          { id: 'sg-web', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-web' }] }
        ],
        iamPolicies: [
          { role: 'app-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*' },
            { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::acme-backups/*' }
          ] }
        ],
        links: [{ from: 'web', to: 'proddb', port: 5432 }]
      }
    },
    passrole: {
      title: 'EC2 IAM PassRole Privilege Escalation',
      data: {
        name: 'EC2 IAM PassRole Privilege Escalation',
        nodes: [
          { id: 'bastion', type: 'ec2', label: 'dev-bastion', sg: 'sg-bastion', role: 'dev-role' },
          { id: 'dev-role', type: 'role', label: 'dev-role', arn: 'arn:aws:iam::111122223333:role/dev-role' },
          { id: 'admin-role', type: 'role', label: 'admin-role', privileged: true, arn: 'arn:aws:iam::111122223333:role/admin-role' },
          { id: 'proddb', type: 'rds', label: 'prod-ledger-db', arn: 'arn:aws:rds:us-east-1:111122223333:db:prod-ledger', sg: 'sg-db', crownJewel: true }
        ],
        securityGroups: [
          { id: 'sg-bastion', ingress: [{ port: 22, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, cidr: '10.0.0.0/16' }] }
        ],
        iamPolicies: [
          { role: 'dev-role', statements: [
            { Effect: 'Allow', Action: ['iam:PassRole', 'ec2:RunInstances'], Resource: '*' }
          ] },
          { role: 'admin-role', statements: [
            { Effect: 'Allow', Action: '*', Resource: '*' }
          ] }
        ],
        links: []
      }
    },
    hardened: {
      title: 'Hardened Zero-Trust VPC',
      data: {
        name: 'Hardened Zero-Trust VPC',
        nodes: [
          { id: 'alb', type: 'alb', label: 'edge-alb (WAF)', sg: 'sg-alb' },
          { id: 'app', type: 'ec2', label: 'app-server', sg: 'sg-app', role: 'app-role' },
          { id: 'app-role', type: 'role', label: 'app-role', arn: 'arn:aws:iam::111122223333:role/app-role' },
          { id: 'admin-role', type: 'role', label: 'admin-role', privileged: true, arn: 'arn:aws:iam::111122223333:role/admin-role' },
          { id: 'logs', type: 's3', label: 'private-logs', arn: 'arn:aws:s3:::acme-logs', publicRead: false },
          { id: 'proddb', type: 'rds', label: 'prod-customers-db', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/app', sg: 'sg-db', crownJewel: true }
        ],
        securityGroups: [
          { id: 'sg-alb', ingress: [] },
          { id: 'sg-app', ingress: [{ port: 8080, source: 'sg-alb' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-app' }] }
        ],
        iamPolicies: [
          { role: 'app-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/app' },
            { Effect: 'Deny', Action: 'iam:PassRole', Resource: '*' }
          ] },
          { role: 'admin-role', statements: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }
        ],
        links: [{ from: 'alb', to: 'app', port: 8080 }, { from: 'app', to: 'proddb', port: 5432 }]
      }
    }
  };

  /* ---------- helpers ---------- */
  function arr(x) { return x === undefined || x === null ? [] : Array.isArray(x) ? x : [x]; }

  function globMatch(pattern, value) {
    var re = new RegExp('^' + String(pattern).replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
    return re.test(value);
  }

  function isPrivateCidr(c) { return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(c || ''); }
  function isOpenCidr(c) { return c === '0.0.0.0/0' || c === '::/0'; }

  function resourceMatches(res, node) {
    return arr(res).some(function (r) {
      return r === '*' || (node.arn && globMatch(r, node.arn)) || r === node.id;
    });
  }

  /* IAM evaluation: explicit Deny wins, otherwise needs an Allow. */
  function iamAllows(policies, roleId, action, node) {
    var allowed = false;
    for (var i = 0; i < policies.length; i++) {
      if (policies[i].role !== roleId) continue;
      var sts = arr(policies[i].statements);
      for (var j = 0; j < sts.length; j++) {
        var s = sts[j];
        var act = arr(s.Action).some(function (a) { return globMatch(a, action); });
        if (!act || !resourceMatches(s.Resource, node)) continue;
        if (s.Effect === 'Deny') return false;
        if (s.Effect === 'Allow') allowed = true;
      }
    }
    return allowed;
  }

  function wildcardUse(policies, roleId, action, node) {
    return policies.some(function (p) {
      return p.role === roleId && arr(p.statements).some(function (s) {
        return s.Effect === 'Allow' && arr(s.Action).some(function (a) { return globMatch(a, action); }) &&
          resourceMatches(s.Resource, node) && (arr(s.Resource).indexOf('*') >= 0 || arr(s.Action).some(function (a) { return a === '*' || /:\*$/.test(a); }));
      });
    });
  }

  /* ---------- validation ---------- */
  function validate(d) {
    if (!d || typeof d !== 'object' || Array.isArray(d)) return 'Top level must be a JSON object.';
    if (!Array.isArray(d.nodes) || !d.nodes.length) return '"nodes" must be a non-empty array.';
    var ids = {};
    for (var i = 0; i < d.nodes.length; i++) {
      var n = d.nodes[i];
      if (!n || typeof n.id !== 'string' || !n.id) return 'nodes[' + i + '] needs a string "id".';
      if (n.id === 'internet') return 'Node id "internet" is reserved.';
      if (ids[n.id]) return 'Duplicate node id "' + n.id + '".';
      ids[n.id] = true;
      if (!n.type) return 'nodes[' + i + '] needs a "type".';
    }
    var lists = ['securityGroups', 'iamPolicies', 'links'];
    for (var k = 0; k < lists.length; k++) {
      if (d[lists[k]] !== undefined && !Array.isArray(d[lists[k]])) return '"' + lists[k] + '" must be an array.';
    }
    var links = d.links || [];
    for (var l = 0; l < links.length; l++) {
      if (!ids[links[l].from] || !ids[links[l].to]) return 'links[' + l + '] references an unknown node.';
    }
    var pol = d.iamPolicies || [];
    for (var p = 0; p < pol.length; p++) {
      if (!ids[pol[p].role]) return 'iamPolicies[' + p + '] references unknown role "' + pol[p].role + '".';
    }
    return null;
  }

  /* ---------- graph derivation ---------- */
  function buildGraph(d) {
    var nodes = [{ id: 'internet', type: 'internet', label: 'Internet Entry' }].concat(d.nodes.map(function (n) {
      var c = {}; for (var k in n) c[k] = n[k]; return c;
    }));
    var byId = {}; nodes.forEach(function (n) { byId[n.id] = n; });
    var sgs = {}; arr(d.securityGroups).forEach(function (g) { sgs[g.id] = g; });
    var pol = arr(d.iamPolicies);
    var edges = [], seen = {};

    function add(from, to, kind, label, weight, extra) {
      var id = from + '>' + to + ':' + kind;
      if (seen[id]) return;
      seen[id] = true;
      var e = { id: id, from: from, to: to, kind: kind, label: label, weight: weight };
      if (extra) for (var k in extra) e[k] = extra[k];
      edges.push(e);
    }

    nodes.forEach(function (n) {
      // Internet exposure
      if (n.type === 's3' && n.publicRead) add('internet', n.id, 'public-s3', 'public read', 16);
      var g = n.sg && sgs[n.sg];
      if (g) arr(g.ingress).forEach(function (r) {
        if (isOpenCidr(r.cidr)) {
          var admin = [22, 3389].indexOf(Number(r.port)) >= 0 || r.port === 'all' || r.port === '-1';
          var dbp = [3306, 5432, 1433, 1521].indexOf(Number(r.port)) >= 0;
          add('internet', n.id, 'open-sg', 'tcp/' + r.port + ' 0.0.0.0/0', admin || dbp ? 20 : 12, { sgId: g.id, port: r.port });
        }
      });
      // Workload -> role credentials
      if (n.role && byId[n.role]) add(n.id, n.role, 'assume', 'instance creds', 10);
      // Credentials stored in objects
      arr(n.contains).forEach(function (r) { if (byId[r]) add(n.id, r, 'leaked-creds', 'creds in objects', 16); });
    });

    // IAM derived edges
    nodes.filter(function (n) { return n.type === 'role'; }).forEach(function (r) {
      nodes.forEach(function (t) {
        if (t.id === r.id || t.id === 'internet') return;
        if (t.type === 'role' && t.privileged && iamAllows(pol, r.id, 'iam:PassRole', t)) {
          var wild = wildcardUse(pol, r.id, 'iam:PassRole', t);
          add(r.id, t.id, 'passrole', wild ? 'iam:PassRole on *' : 'iam:PassRole', wild ? 24 : 18);
        } else if (t.type === 'role' && iamAllows(pol, r.id, 'sts:AssumeRole', t)) {
          add(r.id, t.id, 'assume-role', 'sts:AssumeRole', 14);
        } else if (t.type === 'rds' && (iamAllows(pol, r.id, 'rds-db:connect', t) || iamAllows(pol, r.id, 'rds:*', t))) {
          add(r.id, t.id, 'iam-data', wildcardUse(pol, r.id, 'rds-db:connect', t) ? 'rds-db:connect (wildcard)' : 'rds-db:connect', wildcardUse(pol, r.id, 'rds-db:connect', t) ? 22 : 16);
        } else if (t.type === 's3' && iamAllows(pol, r.id, 's3:GetObject', t)) {
          add(r.id, t.id, 'iam-data', 's3:GetObject', 14);
        }
      });
    });

    // Network links, gated by target security group
    arr(d.links).forEach(function (l) {
      var from = byId[l.from], to = byId[l.to];
      var g = to.sg && sgs[to.sg];
      if (!g) return;
      var ok = arr(g.ingress).some(function (r) {
        if (l.port !== undefined && r.port !== undefined && String(r.port) !== String(l.port) && r.port !== 'all') return false;
        return isOpenCidr(r.cidr) || (r.source && from.sg === r.source) || (isPrivateCidr(r.cidr));
      });
      if (!ok) return;
      var broad = arr(g.ingress).some(function (r) { return !r.source && (isPrivateCidr(r.cidr) || isOpenCidr(r.cidr)); });
      add(l.from, l.to, 'network', 'tcp/' + (l.port === undefined ? '*' : l.port) + (broad ? ' (broad CIDR)' : ''), broad ? 16 : 12, { sgId: g.id, port: l.port, broad: broad });
    });

    return { nodes: nodes, edges: edges, byId: byId };
  }

  /* ---------- analysis ---------- */
  function findPaths(graph, severed) {
    var out = [];
    var crowns = graph.nodes.filter(function (n) { return n.crownJewel; }).map(function (n) { return n.id; });
    var adj = {};
    graph.edges.forEach(function (e) { if (!severed[e.id]) (adj[e.from] = adj[e.from] || []).push(e); });
    function dfs(cur, path, visited) {
      if (out.length > 200) return;
      if (crowns.indexOf(cur) >= 0 && path.length) { out.push(path.slice()); return; }
      (adj[cur] || []).forEach(function (e) {
        if (visited[e.to]) return;
        visited[e.to] = true; path.push(e);
        dfs(e.to, path, visited);
        path.pop(); visited[e.to] = false;
      });
    }
    dfs('internet', [], { internet: true });
    return out;
  }

  function analyze(graph, severed) {
    severed = severed || {};
    var paths = findPaths(graph, severed);
    var hot = {}, reached = {};
    paths.forEach(function (p) {
      p.forEach(function (e) { hot[e.id] = true; });
      reached[p[p.length - 1].to] = true;
    });
    var score = 0;
    graph.edges.forEach(function (e) { if (hot[e.id]) score += e.weight; });
    score += 15 * Object.keys(reached).length;
    score = Math.min(100, score);
    // exploitable edges before any severing, used to know which edges are "vulnerable"
    var base = findPaths(graph, {});
    var vuln = {};
    base.forEach(function (p) { p.forEach(function (e) { vuln[e.id] = true; }); });
    return { paths: paths, hot: hot, vuln: vuln, score: score };
  }

  /* ---------- hardened fixes ---------- */
  function fixFor(edge, graph) {
    var to = graph.byId[edge.to], from = graph.byId[edge.from];
    switch (edge.kind) {
      case 'open-sg':
        return { Description: 'Remove public ingress; admit only the load balancer SG', SecurityGroup: edge.sgId,
          RevokeSecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: Number(edge.port), ToPort: Number(edge.port), CidrIp: '0.0.0.0/0' }],
          AuthorizeSecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: Number(edge.port), ToPort: Number(edge.port), UserIdGroupPairs: [{ GroupId: 'sg-load-balancer' }] }],
          Note: 'Use SSM Session Manager instead of SSH/RDP.' };
      case 'public-s3':
        return { Description: 'Block all public access on ' + to.label, Bucket: to.label,
          PublicAccessBlockConfiguration: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true },
          BucketPolicyAddStatement: { Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: ['arn:aws:s3:::' + to.label, 'arn:aws:s3:::' + to.label + '/*'], Condition: { Bool: { 'aws:SecureTransport': 'false' } } } };
      case 'leaked-creds':
        return { Description: 'Remove long-lived credentials from ' + from.label + ' and rotate them', Actions: ['Delete credential objects', 'Rotate keys for ' + to.label, 'Use Secrets Manager with short-lived STS tokens'],
          BucketPolicyAddStatement: { Effect: 'Deny', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::' + from.label + '/secrets/*', Condition: { StringNotEquals: { 'aws:PrincipalArn': 'arn:aws:iam::111122223333:role/secrets-admin' } } } };
      case 'assume':
        return { Description: 'Harden instance credential theft path for ' + from.label, MetadataOptions: { HttpTokens: 'required', HttpPutResponseHopLimit: 1 }, Note: 'Enforce IMDSv2 and scope the instance profile to least privilege.' };
      case 'passrole':
        return { Description: 'Scope iam:PassRole to one role and one service', Policy: { Version: '2012-10-17', Statement: [
          { Effect: 'Allow', Action: 'iam:PassRole', Resource: to.arn || 'arn:aws:iam::ACCOUNT:role/specific-role', Condition: { StringEquals: { 'iam:PassedToService': 'lambda.amazonaws.com' } } },
          { Effect: 'Deny', Action: 'iam:PassRole', Resource: to.arn || 'arn:aws:iam::ACCOUNT:role/admin-role' }] },
          PermissionsBoundary: 'arn:aws:iam::ACCOUNT:policy/developer-boundary' };
      case 'assume-role':
        return { Description: 'Tighten the trust policy of ' + to.label, AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::ACCOUNT:role/specific-caller' }, Action: 'sts:AssumeRole', Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }] } };
      case 'iam-data':
        return { Description: 'Least-privilege data access for ' + from.label, Policy: { Version: '2012-10-17', Statement: [
          to.type === 'rds'
            ? { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:REGION:ACCOUNT:dbuser:DB_RESOURCE_ID/readonly_app' }
            : { Effect: 'Allow', Action: 's3:GetObject', Resource: (to.arn || 'arn:aws:s3:::bucket') + '/app-prefix/*' }] } };
      case 'network':
        return { Description: 'Allow ' + to.label + ' only from the exact upstream SG', SecurityGroup: edge.sgId,
          RevokeSecurityGroupIngress: edge.broad ? [{ IpProtocol: 'tcp', Note: 'Remove CIDR based rules' }] : [],
          AuthorizeSecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: Number(edge.port) || 0, ToPort: Number(edge.port) || 0, UserIdGroupPairs: [{ GroupId: from.sg || 'sg-upstream' }] }],
          Note: 'Add a NACL deny and VPC endpoint policy to isolate the data tier.' };
    }
    return { Description: 'Review this edge' };
  }

  function nodeFix(node, graph, analysis) {
    var edges = graph.edges.filter(function (e) { return (e.from === node.id || e.to === node.id) && analysis.vuln[e.id]; });
    return { Description: 'Fixes for ' + node.label, Fixes: edges.map(function (e) { return { Edge: e.from + ' -> ' + e.to, Fix: fixFor(e, graph) }; }) };
  }

  /* ---------- layout ---------- */
  function layout(graph, W, H) {
    var level = { internet: 0 }, q = ['internet'];
    while (q.length) {
      var c = q.shift();
      graph.edges.forEach(function (e) { if (e.from === c && level[e.to] === undefined) { level[e.to] = level[c] + 1; q.push(e.to); } });
    }
    var max = 0; for (var k in level) max = Math.max(max, level[k]);
    graph.nodes.forEach(function (n) { if (level[n.id] === undefined) level[n.id] = max + 1; });
    max = 0; for (var k2 in level) max = Math.max(max, level[k2]);
    var cols = {};
    graph.nodes.forEach(function (n) { (cols[level[n.id]] = cols[level[n.id]] || []).push(n); });
    var pos = {};
    for (var l = 0; l <= max; l++) {
      var list = cols[l] || [];
      list.forEach(function (n, i) {
        pos[n.id] = { x: max ? 80 + (W - 160) * l / max : W / 2, y: (H * (i + 1)) / (list.length + 1) };
      });
    }
    return pos;
  }

  var api = { PRESETS: PRESETS, validate: validate, buildGraph: buildGraph, analyze: analyze, findPaths: findPaths, fixFor: fixFor, nodeFix: nodeFix, layout: layout, TYPE_LABEL: TYPE_LABEL };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;

  /* ---------- UI ---------- */
  var $ = function (id) { return document.getElementById(id); };
  var NS = 'http://www.w3.org/2000/svg';
  var state = { graph: null, severed: {}, sel: null, analysis: null, presetKey: 's3rds' };

  function el(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  function loadText() {
    var d;
    try { d = JSON.parse($('json').value); } catch (err) { $('error').textContent = 'Invalid JSON: ' + err.message; return false; }
    var v = validate(d);
    if (v) { $('error').textContent = 'Schema error: ' + v; return false; }
    $('error').textContent = '';
    state.graph = buildGraph(d); state.severed = {}; state.sel = null;
    refresh();
    return true;
  }

  function loadPreset(key) {
    state.presetKey = key;
    $('json').value = JSON.stringify(PRESETS[key].data, null, 2);
    loadText();
  }

  function sevCol(score) { return score >= 70 ? '#ff2d55' : score >= 35 ? '#a855f7' : '#2bff9e'; }

  function refresh() {
    var g = state.graph;
    state.analysis = analyze(g, state.severed);
    var a = state.analysis;
    $('score').textContent = a.score;
    var arc = $('gauge-arc');
    arc.style.strokeDashoffset = 326.7 * (1 - a.score / 100);
    arc.style.stroke = arc.style.color = sevCol(a.score);
    var open = a.paths.length;
    var anyVuln = Object.keys(a.vuln).length > 0;
    $('verdict').textContent = open ? (a.score >= 70 ? 'CRITICAL: crown jewels exposed' : 'ELEVATED: attack path open') : anyVuln ? 'CONTAINED: all paths severed' : 'HARDENED: no attack path';
    $('verdict').style.color = sevCol(a.score);
    $('pathcount').textContent = open + ' open path' + (open === 1 ? '' : 's');
    var ol = $('paths'); ol.innerHTML = '';
    if (!open) { var li0 = document.createElement('li'); li0.className = 'none'; li0.textContent = 'No route from the Internet to a crown jewel.'; ol.appendChild(li0); }
    a.paths.slice(0, 20).forEach(function (p) {
      var li = document.createElement('li');
      li.textContent = ['Internet'].concat(p.map(function (e) { return g.byId[e.to].label; })).join(' > ');
      ol.appendChild(li);
    });
    draw();
    showSelection();
  }

  function draw() {
    var svg = $('graph'), g = state.graph, a = state.analysis;
    var W = 900, H = 560;
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.innerHTML = '';
    var pos = layout(g, W, H);
    g.edges.forEach(function (e) {
      var p1 = pos[e.from], p2 = pos[e.to];
      var mx = (p1.x + p2.x) / 2;
      var d = 'M' + p1.x + ',' + p1.y + ' C' + mx + ',' + p1.y + ' ' + mx + ',' + p2.y + ' ' + p2.x + ',' + p2.y;
      var sev = state.severed[e.id], hot = a.hot[e.id];
      var cls = 'edge ' + (sev ? 'severed' : hot ? 'haunted' : 'dim') + (state.sel && state.sel.type === 'edge' && state.sel.id === e.id ? ' sel' : '');
      var path = el('path', { d: d, 'class': cls }, svg);
      var hit = el('path', { d: d, 'class': 'hit' }, svg);
      hit.addEventListener('click', function () { select('edge', e.id); });
      path.addEventListener('click', function () { select('edge', e.id); });
      var t = el('text', { x: mx, y: (p1.y + p2.y) / 2 - 6, 'class': 'elabel' }, svg);
      t.textContent = e.label;
    });
    g.nodes.forEach(function (n) {
      var p = pos[n.id];
      var incident = g.edges.filter(function (e) { return (e.from === n.id || e.to === n.id) && a.vuln[e.id]; });
      var isVuln = incident.length > 0 && n.id !== 'internet';
      var allSev = isVuln && incident.every(function (e) { return state.severed[e.id]; });
      var cls = 'node' + (isVuln && !allSev ? ' vuln' : '') + (allSev ? ' safe' : '') + (n.crownJewel ? ' crown' : '') +
        (state.sel && state.sel.type === 'node' && state.sel.id === n.id ? ' sel' : '');
      var grp = el('g', { 'class': cls, transform: 'translate(' + p.x + ',' + p.y + ')' }, svg);
      el('rect', { x: -62, y: -22, width: 124, height: 44, rx: 8 }, grp);
      var t1 = el('text', { y: -3 }, grp); t1.textContent = (n.crownJewel ? '\u2605 ' : '') + n.label;
      var t2 = el('text', { y: 12, 'class': 't' }, grp); t2.textContent = TYPE_LABEL[n.type] || n.type;
      grp.addEventListener('click', function () { select('node', n.id); });
    });
  }

  function select(type, id) { state.sel = { type: type, id: id }; draw(); showSelection(); }

  function selectedEdges() {
    var s = state.sel, g = state.graph, a = state.analysis;
    if (!s) return [];
    if (s.type === 'edge') return g.edges.filter(function (e) { return e.id === s.id; });
    return g.edges.filter(function (e) { return (e.from === s.id || e.to === s.id) && a.vuln[e.id]; });
  }

  function showSelection() {
    var s = state.sel, g = state.graph, a = state.analysis, btn = $('sever');
    if (!s) { $('detail').textContent = 'Nothing selected.'; $('fix').textContent = 'Select a node or edge.'; btn.disabled = true; btn.textContent = 'Sever Attack Path'; return; }
    var edges = selectedEdges().filter(function (e) { return a.vuln[e.id]; });
    if (s.type === 'edge') {
      var e = g.edges.filter(function (x) { return x.id === s.id; })[0];
      $('detail').textContent = g.byId[e.from].label + ' -> ' + g.byId[e.to].label + '\nTechnique: ' + e.kind + ' (' + e.label + ')\nRisk weight: ' + e.weight + '\n' + (a.vuln[e.id] ? (state.severed[e.id] ? 'Status: SEVERED' : 'Status: exploitable') : 'Status: not on an attack path');
      $('fix').textContent = JSON.stringify(fixFor(e, g), null, 2);
    } else {
      var n = g.byId[s.id];
      $('detail').textContent = n.label + ' (' + (TYPE_LABEL[n.type] || n.type) + ')' + (n.crownJewel ? '\nCrown jewel' : '') + '\nExploitable edges: ' + edges.length;
      $('fix').textContent = edges.length ? JSON.stringify(nodeFix(n, g, a), null, 2) : 'No exploitable edges touch this node.';
    }
    btn.disabled = !edges.length;
    var allSev = edges.length && edges.every(function (x) { return state.severed[x.id]; });
    btn.textContent = allSev ? 'Restore Attack Path' : 'Sever Attack Path';
  }

  function toggleSever() {
    var edges = selectedEdges().filter(function (e) { return state.analysis.vuln[e.id]; });
    if (!edges.length) return;
    var allSev = edges.every(function (e) { return state.severed[e.id]; });
    edges.forEach(function (e) { if (allSev) delete state.severed[e.id]; else state.severed[e.id] = true; });
    refresh();
  }

  function setAll(on) {
    state.severed = {};
    if (on) Object.keys(state.analysis.vuln).forEach(function (id) { state.severed[id] = true; });
    refresh();
  }

  function init() {
    var sel = $('preset');
    Object.keys(PRESETS).forEach(function (k) {
      var o = document.createElement('option'); o.value = k; o.textContent = PRESETS[k].title; sel.appendChild(o);
    });
    sel.addEventListener('change', function () { loadPreset(sel.value); });
    $('analyze').addEventListener('click', loadText);
    $('reset').addEventListener('click', function () { loadPreset(sel.value); });
    $('format').addEventListener('click', function () {
      try { $('json').value = JSON.stringify(JSON.parse($('json').value), null, 2); $('error').textContent = ''; }
      catch (err) { $('error').textContent = 'Invalid JSON: ' + err.message; }
    });
    $('sever').addEventListener('click', toggleSever);
    $('severall').addEventListener('click', function () { setAll(true); });
    $('restore').addEventListener('click', function () { setAll(false); });
    $('copy').addEventListener('click', function () {
      if (navigator.clipboard) navigator.clipboard.writeText($('fix').textContent);
    });
    loadPreset('s3rds');
  }
  init();
})(typeof window !== 'undefined' ? window : this);
