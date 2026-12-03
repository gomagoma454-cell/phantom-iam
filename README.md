# BlastRadius: Multi-Cloud Attack Path & CSPM Platform

A zero-dependency, client-side platform that models AWS, Azure and Kubernetes (EKS) architectures as a directed graph, finds every route from the public internet to your crown jewels, scores the blast radius, ranks the choke points, maps findings to MITRE ATT&CK and compliance controls, and generates ready-to-apply remediation as JSON, Terraform and CLI.

Everything runs in the browser from static files (HTML5, CSS3, ES5-style vanilla JS, SVG). There is no backend, build step, bundler, CDN or web font, so it works from `file://` and from GitHub Pages.

## Features

- **Graph derivation from policy JSON.** Security groups, IAM policies, Azure role assignments, K8s service accounts and network links become typed, weighted attack edges.
- **Attack path discovery.** Depth-first search from the implicit `internet` node to every `crownJewel: true` node.
- **Blast Radius Risk Score (0 to 100)** that recomputes live as edges are severed.
- **Choke point ranking.** Path-count betweenness for nodes and edges, with the critical nodes highlighted.
- **Breach simulation.** Animated step-by-step compromise with a telemetry console styled after CloudTrail, Azure Activity, K8s audit and VPC/NSG flow logs. Events are synthetic templates, not real log data.
- **Cinematic 4-phase breach and Live Attack HUD.** Simulate Breach runs Phase 1 Recon & Perimeter Sweep (sonar ring from Internet Entry), Phase 2 Foothold & Credential Theft (shockwave plus floating "Token Stolen" and "IAM Escalated" pills), Phase 3 Parallel Lateral Movement (red packets race down every open branch while blocked or decoy edges flash a shield) and Phase 4 Crown Jewel Exfiltration (gold and red streams flow back to Internet Entry). A translucent HUD over the graph shows the phase and a live "Records Exposed" and "Estimated Breach Cost ($M)" ticker, driven by the scenario's `breach` figures. Phase timing, the ticker and the Defend Live rules are pure exported functions (`buildPhasePlan`, `phaseAt`, `damageAt`, `defendTimeline`, `defendOutcome`, `sfxPlan`).
- **Defend Live has two modes.** State is tracked in `isSimulating`, `defendArmed`, `defendActive`, `breachStartTime` and `defendClickedAt`; Simulate Breach never clears `defendArmed`. *Armed (before the breach)*: clicking Defend Live while no breach is running sets `defendArmed` and shows "DEFENSE ARMED — PRE-BREACH SHIELD ACTIVE". Simulate Breach then runs the attack against the shield. It is intercepted at the second hop of every path (before any crown jewel) and fails: banner "ATTACK BLOCKED: Defend Live Intercepted the Breach, 0 Records Exposed", 0 Records Exposed, $0.00M, never "CROWN JEWEL COMPROMISED!". The defense stays armed for later runs until you click Defend Live again (disarm) or press Reset. Severing works at any time: one click on a red edge or node severs it while armed or during a breach, and the Sever buttons and `S` work when idle. If every path was severed by hand the breach is reported blocked without an animation, and edges severed mid-breach stop any path that has not crossed them. *Reactive (during the breach)*: clicking Defend Live while Simulate Breach is running does not restart or stop it. The reaction time `t` is measured in effective seconds from breach start, clamped to the 5 s window (`reactionWindowSec = 5`). The share of the scenario's `maxRecords` and `maxCost` exposed is `smoothstep((t + 0.3 s containment) / 5 s)`, i.e. `x*x*(3-2x)`: a click at 0.5 s exposes about 7%, 1.5 s about 30%, 2.5 s about 60%, 4 s about 95%, and 4.5 s to 5 s essentially all. A click at 5 s or later, or after the attack has reached the crown jewel, exposes the full figures and the breach finishes as "CROWN JEWEL COMPROMISED!". An earlier click ends in "BREACH CONTAINED! Crown Jewels Saved in X.Xs" with the partially contained, scaled tally locked and the log showing the percentage of maxima. With no click at all the attack runs to the crown jewel and resolves with the full figures. Speed: the window is effective (breach) time, so at 2x it lasts 2.5 s of wall-clock time (`reactionWallMs`). The rules are pure exported functions (`reactionWallMs`, `reactionShare`, `reactiveDefense`, `interceptHop`, `attackProfile`).
- **Node inspector with quick toggles.** Clicking a graph node opens a compact `#node-inspector` card under Selection (the hover tooltip still works). It lists the blast radius and exploit difficulty plus toggles that depend on the resource: Block public access (S3 `publicRead`, Azure blob `publicAccess`), Encryption at rest (`encrypted`), Require IMDSv2 (`metadataOptions.httpTokens`, offered only for EC2 hosts with an attached `role`, since it removes that instance credential edge), Close open ingress (open `0.0.0.0/0` rules of the node's security group, kept in `closedIngress` so the toggle is reversible) and Least-privilege policy (wildcard and PassRole-on-`*` statements, kept in `removedStatements`). A toggle rewrites `#json`, re-runs the analysis and redraws immediately, and logs to telemetry. A toggle never aborts a running breach or an armed or clicked Defend Live window: the new topology is swapped in place, the effective breach clock, defense state, severed edges and compromised nodes are kept, and any in-flight attack path whose edge no longer exists is cut. Turning Close open ingress or Least-privilege off reverts only what the inspector itself stashed (`closedIngress`, `removedStatements`); with nothing stashed the button is disabled and the click is a logged no-op, so no synthetic port 22 or wildcard admin is ever injected. The pure helpers are `nodeToggles` and `applyNodeToggle`. Preset scores are unchanged because no preset sets the new fields.
- **Pause, Resume and Step Hop.** While a breach runs, `#sim-pause` and `#sim-step` appear. Pause freezes the effective breach time, so the 5 s reaction window does not elapse while paused. A Defend Live click while paused is stamped with the frozen time (for example a 15 s pause does not make a 1.5 s click late), and severing while paused works. Step Hop, enabled only while paused, advances to the start of the next hop (or the end of the hop in progress), runs that hop's events and stays paused. Resume continues without a time jump. Stopping or resetting clears the paused state (`api.defenseState().paused`).
- **Quick countermeasures.** Three buttons under the Sever row work while Defend Live is armed or a breach runs: Isolate Node/SG (open security group and network edges), Revoke Role Access (assume, assume-role, PassRole, attach-policy, IRSA and RBAC edges) and Block Public Storage (public S3, public blob and leaked credential edges). Each severs the matching exploitable edges (limited to the selected node when it has any), plays the shield cue, logs a telemetry line, updates the score, verdict and `#cm-status` containment line, and logs a no-op message when nothing matches.
- **Clickable threat advisories.** Each item in the news card is a `role="button"` list item (click, Enter or Space). It highlights the exploitable edges and nodes the advisory is about (choke point badges stay visible), or, when the current topology has none, loads the matching scenario first (IMDSv2 to SSRF, public storage to S3 to RDS, CI/CD secrets to CI/CD pipeline, PassRole to the PassRole scenario, snapshots to RDS snapshots). The highlight clears on the next selection, reset or reload.
- **Layout.** The news and threat intel cards and the new panels use natural height (`height:auto`, no `min-height`, no stretching). No browser was available during development, so layout was verified by reading the CSS and HTML only.
- **Attack types and per-scenario maxima.** Every scenario has one attack type (`ATTACK_TYPES`, `PRESET_ATTACK`, `attackProfile(key)`): S3 to RDS, Azure Blob and EKS are *public bucket / credential leak*; PassRole, Confused Deputy and Policy Rollback are *IAM privilege escalation*; CI/CD and Lambda Layer are *supply-chain secret theft*; EC2 SSRF is *SSRF to IMDSv1*; Cloud Snapshot ransomware is *snapshot / ransomware extortion*; Public RDS Snapshot is *database exfiltration*; Zero-Trust is *none*. `maxRecords` and `maxCost` are the scenario's `breach.records` and `breach.costM`. They are case-study figures where the basis names a published incident (Toyota 296,000 records, Capital One 106 million records and $270M, Microsoft 30,000 records, Codecov 29,000 customers) and modeled otherwise: "Illustrative" record counts are round numbers sized to the data class, and every cost other than Capital One uses the $4.45M industry average (IBM Cost of a Data Breach 2023). `attackProfile` reports `recordsSource` and `costSource` as `case-study` or `modeled` for each.
- **News and Threat Intel cards.** "Cloud Security News & Threat Advisories" fills the free space under the left column and "Live Threat Intel & Defense Brief" fills the free space under the graph and story panel. Both are static, curated and illustrative (no network fetches, not a live feed) and use natural height with no stretching or min-heights. The intel card also shows the selected scenario's attack type and maximum exposure.
- **Ambient flow and sever effects.** Active haunted edges carry flowing particles even when idle, and severing an edge plays a shockwave and shield-lock animation.
- **Cyber sound effects.** The SFX toggle (off by default) synthesizes a sonar ping, electric zap, shield lock and warning chime with the native Web Audio API. The AudioContext is created and resumed inside the toggle's click handler (so Chrome never blocks it), a sonar chime confirms it is on, and everything is silent if the browser has no Web Audio. No audio files are used.
- **Reduced motion.** With `prefers-reduced-motion: reduce`, ambient particles, rings and drifting animations are disabled and static states are shown.
- **MITRE ATT&CK mapping** for every edge kind.
- **Compliance mapping** to CIS, NIST SP 800-53 and SOC 2 Type II, with live GAP / REMEDIATED status.
- **Multi-cloud remediation** in three tabs: Cloud Policy JSON, Terraform HCL and CLI.
- **Exports.** Executive report (`.md`) and audit findings (`.json`).
- **Graph UX.** Pan, wheel zoom, zoom buttons, **Fit Graph**, node search, tabbed fix panel, keyboard shortcuts.
- **Dense enterprise topologies.** Every scenario has 12 or 13 nodes (counting Internet Entry) grouped into five zone swimlanes: Public Edge / DMZ (DMZ / Public Subnet), Compute & Containers (Private App Subnet), Identity & Secrets (IAM & Secrets Control Plane), Internal Data Plane (Internal Data Subnet) and Crown Jewels (Restricted Data Vault). Each has parallel attack branches, multiple crown jewels (for example `prod-customers-db`, `kms-master-keys`, `stripe-billing-vault`) and hardened decoys such as `waf-protected-api` and `isolated-audit-logs` that no attack path can touch.
- **Node inspector.** Hover a node to see its service type, zone and subnet, blast radius (number of downstream nodes still reachable) and exploit difficulty.
- **Plain-English story panel** under the graph: an everyday analogy, step-by-step story, impact callout and a one-click fix hint on the left, and a matching real-world breach case study on the right. It updates when you click a node, edge or attack path or sever paths.
- **12 attack scenarios**, each with analogies, MITRE ATT&CK logs and Terraform/CLI fixes.
- **Test suite** using only `node:assert` (no npm).

## Architecture

```
  Architecture JSON (editor textarea or preset)
          |
          v
   validate(d)  ---- error text under the editor on failure
          |
          v
   buildGraph(d)       derive typed, weighted edges (open-sg, public-s3, assume, passrole, ...)
          |
          v
   findPaths(graph, severed)   DFS: internet -> crownJewel nodes
          |
          v
   analyze(graph, severed)     { paths, hot, vuln, score, choke }
          |
          +--> chokePoints(graph, paths)     betweenness ranking
          +--> describePath(path, graph)     hop count, weight sum, exploitability, blast radius
          +--> mitreFor(edge, graph)         ATT&CK techniques
          +--> mapCompliance(graph, analysis, severed)   CIS / NIST / SOC 2, GAP or REMEDIATED
          +--> remediation(target, graph, analysis)      { json, terraform, cli }
          +--> simulationEvents(path, graph)             telemetry for the breach simulation
          +--> buildAuditFindings / buildExecutiveReport exports
          |
          v
   layout(graph, W, H)  BFS columns  ->  SVG graph, side panels, fix tabs, console
```

The engine is a set of pure functions exported through `module.exports` when `document` is undefined, so the same `app.js` runs in the browser and under Node for tests. The UI section only executes when a DOM exists.

### File layout

| Path | Purpose |
|---|---|
| `index.html` | Page structure, toolbar, panels, tabs, console |
| `style.css` | Dark theme, graph, gauge, console styling |
| `app.js` | Engine (presets, validation, graph, analysis, MITRE, compliance, remediation, reports) and UI |
| `tests/engine.test.js` | Engine tests (scores, Deny override, choke points, MITRE, compliance, remediation, reports) |
| `tests/ui.smoke.test.js` | Fake-DOM smoke test that loads every preset and drives the UI render paths |

## Graph traversal methodology

### Edge derivation

An implicit `internet` node is added. Edges are derived from the JSON by these rules (weight is the exploitability contribution):

| Edge kind | Derived from | Weight |
|---|---|---|
| `open-sg` | Security group ingress from `0.0.0.0/0` or `::/0` on a node (SSH, RDP, all ports and DB ports weigh most) | 12 or 20 |
| `public-s3` | S3 node with `publicRead: true` | 16 |
| `public-blob` | `azure-blob` node with `publicAccess` of `blob` or `container` | 16 |
| `assume` | Workload with `role` (instance credentials) or `identity` (managed identity token) | 10 |
| `irsa` | Pod with `serviceAccount` (IRSA token) | 12 |
| `leaked-creds` | Node whose `contains` lists a role (credentials stored in objects) | 16 |
| `assume-role` | Role or service account allowed `sts:AssumeRole` on another role | 14 |
| `passrole` | Role allowed `iam:PassRole` on a `privileged` role | 18, or 24 with a wildcard |
| `attach-policy` | Role allowed `iam:AttachRolePolicy` on a `privileged` role | 22, or 26 with a wildcard |
| `iam-data` | Role allowed `rds-db:connect` / `rds:*` on an RDS node, or `s3:GetObject` on an S3 node | RDS 16 (22 wildcard), S3 14 |
| `rbac` | Azure `roleAssignments` granting Owner, Contributor, Key Vault Administrator, Secrets User/Officer or Reader on a Key Vault | 22 for Owner, Contributor and Key Vault Administrator, otherwise 16 |
| `network` | `links` entry admitted by the target security group (open CIDR, private CIDR or matching source SG) | 12, or 16 for a broad CIDR |

### IAM evaluation and Deny override

IAM matching uses glob patterns for actions and resources (`*`, `iam:*`, ARN globs). A statement set grants an action only if at least one `Allow` matches and **no `Deny` matches**. An explicit `Deny` always wins, as in AWS policy evaluation, so adding a `Deny` statement removes the derived edge.

### Path search

`findPaths` runs a depth-first search from `internet` over edges that are not severed. A node is never revisited on the same path, so cycles cannot loop. The search stops on reaching a `crownJewel` node and caps output at roughly 200 paths to keep the UI responsive.

### Blast Radius Risk Score

```
raw   = sum(weight of every edge on any open path) + 15 * (number of distinct crown jewels reached)
score = raw                                         if raw <= 60
score = round(60 + 40 * (1 - exp(-(raw - 60) / 120)))   otherwise
```

The soft knee keeps small graphs exact and stops dense enterprise graphs from pinning at 100, so severing a path always lowers the score.
Each edge counts once even when many paths share it. Severing an edge removes it from the search, so the score drops as paths close. `analyze` also records `vuln`, the edges exploitable before any severing, which keeps the compliance status stable while you sever.

Per path, `describePath` reports hop count, weight sum and an exploitability rating: **Critical** at a weight sum of 70 or more (or 55 or more with a wildcard grant), **High** at 50 or more, **Medium** at 30 or more, otherwise **Low**. A path that does not begin with an internet-exposed edge is downgraded one level.

## Choke-point scoring

A choke point is a node that many attack paths pass through, so fixing it closes the most routes at once.

- For each open path, every intermediate node (not the internet entry, not the crown jewel) is counted once.
- `betweenness = paths through node / total open paths`, rounded to two decimals.
- Nodes are sorted by count descending, then by id for a stable order.
- **Tie handling:** every node whose count equals the maximum is flagged `critical`, and all of them appear in `top`. Edges are ranked the same way by the number of paths that use them.
- `pathsEliminated` is the number of paths removed if that node is remediated.

Example, `s3rds` (3 open paths): `app-role` and `web-server` each sit on 2 of 3 paths (betweenness 0.67, both critical), and `acme-backups` sits on 1 (0.33).

## MITRE ATT&CK coverage matrix

Each edge kind maps to techniques from the Cloud and Enterprise matrices. The table lists the techniques the engine can emit and the presets whose attack paths exercise them.

| Technique | Name | Tactic | Edge kinds | Presets |
|---|---|---|---|---|
| T1530 | Data from Cloud Storage | Collection | `public-s3`, `public-blob`, `iam-data` (to S3) | s3rds, azure |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Credential Access | `assume` | s3rds, passrole, azure |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access | `leaked-creds` | s3rds, azure |
| T1078.004 | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Defense Evasion | `leaked-creds`, `assume`, `assume-role`, `irsa`, `passrole`, `rbac`, `iam-data` (to non-S3) | s3rds, passrole, azure, eks |
| T1098.003 | Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation | `passrole`, `attach-policy` | passrole, eks |
| T1190 | Exploit Public-Facing Application | Initial Access | `open-sg` (ports other than 22 and 3389) | s3rds, eks |
| T1133 | External Remote Services | Initial Access, Persistence | `open-sg` on port 22 or 3389 | passrole |
| T1021 | Remote Services | Lateral Movement | `network` | s3rds, eks |
| T1555.006 | Credentials from Password Stores: Cloud Secrets Management Stores | Credential Access | `rbac` | azure |

## Compliance mapping

`mapCompliance` lists the controls tied to every edge that was exploitable. A control is **GAP** while any of its edges is open and **REMEDIATED** once all of them are severed.

| Edge kind | CIS | NIST SP 800-53 | SOC 2 Type II |
|---|---|---|---|
| `public-s3` | AWS 2.1.4 | AC-3, SC-7 | CC6.1 |
| `public-blob` | Azure 3.7 | AC-3, SC-7 | CC6.1 |
| `open-sg` | AWS 5.2 (admin ports 22, 3389, all only) | SC-7 | CC6.6 |
| `network` | none | SC-7 | CC6.6 |
| `leaked-creds` | AWS 1.14 | IA-5, SC-12 | CC6.1 |
| `assume` | AWS 5.6 | AC-6 | CC6.3 |
| `passrole` | AWS 1.16 | AC-6 | CC6.3 |
| `assume-role` | none | AC-6, AC-2 | CC6.3 |
| `iam-data` | AWS 1.16 | AC-6 | CC6.3 |
| `attach-policy` | AWS 1.16 | AC-6 | CC6.3, CC7.1 |
| `irsa` | EKS 4.1.5 | AC-6 | CC6.3 |
| `rbac` | Azure 8.5 | AC-6, SC-12 | CC6.3 |

## Multi-cloud remediation workflows

Select an edge or node, then choose a tab in the fix panel. The same fix is rendered three ways:

| Tab | Output |
|---|---|
| **Cloud Policy JSON** | Hardened policy or configuration document (copy with the Copy button, whose label follows the active tab) |
| **Terraform HCL** | Resources that apply the fix as code |
| **CLI Remediation** | `aws`, `az` or `kubectl` commands for immediate action |

| Provider | Typical finding | Remediation generated |
|---|---|---|
| AWS | Public S3 bucket | Block Public Access config, TLS-only deny policy, `aws s3api put-public-access-block` |
| AWS | Open security group | Revoke `0.0.0.0/0`, admit only the load balancer SG, `aws ec2 revoke-security-group-ingress` |
| AWS | Wildcard `iam:PassRole` | Scoped allow with `iam:PassedToService`, explicit Deny, permissions boundary, `aws iam put-role-policy` |
| AWS | Metadata credential theft | IMDSv2 required, hop limit 1, `aws ec2 modify-instance-metadata-options` |
| Azure | Anonymous blob container | Public access off, `az storage container set-permission`, `az storage account update` |
| Azure | Over-privileged Key Vault role | Remove or downgrade the assignment, `az role assignment delete` |
| Azure | Managed identity reuse | `az vm identity remove` |
| Kubernetes | Pod service account token to cloud role | `automountServiceAccountToken: false`, `kubectl patch serviceaccount`, `kubectl delete pod` |

Workflow: pick a preset or paste your JSON, read the ranked choke points, apply the fix for the top choke point, click **Sever Attack Path** to confirm the score drops, and repeat until the score reaches 0. Compliance rows flip from GAP to REMEDIATED as you go, and the executive report records the result.

## Presets and expected scores

| Preset key | Scenario | Nodes | Open paths | Score |
|---|---|---|---|---|
| `s3rds` | Exposed S3 to RDS Crown Jewels (AWS) | 12 | 4 | 82 |
| `passrole` | EC2 IAM PassRole Privilege Escalation (AWS) | 12 | 6 | 86 |
| `hardened` | Hardened Zero-Trust VPC (AWS) | 13 | 0 | 0 |
| `azure` | Azure Blob to Key Vault Escalation | 12 | 3 | 86 |
| `eks` | Kubernetes EKS Pod Escape to AWS Admin | 12 | 3 | 82 |
| `cicd` | CI/CD Supply Chain Secret Leak to Production Deploy (AWS) | 12 | 4 | 85 |
| `confused` | Over-Privileged Cross-Account IAM Trust (Confused Deputy) (AWS) | 13 | 3 | 84 |
| `ransom` | Public Cloud Snapshot & Backup Ransomware Extortion (AWS) | 12 | 5 | 88 |
| `ssrf` | EC2 SSRF to IMDSv1 Credential Theft (AWS) | 11 | 6 | 79 |
| `rollback` | IAM Policy Version Rollback Privilege Escalation (AWS) | 11 | 6 | 87 |
| `layer` | Lambda Layer Supply-Chain Poisoning (AWS) | 11 | 9 | 86 |
| `snapshot` | Public RDS Snapshot Exfiltration (AWS) | 11 | 4 | 83 |

Node counts include the implicit `internet` node. Each preset also carries `breach.records` and `breach.costM`, taken from its case study where a figure was published and otherwise marked as an illustrative estimate in `breach.recordsBasis` and `breach.costBasis`.

## Scenarios and real-world breach case studies

The story panel shows the case study for the loaded preset. Only publicly reported facts are used. Where the simulation is an analogy for the real incident rather than a copy of it, the panel says so.

| # | Scenario | Real-world precedent | Year | Key figure |
|---|---|---|---|---|
| 1 | Exposed S3 to RDS Crown Jewels | Accenture unsecured S3 buckets (related: Toyota T-Connect) | 2017 (Toyota: 2022) | About 137GB in four public buckets with credentials and keys; no fine publicly reported. Toyota: about 296,000 customer records via a key in a public code repository |
| 2 | EC2 IAM PassRole Privilege Escalation | Capital One cloud data breach (SSRF and EC2 metadata role theft) | 2019 | About 106 million people; $80M OCC fine plus $190M class action settlement, $270M+ total |
| 3 | Hardened Zero-Trust VPC | Zero-Trust Reference Architecture (reference design, no breach) | n/a | IMDSv2, private subnets and least-privilege IAM leave 0 attack paths |
| 4 | Azure Blob to Key Vault Escalation | Microsoft AI research Azure SAS token exposure | 2023 | 38TB exposed, including secrets, private keys and 30,000+ Teams messages; no fine publicly reported |
| 5 | Kubernetes EKS Pod Escape to AWS Admin | Tesla Kubernetes console breach | 2018 | Passwordless dashboard, exposed AWS credentials, cryptomining; no fine publicly reported |
| 6 | CI/CD Supply Chain Secret Leak to Production Deploy | Codecov Bash Uploader supply chain breach | 2021 | About 29,000 customers potentially affected; HashiCorp, Twilio and Rapid7 disclosed impact |
| 7 | Over-Privileged Cross-Account IAM Trust (Confused Deputy) | Uber internal systems breach (analogy: the real entry was contractor credentials and MFA fatigue, then hardcoded admin credentials) | 2022 | Access to AWS and GCP consoles and other internal systems; no fine publicly tied to this incident |
| 8 | Public Cloud Snapshot & Backup Ransomware Extortion | Code Spaces cloud account takeover | 2014 | Data, backups and configurations deleted after a ransom demand; the company shut down |
| 9 | EC2 SSRF to IMDSv1 Credential Theft | Capital One AWS breach (SSRF to instance metadata credentials) | 2019 | About 106 million people; $80M OCC fine plus $190M settlement, about $270M |
| 10 | IAM Policy Version Rollback Privilege Escalation | Rhino Security Labs shadow admin research (no single named breach) | 2018 | No figure claimed; the analogy is marked as research based |
| 11 | Lambda Layer Supply-Chain Poisoning | Codecov Bash Uploader supply chain breach (analogy: a CI script, not a Lambda layer) | 2021 | About 29,000 customers potentially affected |
| 12 | Public RDS Snapshot Exfiltration | Imperva Cloud WAF database snapshot exposure (analogy: exposed through a stolen key, not a public share) | 2019 | Subset of Cloud WAF customers; keys and certificates rotated; no figure claimed |

These values are asserted by `tests/engine.test.js`.

## Keyboard shortcuts

| Key | Action |
|---|---|
| `Space` | Start or stop the breach simulation |
| `D` | Start or stop Defend Live |
| `S` | Sever or restore the selected edge or node |
| `R` | Reset: stop the simulation, restore all severed paths, clear selection and search, reset the view |
| `Esc` | Clear the node search (when a query is active) |

Shortcuts are ignored while typing in the JSON editor, search box or a select. The mouse wheel zooms the graph, dragging pans it, and the toolbar has zoom in, zoom out, **Reset View** and **Fit Graph** (frames every zone lane; also re-run on window resize).

## JSON schema reference

```jsonc
{
  "name": "My architecture",
  "provider": "aws",               // optional: aws | azure | k8s (auto-detected otherwise)
  "nodes": [                       // required, non-empty; ids unique; "internet" is reserved
    { "id": "web", "type": "ec2", "label": "web-server",
      "sg": "sg-web",              // security group id
      "role": "app-role",          // instance credentials -> role node
      "identity": "mi",            // Azure managed identity node
      "serviceAccount": "sa",      // K8s ServiceAccount node (IRSA)
      "publicRead": false,         // s3: public read
      "publicAccess": "blob",      // azure-blob: blob | container
      "contains": ["app-role"],    // credentials stored here
      "privileged": false,         // role: valuable escalation target
      "crownJewel": false,         // attack goal
      "zone": "compute",           // optional swimlane: edge | compute | identity | data | crown (inferred from type if omitted)
      "decoy": false,              // optional: hardened dead end, never on an attack path
      "arn": "arn:aws:..." }
  ],
  "securityGroups": [
    { "id": "sg-web", "ingress": [ { "port": 443, "cidr": "0.0.0.0/0" }, { "port": 5432, "source": "sg-web" } ] }
  ],
  "iamPolicies": [
    { "role": "app-role", "statements": [
      { "Effect": "Allow", "Action": ["rds-db:connect"], "Resource": "arn:aws:rds-db:*" } ] }
  ],
  "roleAssignments": [             // Azure RBAC
    { "principal": "mi", "role": "Key Vault Administrator", "scope": "kv" }
  ],
  "links": [ { "from": "web", "to": "proddb", "port": 5432 } ]
}
```

Node types: `s3`, `ec2`, `lambda`, `role`, `rds`, `alb`, `azure-blob`, `azure-vm`, `azure-identity`, `keyvault`, `k8s-ingress`, `k8s-pod`, `k8s-sa`, `kms`. Validation rejects a non-object root, empty or duplicate node ids, an unknown `zone`, unknown references in `links`, `iamPolicies` and `roleAssignments`, and non-array lists.

## Testing

Requires Node 18 or later and no packages.

```
node --check app.js
node tests/engine.test.js
node tests/ui.smoke.test.js
```

The engine tests cover preset scores and the soft-knee curve, 10 to 13 node dense topologies, zone lanes, decoys, `downstreamCount`, `exploitDifficulty`, `fitView`, Deny override, `iam:*` grants, Azure RBAC validation, choke points, path metadata, MITRE mapping, compliance status flips, remediation output for every edge kind, reports and simulation events, plus the phase plan, damage ticker, Defend Live outcome and SFX plan. The engine tests also cover the node toggle, countermeasure and advisory helpers. The smoke test runs the UI against a minimal fake DOM, including the story panel for all 12 presets, real event dispatch on every control, the chaos toggles, the metrics grid and the D3FEND card.

## Deployment (GitHub Pages)

1. Push the repository to GitHub.
2. Open **Settings > Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select branch `main` and folder `/ (root)`, then save.
4. After a minute the site is live at `https://<user>.github.io/<repo>/`.

No build is needed. For local use, open `index.html` directly or run `python3 -m http.server`.

## Limitations and future work

- Pan and pinch use pointer events, and `touch-action:none` on the graph means a swipe over it pans the graph instead of scrolling the page. Browser behavior (SVG, animation, pan, keys) is covered only by a fake-DOM test, not a real browser.
- Manual browser checklist (not automated): in Chrome and Firefox, click a node, click an edge and click a path in the side panel and confirm each selects; drag the graph to pan, and on a touch device pinch to zoom. Pointer capture starts only after a few pixels of movement so plain clicks reach nodes and edges.
- Pan speed assumes the SVG's `meet` letterboxing; wheel zoom is anchored to the view centre.
- The model is a static abstraction of the JSON you provide. It does not read live cloud accounts or Terraform state.
- IAM evaluation covers `Allow`, `Deny`, action and resource globs. Conditions, permissions boundaries, SCPs, session policies and resource policies are not evaluated.
- Path search is capped near 200 paths, and one score blends all open paths, so very large graphs are summarized rather than exhaustively enumerated.
- Edge weights are heuristic, not calibrated against real incident data.
- Generated Terraform and CLI use placeholder identifiers (account IDs, storage accounts, resource groups) that you must replace.
- Future work: importers for AWS Config, Azure Resource Graph and `kubectl` output, GCP support, condition-aware IAM evaluation, and SARIF export.

## Control reference

- **Defend Live** (`#defend-live-btn`, key `D`): with no breach running it restores severed edges, auto-fits the graph and arms Defend Live (shows DEFENSE ARMED — PRE-BREACH SHIELD ACTIVE; the next Simulate Breach is blocked with 0 records and $0; click again to disarm). During a running Simulate Breach it enters reactive mode and scales records and cost along a smooth curve by click time, full at 5 s (2.5 s of wall time at 2x) or when the attack reaches the crown jewel.
- **Reaction timer** (`#hud-timer`): during an undefended breach it counts down the wall-clock time until the attack reaches full impact (5 s at 1x, 2.5 s at 2x), then reads "Full impact". After a click it reads "Containing", "Contained" or "Too late".
- **SFX** (`#sfx`): lazily creates the AudioContext on click, plays cues on hops, compromises, severing and Defend Live outcomes.
- **Fit Graph** (`#fit`) also runs on load and on every scenario change.
- **Hardened fix tabs** default to the primary choke point remediation; the copy button label follows the tab and falls back to `execCommand` where `navigator.clipboard` is unavailable.
- **Format** (`#format-btn`) pretty-prints the topology JSON and shows a green badge, or an inline error for invalid JSON.

## Chaos injector, attack surface metrics and Blue Team card

- **Chaos & Attack Vector Injector** (under the JSON editor): four toggles that edit the live topology JSON and re-analyze. They mark what they inject (`chaosExposed`, `chaos`, `Sid: ChaosWildcardAdmin`, `chaosLeak`), so turning a toggle off removes exactly that change. Decoy nodes are never touched.
- **Attack Surface Metrics**: Exposed Ports (open `0.0.0.0/0` edges not yet severed), Over-Privileged Roles (wildcard or escalation grants), Unencrypted Crown Jewels (nodes with `"encrypted": false`), and Blast Radius % (share of nodes on an open path).
- **Blue Team Detection & D3FEND** (under Compliance mapping): a copyable CloudWatch Logs Insights rule tailored to the active scenario's MITRE technique, plus D3-IAMH, D3-NSEG and D3-SENC controls that turn from PENDING to ACTIVE once every exploitable edge in their class is severed.
- `iam:SetDefaultPolicyVersion` on a privileged role is modeled as an escalation (`attach-policy`) edge.
