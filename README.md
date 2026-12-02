# BlastRadius: Haunted Cloud Attack Path Analyzer

A zero-dependency, offline web app (HTML5, CSS3, vanilla JS) that turns AWS IAM and Security Group rules into an interactive attack path graph. Open `index.html` in any browser. No server, build step, CDN or web font is used.

## Using it

1. Pick a scenario: **Exposed S3 to RDS Crown Jewels**, **EC2 IAM PassRole Privilege Escalation**, or **Hardened Zero-Trust VPC**.
2. Edit the JSON (or paste your own IAM statements and Security Group rules) and press **Analyze**. Errors are shown under the editor.
3. Click any edge or node in the graph. The side panel shows the technique and a hardened IAM / Security Group JSON fix.
4. Press **Sever Attack Path**. The edge turns neon emerald and the Blast Radius Risk Score (0 to 100) is recomputed. Pressing it again restores the path. **Sever all** and **Restore all** act on every exploitable edge.

Haunted paths glow crimson and purple. Severed paths glow emerald. Edges that are not on any route to a crown jewel stay dim.

## Security model

The graph is derived from the JSON, so changing a rule changes the attack surface. The attacker starts at an implicit **Internet Entry** node and pivots hop by hop toward nodes marked `crownJewel: true`.

| Edge kind | Derived from | Weight |
|---|---|---|
| `open-sg` | Security group ingress from `0.0.0.0/0` or `::/0` on a node (SSH, RDP and DB ports weigh most) | 12-20 |
| `public-s3` | S3 node with `publicRead: true` | 16 |
| `leaked-creds` | S3 node whose `contains` lists a role whose credentials are stored in it | 16 |
| `assume` | Workload (`ec2`, `lambda`) with `role`: instance credentials theft | 10 |
| `passrole` | Role allowed `iam:PassRole` on a `privileged` role (`Resource: "*"` weighs more) | 18-24 |
| `assume-role` | Role allowed `sts:AssumeRole` on another role | 14 |
| `iam-data` | Role allowed `rds-db:connect` / `rds:*` on an RDS node, or `s3:GetObject` on a bucket | 14-22 |
| `network` | An entry in `links` that the target's security group admits (by source SG, or by a private or open CIDR) | 12-16 |

IAM evaluation uses `*` globbing on actions and resources, and an explicit `Deny` overrides any `Allow`.

**Risk score** = sum of weights of unique edges that lie on at least one open Internet-to-crown-jewel path, plus 15 per reachable crown jewel, capped at 100. Severing edges removes them from the search, so the score falls. Severing every exploitable edge gives 0. The hardened preset has no path and scores 0.

## JSON schema

```json
{
  "nodes": [
    { "id": "web", "type": "ec2", "label": "web-server", "sg": "sg-web", "role": "app-role" },
    { "id": "app-role", "type": "role", "label": "app-role", "arn": "arn:aws:iam::111122223333:role/app-role", "privileged": false },
    { "id": "bucket", "type": "s3", "label": "backups", "arn": "arn:aws:s3:::backups", "publicRead": true, "contains": ["app-role"] },
    { "id": "db", "type": "rds", "label": "prod-db", "arn": "arn:aws:rds-db:...", "sg": "sg-db", "crownJewel": true }
  ],
  "securityGroups": [
    { "id": "sg-web", "ingress": [{ "port": 443, "cidr": "0.0.0.0/0" }, { "port": 8080, "source": "sg-alb" }] }
  ],
  "iamPolicies": [
    { "role": "app-role", "statements": [{ "Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*" }] }
  ],
  "links": [{ "from": "web", "to": "db", "port": 5432 }]
}
```

- `nodes[].type`: `ec2`, `lambda`, `alb`, `s3`, `rds`, `role`. `id` must be unique and not `internet`.
- `sg` references a `securityGroups[].id`. `role` references a role node.
- `iamPolicies[].role` must reference a role node. `Action` and `Resource` accept a string or array.
- `links` describe network reachability a workload could attempt. They only become edges when the target security group allows them.

## Files

- `index.html`: layout.
- `style.css`: dark SOC theme and glow effects.
- `app.js`: graph derivation, path search, scoring, fix generation, SVG rendering. The pure logic is exported via `module.exports` so it can be tested in Node (`node --check app.js`).

The fixes shown are templates. Replace placeholder account IDs and names before applying them.
