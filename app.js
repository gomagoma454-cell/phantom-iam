/* BlastRadius - Haunted Cloud Attack Path Analyzer. Vanilla JS, no dependencies. */
(function (root) {
  'use strict';

  var TYPE_LABEL = { internet: 'Internet Entry', s3: 'S3 Bucket', ec2: 'EC2', lambda: 'Lambda', role: 'IAM Role', rds: 'RDS', alb: 'Load Balancer',
    'azure-blob': 'Azure Blob Container', 'azure-vm': 'Azure VM', 'azure-identity': 'Managed Identity', keyvault: 'Key Vault',
    'k8s-ingress': 'K8s Ingress', 'k8s-pod': 'K8s Pod', 'k8s-sa': 'K8s ServiceAccount', kms: 'KMS Key' };

  /* ---------- network zones (swimlanes) ---------- */
  var ZONE_ORDER = ['edge', 'compute', 'identity', 'data', 'crown'];
  var ZONES = {
    edge: { key: 'edge', name: 'Public Edge / DMZ', subnet: 'DMZ / Public Subnet', color: '#ff6b8a' },
    compute: { key: 'compute', name: 'Compute & Containers', subnet: 'Private App Subnet', color: '#a855f7' },
    identity: { key: 'identity', name: 'Identity & Secrets', subnet: 'IAM & Secrets Control Plane', color: '#5aa9ff' },
    data: { key: 'data', name: 'Internal Data Plane', subnet: 'Internal Data Subnet', color: '#2bff9e' },
    crown: { key: 'crown', name: 'Crown Jewels', subnet: 'Restricted Data Vault', color: '#ffb020' }
  };
  var TYPE_ICON = { internet: '\uD83C\uDF10', s3: '\uD83E\uDEA3', ec2: '\uD83D\uDDA5', lambda: '\u03BB', role: '\uD83C\uDFAB', rds: '\uD83D\uDDC4', alb: '\u2696',
    'azure-blob': '\uD83E\uDEA3', 'azure-vm': '\uD83D\uDDA5', 'azure-identity': '\uD83C\uDFAB', keyvault: '\uD83D\uDD10',
    'k8s-ingress': '\u2696', 'k8s-pod': '\uD83D\uDCE6', 'k8s-sa': '\uD83C\uDFAB', kms: '\uD83D\uDD11' };

  /* ---------- presets ---------- */
  /* Each preset models a dense multi-zone topology (zones: edge, compute, identity, data, crown).
     Nodes flagged decoy:true are hardened dead ends that no attack path may touch.
     breach holds the real-world case study numbers used by the live damage counter. */
  var AVG_COST = 'Illustrative estimate based on the industry average data breach cost of about $4.45M (IBM Cost of a Data Breach 2023).';
  var PRESETS = {
    s3rds: {
      title: 'Exposed S3 to RDS Crown Jewels',
      breach: { records: 296000, costM: 4.45, recordsBasis: 'Toyota T-Connect: about 296,000 customer records potentially exposed.', costBasis: AVG_COST },
      data: {
        name: 'Exposed S3 to RDS Crown Jewels',
        nodes: [
          { id: 'backups', type: 's3', label: 'acme-backups', zone: 'edge', arn: 'arn:aws:s3:::acme-backups', publicRead: true, contains: ['app-role'] },
          { id: 'web', type: 'ec2', label: 'web-server', zone: 'compute', sg: 'sg-web', role: 'app-role' },
          { id: 'app-role', type: 'role', label: 'app-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/app-role' },
          { id: 'proddb', type: 'rds', label: 'prod-customers-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*', sg: 'sg-db', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'reports', type: 's3', label: 'public-report-exports', zone: 'edge', arn: 'arn:aws:s3:::public-report-exports', publicRead: true, contains: ['billing-role'] },
          { id: 'billing-role', type: 'role', label: 'billing-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/billing-role' },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'batch-fn', type: 'lambda', label: 'report-batch-fn', zone: 'compute', role: 'batch-role' },
          { id: 'batch-role', type: 'role', label: 'batch-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/batch-role' },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-web', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-web' }] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'app-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*' },
            { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::acme-backups/*' }
          ] },
          { role: 'billing-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] }
          ] },
          { role: 'batch-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::isolated-audit-logs', 'arn:aws:s3:::isolated-audit-logs/*'] }
          ] }
        ],
        links: [{ from: 'web', to: 'proddb', port: 5432 }]
      }
    },
    passrole: {
      title: 'EC2 IAM PassRole Privilege Escalation',
      breach: { records: 106000000, costM: 270, recordsBasis: 'Capital One 2019: about 106 million people affected.', costBasis: 'Capital One: $80M OCC fine plus a $190M class action settlement.' },
      data: {
        name: 'EC2 IAM PassRole Privilege Escalation',
        nodes: [
          { id: 'bastion', type: 'ec2', label: 'dev-bastion', zone: 'edge', sg: 'sg-bastion', role: 'dev-role' },
          { id: 'dev-role', type: 'role', label: 'dev-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/dev-role' },
          { id: 'admin-role', type: 'role', label: 'admin-role', zone: 'identity', privileged: true, arn: 'arn:aws:iam::111122223333:role/admin-role' },
          { id: 'proddb', type: 'rds', label: 'prod-ledger-db', zone: 'crown', arn: 'arn:aws:rds:us-east-1:111122223333:db:prod-ledger', sg: 'sg-db', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'app-server', type: 'ec2', label: 'app-server', zone: 'compute', sg: 'sg-app', role: 'app-role' },
          { id: 'app-role', type: 'role', label: 'app-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/app-role' },
          { id: 'forensics', type: 'ec2', label: 'isolated-forensics', zone: 'compute', sg: 'sg-iso', decoy: true },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'replica', type: 'rds', label: 'ledger-replica', zone: 'data', arn: 'arn:aws:rds:us-east-1:111122223333:db:ledger-replica', sg: 'sg-replica' }
        ],
        securityGroups: [
          { id: 'sg-bastion', ingress: [{ port: 22, cidr: '0.0.0.0/0' }] },
          { id: 'sg-app', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, cidr: '10.0.0.0/16' }] },
          { id: 'sg-replica', ingress: [{ port: 5432, cidr: '10.0.0.0/16' }] },
          { id: 'sg-waf', ingress: [] },
          { id: 'sg-iso', ingress: [] }
        ],
        iamPolicies: [
          { role: 'dev-role', statements: [
            { Effect: 'Allow', Action: ['iam:PassRole', 'ec2:RunInstances'], Resource: '*' }
          ] },
          { role: 'app-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/admin-role' }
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
      breach: { records: 0, costM: 0, recordsBasis: 'Reference design: no breach, nothing exposed.', costBasis: 'Reference design: no loss.' },
      data: {
        name: 'Hardened Zero-Trust VPC',
        nodes: [
          { id: 'alb', type: 'alb', label: 'edge-alb (WAF)', zone: 'edge', sg: 'sg-alb' },
          { id: 'app', type: 'ec2', label: 'app-server', zone: 'compute', sg: 'sg-app', role: 'app-role' },
          { id: 'app-role', type: 'role', label: 'app-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/app-role' },
          { id: 'admin-role', type: 'role', label: 'admin-role', zone: 'identity', privileged: true, arn: 'arn:aws:iam::111122223333:role/admin-role' },
          { id: 'logs', type: 's3', label: 'private-logs', zone: 'data', arn: 'arn:aws:s3:::acme-logs', publicRead: false },
          { id: 'proddb', type: 'rds', label: 'prod-customers-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/app', sg: 'sg-db', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'worker', type: 'ec2', label: 'queue-worker', zone: 'compute', sg: 'sg-worker', role: 'worker-role' },
          { id: 'worker-role', type: 'role', label: 'worker-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/worker-role' },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-alb', ingress: [] },
          { id: 'sg-waf', ingress: [] },
          { id: 'sg-app', ingress: [{ port: 8080, source: 'sg-alb' }] },
          { id: 'sg-worker', ingress: [{ port: 9000, source: 'sg-app' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-app' }] }
        ],
        iamPolicies: [
          { role: 'app-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/app' },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' },
            { Effect: 'Deny', Action: 'iam:PassRole', Resource: '*' }
          ] },
          { role: 'worker-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] }
          ] },
          { role: 'admin-role', statements: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }
        ],
        links: [{ from: 'alb', to: 'app', port: 8080 }, { from: 'app', to: 'proddb', port: 5432 }, { from: 'app', to: 'worker', port: 9000 }]
      }
    },
    azure: {
      title: 'Azure Blob to Key Vault Escalation',
      breach: { records: 30000, costM: 4.45, recordsBasis: 'Microsoft AI research exposure: more than 30,000 internal Teams messages among 38TB.', costBasis: AVG_COST },
      data: {
        name: 'Azure Blob to Key Vault Escalation',
        provider: 'azure',
        nodes: [
          { id: 'blob', type: 'azure-blob', label: 'public-blob-container', zone: 'edge', provider: 'azure', publicAccess: 'blob', contains: ['vm'] },
          { id: 'vm', type: 'azure-vm', label: 'vm-managed-identity', zone: 'compute', provider: 'azure', identity: 'mi' },
          { id: 'mi', type: 'azure-identity', label: 'app-managed-identity', zone: 'identity', provider: 'azure' },
          { id: 'kv', type: 'keyvault', label: 'prod-kv-secrets', zone: 'crown', provider: 'azure', arn: '/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/prod-kv-secrets', crownJewel: true },
          { id: 'waf-api', type: 'azure-vm', label: 'waf-protected-api', zone: 'edge', provider: 'azure', decoy: true },
          { id: 'static', type: 'azure-blob', label: 'static-site-assets', zone: 'edge', provider: 'azure', publicAccess: 'container', contains: ['runbook'] },
          { id: 'runbook', type: 'azure-vm', label: 'runbook-worker-vm', zone: 'compute', provider: 'azure', identity: 'mi2' },
          { id: 'mi2', type: 'azure-identity', label: 'automation-identity', zone: 'identity', provider: 'azure' },
          { id: 'kms', type: 'keyvault', label: 'kms-master-keys', zone: 'crown', provider: 'azure', arn: '/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/kms-master-keys', crownJewel: true },
          { id: 'stripe', type: 'keyvault', label: 'stripe-billing-vault', zone: 'crown', provider: 'azure', arn: '/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/stripe-billing-vault', crownJewel: true },
          { id: 'audit', type: 'azure-blob', label: 'isolated-audit-logs', zone: 'data', provider: 'azure', publicAccess: 'None', decoy: true }
        ],
        securityGroups: [],
        iamPolicies: [],
        roleAssignments: [
          { principal: 'mi', role: 'Contributor', scope: 'kv' },
          { principal: 'mi', role: 'Key Vault Secrets User', scope: 'stripe' },
          { principal: 'mi2', role: 'Key Vault Secrets User', scope: 'kms' }
        ],
        links: []
      }
    },
    eks: {
      title: 'Kubernetes EKS Pod Escape to AWS Admin',
      breach: { records: 10000, costM: 4.45, recordsBasis: 'Illustrative: Tesla cluster credentials reached an S3 bucket; no record count was published.', costBasis: AVG_COST },
      data: {
        name: 'Kubernetes EKS Pod Escape to AWS Admin',
        provider: 'k8s',
        nodes: [
          { id: 'ingress', type: 'k8s-ingress', label: 'ingress-nginx', zone: 'edge', provider: 'k8s', sg: 'sg-ingress' },
          { id: 'pod', type: 'k8s-pod', label: 'compromised-pod', zone: 'compute', provider: 'k8s', sg: 'sg-pod', serviceAccount: 'sa' },
          { id: 'sa', type: 'k8s-sa', label: 'irsa-serviceaccount', zone: 'identity', provider: 'k8s', arn: 'arn:aws:iam::111122223333:role/eks-irsa-role' },
          { id: 'org-admin', type: 'role', label: 'OrganizationAdmin', zone: 'crown', provider: 'aws', privileged: true, crownJewel: true, arn: 'arn:aws:iam::111122223333:role/OrganizationAdmin' },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'metrics-pod', type: 'k8s-pod', label: 'metrics-pod', zone: 'compute', provider: 'k8s', sg: 'sg-metrics', serviceAccount: 'sa2' },
          { id: 'sa2', type: 'k8s-sa', label: 'metrics-serviceaccount', zone: 'identity', provider: 'k8s', arn: 'arn:aws:iam::111122223333:role/eks-metrics-role' },
          { id: 'restricted-pod', type: 'k8s-pod', label: 'restricted-pod', zone: 'compute', provider: 'k8s', sg: 'sg-restricted', decoy: true },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-ingress', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-pod', ingress: [{ port: 8080, source: 'sg-ingress' }] },
          { id: 'sg-metrics', ingress: [{ port: 8080, source: 'sg-ingress' }] },
          { id: 'sg-restricted', ingress: [] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'sa', statements: [
            { Effect: 'Allow', Action: 'iam:AttachRolePolicy', Resource: 'arn:aws:iam::111122223333:role/OrganizationAdmin' }
          ] },
          { role: 'sa2', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] }
        ],
        links: [{ from: 'ingress', to: 'pod', port: 8080 }, { from: 'ingress', to: 'metrics-pod', port: 8080 }]
      }
    },
    cicd: {
      title: 'CI/CD Supply Chain Secret Leak to Production Deploy',
      breach: { records: 29000, costM: 4.45, recordsBasis: 'Codecov: about 29,000 customers potentially affected.', costBasis: AVG_COST },
      data: {
        name: 'CI/CD Supply Chain Secret Leak to Production Deploy',
        nodes: [
          { id: 'artifacts', type: 's3', label: 'ci-build-artifacts', zone: 'edge', arn: 'arn:aws:s3:::ci-build-artifacts', publicRead: true, contains: ['ci-role'] },
          { id: 'runner', type: 'ec2', label: 'ci-runner', zone: 'compute', sg: 'sg-runner', role: 'ci-role' },
          { id: 'ci-role', type: 'role', label: 'ci-deploy-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/ci-deploy-role' },
          { id: 'prod-deployer', type: 'role', label: 'prod-deployer', zone: 'crown', privileged: true, crownJewel: true, arn: 'arn:aws:iam::111122223333:role/prod-deployer' },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'mirror', type: 's3', label: 'package-mirror', zone: 'edge', arn: 'arn:aws:s3:::package-mirror', publicRead: true, contains: ['release-role'] },
          { id: 'release-role', type: 'role', label: 'release-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/release-role' },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'sandbox', type: 'lambda', label: 'preview-env-fn', zone: 'compute', sg: 'sg-sandbox', decoy: true },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-runner', ingress: [{ port: 8080, cidr: '0.0.0.0/0' }] },
          { id: 'sg-waf', ingress: [] },
          { id: 'sg-sandbox', ingress: [] }
        ],
        iamPolicies: [
          { role: 'ci-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/prod-deployer' }
          ] },
          { role: 'release-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] }
        ],
        links: []
      }
    },
    confused: {
      title: 'Over-Privileged Cross-Account IAM Trust (Confused Deputy)',
      breach: { records: 100000, costM: 4.45, recordsBasis: 'Illustrative: Uber 2022 published no exact record count for the internal systems reached.', costBasis: AVG_COST },
      data: {
        name: 'Over-Privileged Cross-Account IAM Trust (Confused Deputy)',
        nodes: [
          { id: 'vendor-app', type: 'ec2', label: 'vendor-integration-host', zone: 'edge', sg: 'sg-vendor', role: 'vendor-role' },
          { id: 'vendor-role', type: 'role', label: 'vendor-access-role', zone: 'identity', arn: 'arn:aws:iam::444455556666:role/vendor-access-role' },
          { id: 'admin-role', type: 'role', label: 'prod-admin-role', zone: 'identity', privileged: true, arn: 'arn:aws:iam::111122223333:role/prod-admin-role' },
          { id: 'ledger', type: 'rds', label: 'internal-ledger-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-LEDGER/*', sg: 'sg-ledger', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'partner-api', type: 'ec2', label: 'partner-api-host', zone: 'edge', sg: 'sg-partner', role: 'partner-role' },
          { id: 'partner-role', type: 'role', label: 'partner-access-role', zone: 'identity', arn: 'arn:aws:iam::777788889999:role/partner-access-role' },
          { id: 'finance-role', type: 'role', label: 'finance-reader-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/finance-reader-role' },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'report-worker', type: 'ec2', label: 'internal-report-host', zone: 'compute', sg: 'sg-report' },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-vendor', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-partner', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-ledger', ingress: [{ port: 5432, source: 'sg-internal' }] },
          { id: 'sg-report', ingress: [] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'vendor-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/prod-admin-role' }
          ] },
          { role: 'admin-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: '*' },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] },
          { role: 'partner-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/finance-reader-role' }
          ] },
          { role: 'finance-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] }
          ] }
        ],
        links: []
      }
    },
    ransom: {
      title: 'Public Cloud Snapshot & Backup Ransomware Extortion',
      breach: { records: 250000, costM: 4.45, recordsBasis: 'Illustrative: Code Spaces published no record count; it lost customer data and backups.', costBasis: AVG_COST },
      data: {
        name: 'Public Cloud Snapshot & Backup Ransomware Extortion',
        nodes: [
          { id: 'ops-config', type: 's3', label: 'ops-config-share', zone: 'edge', arn: 'arn:aws:s3:::ops-config-share', publicRead: true, contains: ['ops-admin'] },
          { id: 'ops-admin', type: 'role', label: 'ops-console-admin', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/ops-console-admin' },
          { id: 'backups', type: 's3', label: 'backup-vault', zone: 'crown', arn: 'arn:aws:s3:::backup-vault', crownJewel: true, dataClass: 'Backups and snapshots' },
          { id: 'proddb', type: 'rds', label: 'prod-customer-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*', sg: 'sg-db', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'console-host', type: 'ec2', label: 'legacy-console-host', zone: 'compute', sg: 'sg-console', role: 'snapshot-role' },
          { id: 'snapshot-role', type: 'role', label: 'snapshot-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/snapshot-role' },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'dr', type: 'rds', label: 'dr-replica-db', zone: 'data', arn: 'arn:aws:rds:us-east-1:111122223333:db:dr-replica', sg: 'sg-dr', decoy: true },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-app' }] },
          { id: 'sg-console', ingress: [{ port: 3389, cidr: '0.0.0.0/0' }] },
          { id: 'sg-dr', ingress: [] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'ops-admin', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::backup-vault', 'arn:aws:s3:::backup-vault/*', 'arn:aws:s3:::stripe-billing-vault', 'arn:aws:s3:::stripe-billing-vault/*'] },
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*' }
          ] },
          { role: 'snapshot-role', statements: [
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' },
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-PROD/*' }
          ] }
        ],
        links: []
      }
    },
    ssrf: {
      title: 'EC2 SSRF to IMDSv1 Credential Theft',
      breach: { records: 106000000, costM: 270, recordsBasis: 'Capital One 2019: about 106 million people affected.', costBasis: 'Capital One: $80M OCC fine plus a $190M class action settlement.' },
      data: {
        name: 'EC2 SSRF to IMDSv1 Credential Theft',
        nodes: [
          { id: 'web', type: 'ec2', label: 'public-web-app', zone: 'edge', sg: 'sg-web', role: 'ec2-role' },
          { id: 'fetcher', type: 'ec2', label: 'url-fetcher-svc', zone: 'compute', sg: 'sg-fetcher', role: 'ec2-role' },
          { id: 'ec2-role', type: 'role', label: 'ec2-instance-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/ec2-instance-role' },
          { id: 'pii', type: 's3', label: 'customer-pii-bucket', zone: 'crown', arn: 'arn:aws:s3:::customer-pii-bucket', crownJewel: true, encrypted: false, dataClass: 'Customer application records' },
          { id: 'carddb', type: 'rds', label: 'cardholder-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-CARD/*', sg: 'sg-db', crownJewel: true, encrypted: false },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'imdsv2', type: 'ec2', label: 'imdsv2-hardened-host', zone: 'compute', sg: 'sg-iso', decoy: true },
          { id: 'applogs', type: 's3', label: 'app-logs', zone: 'data', arn: 'arn:aws:s3:::app-logs', publicRead: false },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-web', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-fetcher', ingress: [{ port: 8080, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-web' }] },
          { id: 'sg-waf', ingress: [] },
          { id: 'sg-iso', ingress: [] }
        ],
        iamPolicies: [
          { role: 'ec2-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::customer-pii-bucket', 'arn:aws:s3:::customer-pii-bucket/*'] },
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-CARD/*' },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] }
        ],
        links: []
      }
    },
    rollback: {
      title: 'IAM Policy Version Rollback Privilege Escalation',
      breach: { records: 1000000, costM: 4.45, recordsBasis: 'Illustrative: no public breach is attributed to this exact technique.', costBasis: AVG_COST },
      data: {
        name: 'IAM Policy Version Rollback Privilege Escalation',
        nodes: [
          { id: 'devshare', type: 's3', label: 'dev-tooling-share', zone: 'edge', arn: 'arn:aws:s3:::dev-tooling-share', publicRead: true, contains: ['dev-role'] },
          { id: 'jump', type: 'ec2', label: 'ops-jump-host', zone: 'edge', sg: 'sg-jump', role: 'ops-role' },
          { id: 'ops-role', type: 'role', label: 'ops-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/ops-role' },
          { id: 'dev-role', type: 'role', label: 'dev-pipeline-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/dev-pipeline-role' },
          { id: 'shadow-admin', type: 'role', label: 'shadow-admin-policy-role', zone: 'identity', privileged: true, arn: 'arn:aws:iam::111122223333:role/shadow-admin-policy-role' },
          { id: 'ledger', type: 'rds', label: 'prod-ledger-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-LEDGER/*', sg: 'sg-db', crownJewel: true },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'stripe', type: 's3', label: 'stripe-billing-vault', zone: 'crown', arn: 'arn:aws:s3:::stripe-billing-vault', crownJewel: true, dataClass: 'Payment and billing records' },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-jump', ingress: [{ port: 22, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, cidr: '10.0.0.0/16' }] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'ops-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/dev-pipeline-role' }
          ] },
          { role: 'dev-role', statements: [
            { Effect: 'Allow', Action: ['iam:SetDefaultPolicyVersion', 'iam:ListPolicyVersions'], Resource: '*' }
          ] },
          { role: 'shadow-admin', statements: [
            { Effect: 'Allow', Action: '*', Resource: '*' }
          ] }
        ],
        links: []
      }
    },
    layer: {
      title: 'Lambda Layer Supply-Chain Poisoning',
      breach: { records: 29000, costM: 4.45, recordsBasis: 'Codecov: about 29,000 customers potentially affected.', costBasis: AVG_COST },
      data: {
        name: 'Lambda Layer Supply-Chain Poisoning',
        nodes: [
          { id: 'layers', type: 's3', label: 'public-layer-artifacts', zone: 'edge', arn: 'arn:aws:s3:::public-layer-artifacts', publicRead: true, contains: ['publisher-role'] },
          { id: 'order-fn', type: 'lambda', label: 'order-api-fn', zone: 'edge', sg: 'sg-fn-url', role: 'order-role' },
          { id: 'invoice-fn', type: 'lambda', label: 'invoice-render-fn', zone: 'compute', sg: 'sg-fn-url', role: 'order-role' },
          { id: 'publisher-role', type: 'role', label: 'layer-publisher-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/layer-publisher-role' },
          { id: 'order-role', type: 'role', label: 'lambda-exec-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/lambda-exec-role' },
          { id: 'secrets', type: 's3', label: 'secrets-manager-export', zone: 'crown', arn: 'arn:aws:s3:::secrets-manager-export', crownJewel: true, dataClass: 'Secrets and API keys' },
          { id: 'ordersdb', type: 'rds', label: 'orders-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-ORDERS/*', sg: 'sg-db', crownJewel: true },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-fn-url', ingress: [{ port: 443, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-fn-url' }] },
          { id: 'sg-waf', ingress: [] }
        ],
        iamPolicies: [
          { role: 'publisher-role', statements: [
            { Effect: 'Allow', Action: 'sts:AssumeRole', Resource: 'arn:aws:iam::111122223333:role/lambda-exec-role' }
          ] },
          { role: 'order-role', statements: [
            { Effect: 'Allow', Action: 's3:GetObject', Resource: ['arn:aws:s3:::secrets-manager-export', 'arn:aws:s3:::secrets-manager-export/*'] },
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-ORDERS/*' },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] }
        ],
        links: []
      }
    },
    snapshot: {
      title: 'Public RDS Snapshot Exfiltration',
      breach: { records: 2000000, costM: 4.45, recordsBasis: 'Illustrative: a full production database restored in an attacker account.', costBasis: AVG_COST },
      data: {
        name: 'Public RDS Snapshot Exfiltration',
        nodes: [
          { id: 'snap-prod', type: 'rds', label: 'prod-orders-snapshot', zone: 'edge', sg: 'sg-snap', crownJewel: true, encrypted: false, arn: 'arn:aws:rds:us-east-1:111122223333:snapshot:prod-orders-snap', dataClass: 'Full production database copy' },
          { id: 'snap-analytics', type: 'rds', label: 'analytics-snapshot', zone: 'edge', sg: 'sg-snap', crownJewel: true, encrypted: false, arn: 'arn:aws:rds:us-east-1:111122223333:snapshot:analytics-snap', dataClass: 'Customer analytics copy' },
          { id: 'export', type: 's3', label: 'snapshot-export-share', zone: 'edge', arn: 'arn:aws:s3:::snapshot-export-share', publicRead: true, contains: ['snap-role'] },
          { id: 'snap-role', type: 'role', label: 'snapshot-copy-role', zone: 'identity', arn: 'arn:aws:iam::111122223333:role/snapshot-copy-role' },
          { id: 'scheduler', type: 'lambda', label: 'snapshot-scheduler-fn', zone: 'compute', role: 'snap-role' },
          { id: 'ordersdb', type: 'rds', label: 'prod-orders-db', zone: 'crown', arn: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-ORDERS/*', sg: 'sg-db', crownJewel: true },
          { id: 'kms', type: 'kms', label: 'kms-master-keys', zone: 'crown', arn: 'arn:aws:kms:us-east-1:111122223333:key/master', crownJewel: true },
          { id: 'waf-api', type: 'alb', label: 'waf-protected-api', zone: 'edge', sg: 'sg-waf', decoy: true },
          { id: 'enc-snap', type: 'rds', label: 'encrypted-private-snapshot', zone: 'data', sg: 'sg-iso', decoy: true },
          { id: 'audit', type: 's3', label: 'isolated-audit-logs', zone: 'data', arn: 'arn:aws:s3:::isolated-audit-logs', publicRead: false, decoy: true }
        ],
        securityGroups: [
          { id: 'sg-snap', ingress: [{ port: 5432, cidr: '0.0.0.0/0' }] },
          { id: 'sg-db', ingress: [{ port: 5432, source: 'sg-app' }] },
          { id: 'sg-waf', ingress: [] },
          { id: 'sg-iso', ingress: [] }
        ],
        iamPolicies: [
          { role: 'snap-role', statements: [
            { Effect: 'Allow', Action: 'rds-db:connect', Resource: 'arn:aws:rds-db:us-east-1:111122223333:dbuser:db-ORDERS/*' },
            { Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:us-east-1:111122223333:key/master' }
          ] }
        ],
        links: []
      }
    }
  };

  /* ---------- attack types and per-scenario maxima ---------- */
  /* Each scenario has one attack type, chosen from its entry vector and the data it ends up reaching. The type only labels and
     explains the scenario; the numbers come from the scenario itself.
     maxRecords = breach.records and maxCost = breach.costM, the figures exposed when the attack runs to the crown jewel (ratio 1).
     Derivation: where recordsBasis names a published incident (Toyota, Capital One, Microsoft, Codecov) maxRecords is that case-study
     figure; where it says "Illustrative" it is a modeled round number sized to the data class (for example a full production database).
     maxCost is the case-study total only for Capital One ($80M OCC fine + $190M settlement). Everywhere else it is the modeled
     industry average of $4.45M (IBM Cost of a Data Breach 2023). A reactive Defend Live click exposes a smoothstep share of both. */
  var ATTACK_TYPES = {
    public_leak: { label: 'Public bucket / credential leak', vector: 'Publicly readable storage or leaked credentials give direct access to data and secrets.' },
    ssrf_imds: { label: 'SSRF to IMDSv1', vector: 'A server-side request forgery reaches the instance metadata service and steals role credentials.' },
    iam_escalation: { label: 'IAM privilege escalation', vector: 'An over-permissive identity or trust policy is chained up to administrator access.' },
    supply_chain: { label: 'Supply-chain secret theft', vector: 'Tampered pipeline or shared code runs with production credentials and reads data.' },
    ransomware: { label: 'Snapshot / ransomware extortion', vector: 'Backups and snapshots are copied or destroyed to extort the owner.' },
    db_exfil: { label: 'Database exfiltration', vector: 'A database or its snapshot is copied out whole.' },
    none: { label: 'No viable attack', vector: 'Reference design with no open path.' }
  };
  var PRESET_ATTACK = { s3rds: 'public_leak', passrole: 'iam_escalation', hardened: 'none', azure: 'public_leak', eks: 'public_leak', cicd: 'supply_chain',
    confused: 'iam_escalation', ransom: 'ransomware', ssrf: 'ssrf_imds', rollback: 'iam_escalation', layer: 'supply_chain', snapshot: 'db_exfil' };

  /* { type, label, vector, maxRecords, maxCost (USD millions), recordsSource, costSource } for a preset key. */
  function attackProfile(key) {
    var p = PRESETS[key], b = p && p.breach ? p.breach : {}, t = PRESET_ATTACK[key] || 'none', at = ATTACK_TYPES[t];
    return { type: t, label: at.label, vector: at.vector, maxRecords: Number(b.records) || 0, maxCost: Number(b.costM) || 0,
      recordsSource: /^Illustrative/.test(b.recordsBasis || '') || t === 'none' ? 'modeled' : 'case-study',
      costSource: b.costBasis === AVG_COST || t === 'none' ? 'modeled' : 'case-study' };
  }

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
      if (n.zone !== undefined && !ZONES[n.zone]) return 'nodes[' + i + '] has unknown zone "' + n.zone + '". Use one of: ' + ZONE_ORDER.join(', ') + '.';
    }
    var lists = ['securityGroups', 'iamPolicies', 'links', 'roleAssignments'];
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
    var ras = d.roleAssignments || [];
    for (var r = 0; r < ras.length; r++) {
      if (!ras[r] || !ids[ras[r].principal]) return 'roleAssignments[' + r + '] references unknown principal "' + (ras[r] && ras[r].principal) + '".';
      if (!ras[r].role || !ras[r].scope) return 'roleAssignments[' + r + '] needs "role" and "scope".';
    }
    return null;
  }

  /* IMDSv2 enforced (session tokens required): metadata credential theft no longer yields the instance role. */
  function imdsRequired(n) { return !!(n && n.metadataOptions && n.metadataOptions.httpTokens === 'required'); }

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
      if (n.type === 'azure-blob' && (n.publicAccess === 'blob' || n.publicAccess === 'container')) add('internet', n.id, 'public-blob', 'anonymous blob read', 16);
      // Workload -> role credentials
      if (n.role && byId[n.role] && !imdsRequired(n)) add(n.id, n.role, 'assume', 'instance creds', 10);
      if (n.identity && byId[n.identity]) add(n.id, n.identity, 'assume', 'managed identity token', 10);
      if (n.serviceAccount && byId[n.serviceAccount]) add(n.id, n.serviceAccount, 'irsa', 'IRSA token', 12);
      // Credentials stored in objects
      arr(n.contains).forEach(function (r) { if (byId[r]) add(n.id, r, 'leaked-creds', 'creds in objects', 16); });
    });

    // IAM derived edges
    nodes.filter(function (n) { return n.type === 'role' || n.type === 'k8s-sa'; }).forEach(function (r) {
      nodes.forEach(function (t) {
        if (t.id === r.id || t.id === 'internet') return;
        if (t.type === 'role' && t.privileged && iamAllows(pol, r.id, 'iam:AttachRolePolicy', t)) {
          add(r.id, t.id, 'attach-policy', 'iam:AttachRolePolicy', wildcardUse(pol, r.id, 'iam:AttachRolePolicy', t) ? 26 : 22);
        }
        if (t.type === 'role' && t.privileged && iamAllows(pol, r.id, 'iam:SetDefaultPolicyVersion', t)) {
          add(r.id, t.id, 'attach-policy', 'iam:SetDefaultPolicyVersion', 24);
        }
        if (t.type === 'role' && t.privileged && iamAllows(pol, r.id, 'iam:PassRole', t)) {
          var wild = wildcardUse(pol, r.id, 'iam:PassRole', t);
          add(r.id, t.id, 'passrole', wild ? 'iam:PassRole on *' : 'iam:PassRole', wild ? 24 : 18);
        } else if (t.type === 'role' && iamAllows(pol, r.id, 'sts:AssumeRole', t)) {
          add(r.id, t.id, 'assume-role', 'sts:AssumeRole', 14);
        } else if (t.type === 'rds' && (iamAllows(pol, r.id, 'rds-db:connect', t) || iamAllows(pol, r.id, 'rds:*', t))) {
          add(r.id, t.id, 'iam-data', wildcardUse(pol, r.id, 'rds-db:connect', t) ? 'rds-db:connect (wildcard)' : 'rds-db:connect', wildcardUse(pol, r.id, 'rds-db:connect', t) ? 22 : 16);
        } else if (t.type === 's3' && iamAllows(pol, r.id, 's3:GetObject', t)) {
          add(r.id, t.id, 'iam-data', 's3:GetObject', 14);
        } else if (t.type === 'kms' && iamAllows(pol, r.id, 'kms:Decrypt', t)) {
          add(r.id, t.id, 'iam-data', 'kms:Decrypt', 18);
        }
      });
    });

    // Azure RBAC role assignments: principal -> scoped resource
    var RBAC_STRONG = ['Owner', 'Contributor', 'Key Vault Administrator'];
    var RBAC_GRANTING = RBAC_STRONG.concat(['Key Vault Secrets User', 'Key Vault Secrets Officer', 'Key Vault Reader']);
    arr(d.roleAssignments).forEach(function (ra) {
      if (!byId[ra.principal] || RBAC_GRANTING.indexOf(ra.role) < 0) return;
      nodes.forEach(function (t) {
        if (t.id === ra.principal || t.id === 'internet' || t.type !== 'keyvault') return;
        if (!(ra.scope === t.id || ra.scope === '*' || (t.arn && globMatch(ra.scope, t.arn)))) return;
        add(ra.principal, t.id, 'rbac', ra.role + ' (Azure RBAC)', RBAC_STRONG.indexOf(ra.role) >= 0 ? 22 : 16, { role: ra.role, scope: ra.scope, principal: ra.principal });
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

    var provider = d.provider;
    if (!provider) provider = nodes.some(function (n) { return n.provider === 'azure' || /^(azure|keyvault)/.test(n.type); }) ? 'azure'
      : nodes.some(function (n) { return n.provider === 'k8s' || /^k8s/.test(n.type); }) ? 'k8s' : 'aws';
    return { nodes: nodes, edges: edges, byId: byId, name: d.name || 'Untitled architecture', provider: provider };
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
    /* Soft knee: exact up to 60, then a smooth curve toward 100 so dense graphs never saturate and severing always lowers the score. */
    if (score > 60) score = 60 + 40 * (1 - Math.exp(-(score - 60) / 120));
    score = Math.min(100, Math.round(score));
    // exploitable edges before any severing, used to know which edges are "vulnerable"
    var base = findPaths(graph, {});
    var vuln = {};
    base.forEach(function (p) { p.forEach(function (e) { vuln[e.id] = true; }); });
    return { paths: paths, hot: hot, vuln: vuln, score: score, choke: chokePoints(graph, paths) };
  }

  /* Betweenness style choke points over the open attack paths. */
  function chokePoints(graph, paths) {
    var nodeCount = {}, edgeCount = {};
    paths.forEach(function (p) {
      var seen = {};
      p.forEach(function (e, i) {
        edgeCount[e.id] = (edgeCount[e.id] || 0) + 1;
        var n = graph.byId[e.to];
        if (i < p.length - 1 && n && !n.crownJewel && n.type !== 'internet' && !seen[n.id]) {
          seen[n.id] = true; nodeCount[n.id] = (nodeCount[n.id] || 0) + 1;
        }
      });
    });
    var total = paths.length;
    var nodes = Object.keys(nodeCount).map(function (id) {
      return { id: id, label: graph.byId[id].label, count: nodeCount[id], betweenness: Math.round(100 * nodeCount[id] / total) / 100, critical: false, pathsEliminated: nodeCount[id] };
    }).sort(function (a, b) { return b.count - a.count || (a.id < b.id ? -1 : 1); });
    var max = nodes.length ? nodes[0].count : 0;
    nodes.forEach(function (n) { n.critical = max > 0 && n.count === max; });
    var edges = Object.keys(edgeCount).map(function (id) { return { id: id, count: edgeCount[id] }; })
      .sort(function (a, b) { return b.count - a.count || (a.id < b.id ? -1 : 1); });
    return { nodes: nodes, edges: edges, top: nodes.filter(function (n) { return n.critical; }).map(function (n) { return n.id; }), totalPaths: total };
  }

  /* ---------- path metadata ---------- */
  var DATA_CLASS = { rds: 'Relational customer data', s3: 'Object storage data', keyvault: 'Secrets, keys and certificates', kms: 'Encryption keys', role: 'Administrative control plane', 'azure-blob': 'Object storage data' };

  function describePath(path, graph) {
    var sum = 0, wildcard = false;
    path.forEach(function (e) { sum += e.weight; if (/wildcard|on \*/.test(e.label)) wildcard = true; });
    var first = path[0];
    var openFirst = !!first && first.from === 'internet';
    var rating = sum >= 70 || (wildcard && sum >= 55) ? 'Critical' : sum >= 50 ? 'High' : sum >= 30 ? 'Medium' : 'Low';
    if (!openFirst && rating !== 'Low') rating = rating === 'Critical' ? 'High' : rating === 'High' ? 'Medium' : 'Low';
    var last = graph.byId[path[path.length - 1].to];
    return {
      hopCount: path.length, weightSum: sum, exploitability: rating, openToInternet: openFirst, wildcard: wildcard,
      blastRadius: { crownJewel: last.label, crownJewelId: last.id, nodesCompromised: path.length, dataClass: last.dataClass || DATA_CLASS[last.type] || 'Sensitive data' }
    };
  }

  /* ---------- MITRE ATT&CK (Cloud matrix / Enterprise) ---------- */
  var MITRE = {
    'T1530': { id: 'T1530', name: 'Data from Cloud Storage', tactic: 'Collection' },
    'T1552.005': { id: 'T1552.005', name: 'Unsecured Credentials: Cloud Instance Metadata API', tactic: 'Credential Access' },
    'T1552.001': { id: 'T1552.001', name: 'Unsecured Credentials: Credentials In Files', tactic: 'Credential Access' },
    'T1078.004': { id: 'T1078.004', name: 'Valid Accounts: Cloud Accounts', tactic: 'Initial Access, Persistence, Privilege Escalation, Defense Evasion' },
    'T1098.003': { id: 'T1098.003', name: 'Account Manipulation: Additional Cloud Roles', tactic: 'Persistence, Privilege Escalation' },
    'T1190': { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
    'T1133': { id: 'T1133', name: 'External Remote Services', tactic: 'Initial Access, Persistence' },
    'T1021': { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
    'T1555.006': { id: 'T1555.006', name: 'Credentials from Password Stores: Cloud Secrets Management Stores', tactic: 'Credential Access' }
  };

  function mitreIds(edge, graph) {
    var to = graph.byId[edge.to];
    switch (edge.kind) {
      case 'public-s3': case 'public-blob': return ['T1530'];
      case 'leaked-creds': return ['T1552.001', 'T1078.004'];
      case 'assume': return ['T1552.005', 'T1078.004'];
      case 'assume-role': case 'irsa': return ['T1078.004'];
      case 'passrole': return ['T1078.004', 'T1098.003'];
      case 'attach-policy': return ['T1098.003'];
      case 'open-sg': return [22, 3389].indexOf(Number(edge.port)) >= 0 ? ['T1133'] : ['T1190'];
      case 'network': return ['T1021'];
      case 'iam-data': return to && to.type === 's3' ? ['T1530'] : ['T1078.004'];
      case 'rbac': return ['T1555.006', 'T1078.004'];
    }
    return [];
  }

  function mitreFor(edge, graph) { return mitreIds(edge, graph).map(function (id) { return MITRE[id]; }); }

  /* ---------- compliance mapping ---------- */
  var CIS_AWS = 'CIS AWS Foundations', CIS_AZ = 'CIS Azure Foundations', CIS_EKS = 'CIS Amazon EKS', NIST = 'NIST SP 800-53', SOC2 = 'SOC 2 Type II';
  function C(f, c, t) { return { framework: f, control: c, title: t }; }
  var COMPLIANCE = {
    'public-s3': [C(CIS_AWS, '2.1.4', 'Ensure S3 Block Public Access is enabled'), C(NIST, 'AC-3', 'Access Enforcement'), C(NIST, 'SC-7', 'Boundary Protection'), C(SOC2, 'CC6.1', 'Logical access security')],
    'public-blob': [C(CIS_AZ, '3.7', 'Ensure public access level is disabled for storage containers'), C(NIST, 'AC-3', 'Access Enforcement'), C(NIST, 'SC-7', 'Boundary Protection'), C(SOC2, 'CC6.1', 'Logical access security')],
    'open-sg': [C(CIS_AWS, '5.2', 'No security group allows ingress from 0.0.0.0/0 to remote server administration ports'), C(NIST, 'SC-7', 'Boundary Protection'), C(SOC2, 'CC6.6', 'Boundary protection against external threats')],
    'network': [C(NIST, 'SC-7', 'Boundary Protection'), C(SOC2, 'CC6.6', 'Boundary protection against external threats')],
    'leaked-creds': [C(CIS_AWS, '1.14', 'Ensure access keys are rotated every 90 days or less'), C(NIST, 'IA-5', 'Authenticator Management'), C(NIST, 'SC-12', 'Cryptographic Key Establishment and Management'), C(SOC2, 'CC6.1', 'Logical access security')],
    'assume': [C(CIS_AWS, '5.6', 'Ensure EC2 Metadata Service only allows IMDSv2'), C(NIST, 'AC-6', 'Least Privilege'), C(SOC2, 'CC6.3', 'Role based access and least privilege')],
    'passrole': [C(CIS_AWS, '1.16', 'Ensure IAM policies that allow full *:* administrative privileges are not attached'), C(NIST, 'AC-6', 'Least Privilege'), C(SOC2, 'CC6.3', 'Role based access and least privilege')],
    'assume-role': [C(NIST, 'AC-6', 'Least Privilege'), C(NIST, 'AC-2', 'Account Management'), C(SOC2, 'CC6.3', 'Role based access and least privilege')],
    'iam-data': [C(CIS_AWS, '1.16', 'Ensure IAM policies that allow full *:* administrative privileges are not attached'), C(NIST, 'AC-6', 'Least Privilege'), C(SOC2, 'CC6.3', 'Role based access and least privilege')],
    'attach-policy': [C(CIS_AWS, '1.16', 'Ensure IAM policies that allow full *:* administrative privileges are not attached'), C(NIST, 'AC-6', 'Least Privilege'), C(SOC2, 'CC6.3', 'Role based access and least privilege'), C(SOC2, 'CC7.1', 'Detection of configuration changes')],
    'irsa': [C(CIS_EKS, '4.1.5', 'Ensure default service accounts are not actively used'), C(NIST, 'AC-6', 'Least Privilege'), C(SOC2, 'CC6.3', 'Role based access and least privilege')],
    'rbac': [C(CIS_AZ, '8.5', 'Enable role based access control for Azure Key Vault'), C(NIST, 'AC-6', 'Least Privilege'), C(NIST, 'SC-12', 'Cryptographic Key Establishment and Management'), C(SOC2, 'CC6.3', 'Role based access and least privilege')]
  };

  function isAdminPort(port) { return [22, 3389].indexOf(Number(port)) >= 0 || port === 'all' || port === '-1'; }

  function mapCompliance(graph, analysis, severed) {
    severed = severed || {};
    var out = {}, order = [];
    graph.edges.forEach(function (e) {
      if (!analysis.vuln[e.id]) return;
      (COMPLIANCE[e.kind] || []).forEach(function (c) {
        if (e.kind === 'open-sg' && c.framework === CIS_AWS && c.control === '5.2' && !isAdminPort(e.port)) return;
        var key = c.framework + '|' + c.control;
        if (!out[key]) { out[key] = { framework: c.framework, control: c.control, title: c.title, status: 'REMEDIATED', edges: [] }; order.push(key); }
        out[key].edges.push(e.id);
        if (!severed[e.id]) out[key].status = 'GAP';
      });
    });
    return order.map(function (k) { return out[k]; }).sort(function (a, b) {
      return a.framework < b.framework ? -1 : a.framework > b.framework ? 1 : a.control < b.control ? -1 : a.control > b.control ? 1 : 0;
    });
  }

  /* ---------- hardened fixes ---------- */
  /* 'all' (or -1) means every port and protocol: protocol -1 with no port range. */
  function isAllPorts(port) { return port === 'all' || port === '-1' || port === -1; }
  function sgRule(edge, extra) {
    var o = isAllPorts(edge.port) ? { IpProtocol: '-1' } : { IpProtocol: 'tcp', FromPort: Number(edge.port) || 0, ToPort: Number(edge.port) || 0 };
    for (var k in extra) o[k] = extra[k];
    return o;
  }

  function fixFor(edge, graph) {
    var to = graph.byId[edge.to], from = graph.byId[edge.from];
    switch (edge.kind) {
      case 'open-sg':
        return { Description: 'Remove public ingress; admit only the load balancer SG', SecurityGroup: edge.sgId,
          RevokeSecurityGroupIngress: [sgRule(edge, { CidrIp: '0.0.0.0/0' })],
          AuthorizeSecurityGroupIngress: [sgRule(edge, { UserIdGroupPairs: [{ GroupId: 'sg-load-balancer' }] })],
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
            : to.type === 'kms'
            ? { Effect: 'Allow', Action: 'kms:Decrypt', Resource: to.arn || 'arn:aws:kms:REGION:ACCOUNT:key/KEY_ID', Condition: { StringEquals: { 'kms:ViaService': 's3.REGION.amazonaws.com' } } }
            : { Effect: 'Allow', Action: 's3:GetObject', Resource: (to.arn || 'arn:aws:s3:::bucket') + '/app-prefix/*' }] } };
      case 'network':
        return { Description: 'Allow ' + to.label + ' only from the exact upstream SG', SecurityGroup: edge.sgId,
          RevokeSecurityGroupIngress: edge.broad ? [{ IpProtocol: 'tcp', Note: 'Remove CIDR based rules' }] : [],
          AuthorizeSecurityGroupIngress: [sgRule(edge, { UserIdGroupPairs: [{ GroupId: from.sg || 'sg-upstream' }] })],
          Note: 'Add a NACL deny and VPC endpoint policy to isolate the data tier.' };
      case 'public-blob':
        return { Description: 'Disable anonymous access on container ' + to.label, Container: to.label, properties: { publicAccess: 'None' },
          StorageAccount: { allowBlobPublicAccess: false }, Note: 'Use SAS tokens or Entra ID auth for legitimate readers.' };
      case 'irsa':
        return { Description: 'Stop token theft from ' + from.label, ServiceAccount: { automountServiceAccountToken: false },
          TrustPolicyCondition: { StringEquals: { 'oidc.eks.REGION.amazonaws.com/id/CLUSTER:sub': 'system:serviceaccount:NAMESPACE:' + to.label, 'oidc.eks.REGION.amazonaws.com/id/CLUSTER:aud': 'sts.amazonaws.com' } },
          Note: 'Bind one narrowly scoped role per service account and enforce Pod Security Standards (restricted).' };
      case 'attach-policy':
        return { Description: 'Deny iam:AttachRolePolicy on ' + to.label + ' and cap ' + from.label + ' with a permissions boundary', Policy: { Version: '2012-10-17', Statement: [
          { Effect: 'Deny', Action: ['iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:UpdateAssumeRolePolicy'], Resource: to.arn || 'arn:aws:iam::ACCOUNT:role/admin-role' }] },
          PermissionsBoundary: 'arn:aws:iam::ACCOUNT:policy/workload-boundary' };
      case 'rbac':
        return { Description: 'Replace ' + edge.role + ' with a scoped data-plane role on ' + to.label, RoleDefinition: { Name: 'Key Vault Secret Reader (scoped)', IsCustom: true, Actions: [],
          DataActions: ['Microsoft.KeyVault/vaults/secrets/getSecret/action'], AssignableScopes: [to.arn || edge.scope] },
          RemoveAssignment: { principal: from.label, role: edge.role, scope: to.arn || edge.scope }, Note: 'Prefer Key Vault firewall plus private endpoints.' };
    }
    return { Description: 'Review this edge' };
  }

  /* ---------- 3-format remediation: Cloud Policy JSON, Terraform HCL, CLI ---------- */
  function tfName(s) { return String(s).replace(/[^a-zA-Z0-9_]/g, '_'); }
  function shq(o) { return "'" + JSON.stringify(o) + "'"; }
  function pj(o) { return JSON.stringify(o, null, 2); }

  function remediateEdge(edge, graph) {
    var to = graph.byId[edge.to], from = graph.byId[edge.from];
    var f = fixFor(edge, graph), tn = tfName(to.id), fn = tfName(from.id), port = Number(edge.port) || 0;
    var all = isAllPorts(edge.port);
    var tfProto = all ? '  ip_protocol                  = "-1"\n' : '  ip_protocol                  = "tcp"\n  from_port                    = ' + port + '\n  to_port                      = ' + port + '\n';
    var cliPort = all ? '--protocol all' : '--protocol tcp --port ' + port;
    var tf = '', cli = '';
    switch (edge.kind) {
      case 'open-sg':
        tf = '# Remove the 0.0.0.0/0 rule from ' + edge.sgId + ' and admit only the load balancer\nresource "aws_vpc_security_group_ingress_rule" "' + tn + '_from_lb" {\n  security_group_id            = "' + edge.sgId + '"\n  referenced_security_group_id = "sg-load-balancer"\n' + tfProto + '}\n';
        cli = 'aws ec2 revoke-security-group-ingress --group-id ' + edge.sgId + ' ' + cliPort + ' --cidr 0.0.0.0/0';
        break;
      case 'network':
        tf = 'resource "aws_vpc_security_group_ingress_rule" "' + tn + '_from_' + fn + '" {\n  security_group_id            = "' + edge.sgId + '"\n  referenced_security_group_id = "' + (from.sg || 'sg-upstream') + '"\n' + tfProto + '}\n';
        cli = 'aws ec2 revoke-security-group-ingress --group-id ' + edge.sgId + ' ' + cliPort + ' --cidr 10.0.0.0/16\naws ec2 authorize-security-group-ingress --group-id ' + edge.sgId + ' ' + cliPort + ' --source-group ' + (from.sg || 'sg-upstream');
        break;
      case 'public-s3':
        tf = 'resource "aws_s3_bucket_public_access_block" "' + tn + '" {\n  bucket                  = "' + to.label + '"\n  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = true\n  restrict_public_buckets = true\n}\n';
        cli = 'aws s3api put-public-access-block --bucket ' + to.label + ' --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true';
        break;
      case 'leaked-creds':
        tf = 'resource "aws_secretsmanager_secret" "' + tfName(to.id) + '_credentials" {\n  name        = "' + to.label + '/credentials"\n  description = "Replaces credentials stored in ' + from.label + '"\n}\n\nresource "aws_s3_bucket_policy" "' + fn + '_deny_secrets" {\n  bucket = "' + from.label + '"\n  policy = jsonencode(' + pj(f.BucketPolicyAddStatement ? { Version: '2012-10-17', Statement: [f.BucketPolicyAddStatement] } : {}) + ')\n}\n';
        cli = 'aws s3 rm s3://' + from.label + '/secrets/ --recursive\naws iam list-access-keys --user-name ' + to.label + '\naws iam update-access-key --user-name ' + to.label + ' --access-key-id AKIAEXAMPLEKEYID --status Inactive';
        break;
      case 'assume':
        tf = 'resource "aws_launch_template" "' + fn + '_imdsv2" {\n  name = "' + from.label + '-imdsv2"\n  metadata_options {\n    http_endpoint               = "enabled"\n    http_tokens                 = "required"\n    http_put_response_hop_limit = 1\n  }\n}\n';
        cli = 'aws ec2 modify-instance-metadata-options --instance-id i-0123456789abcdef0 --http-tokens required --http-put-response-hop-limit 1 --http-endpoint enabled';
        if (to.type === 'azure-identity') {
          tf = 'resource "azurerm_user_assigned_identity" "' + tn + '_scoped" {\n  name                = "' + to.label + '-scoped"\n  resource_group_name = "prod"\n  location            = "eastus"\n}\n';
          cli = 'az vm identity remove --name ' + from.label + ' --resource-group prod --identities ' + to.label;
        }
        break;
      case 'passrole':
        tf = 'resource "aws_iam_policy" "' + fn + '_scoped_passrole" {\n  name   = "' + from.label + '-scoped-passrole"\n  policy = jsonencode(' + pj(f.Policy) + ')\n}\n';
        cli = 'aws iam put-role-policy --role-name ' + from.label + ' --policy-name DenyPassRoleAdmin --policy-document ' + shq({ Version: '2012-10-17', Statement: [{ Effect: 'Deny', Action: 'iam:PassRole', Resource: to.arn || '*' }] });
        break;
      case 'assume-role':
        tf = 'resource "aws_iam_role" "' + tn + '" {\n  name               = "' + to.label + '"\n  assume_role_policy = jsonencode(' + pj(f.AssumeRolePolicyDocument) + ')\n}\n';
        cli = 'aws iam update-assume-role-policy --role-name ' + to.label + ' --policy-document ' + shq(f.AssumeRolePolicyDocument);
        break;
      case 'iam-data':
        tf = 'resource "aws_iam_policy" "' + fn + '_least_privilege_' + tn + '" {\n  name   = "' + from.label + '-least-privilege"\n  policy = jsonencode(' + pj(f.Policy) + ')\n}\n';
        cli = 'aws iam put-role-policy --role-name ' + from.label + ' --policy-name LeastPrivilegeData --policy-document ' + shq(f.Policy);
        break;
      case 'public-blob':
        tf = 'resource "azurerm_storage_container" "' + tn + '" {\n  name                  = "' + to.label + '"\n  storage_account_name  = "STORAGE_ACCOUNT"\n  container_access_type = "private"\n}\n';
        cli = 'az storage container set-permission --name ' + to.label + ' --account-name STORAGE_ACCOUNT --public-access off\naz storage account update --name STORAGE_ACCOUNT --allow-blob-public-access false';
        break;
      case 'rbac':
        tf = 'resource "azurerm_role_definition" "' + tn + '_secret_reader" {\n  name        = "Key Vault Secret Reader (scoped)"\n  scope       = "' + (to.arn || edge.scope) + '"\n  description = "Replaces ' + edge.role + ' for ' + from.label + '"\n  permissions {\n    actions      = []\n    data_actions = ["Microsoft.KeyVault/vaults/secrets/getSecret/action"]\n  }\n  assignable_scopes = ["' + (to.arn || edge.scope) + '"]\n}\n';
        cli = 'az role assignment delete --assignee ' + from.label + ' --role "' + edge.role + '" --scope ' + (to.arn || edge.scope);
        break;
      case 'irsa':
        tf = 'resource "kubernetes_service_account_v1" "' + tn + '" {\n  metadata {\n    name      = "' + to.label + '"\n    namespace = "default"\n  }\n  automount_service_account_token = false\n}\n';
        cli = 'kubectl patch serviceaccount ' + to.label + ' -p \'{"automountServiceAccountToken": false}\'\nkubectl delete pod ' + from.label + ' --grace-period=0 --force';
        break;
      case 'attach-policy':
        tf = 'resource "aws_iam_policy" "' + fn + '_deny_attach" {\n  name   = "' + from.label + '-deny-attach-role-policy"\n  policy = jsonencode(' + pj(f.Policy) + ')\n}\n\nresource "aws_iam_role_policy_attachment" "' + fn + '_deny_attach" {\n  role       = "' + from.label + '"\n  policy_arn = aws_iam_policy.' + fn + '_deny_attach.arn\n}\n';
        cli = 'aws iam put-role-policy --role-name ' + from.label + ' --policy-name DenyAttachRolePolicy --policy-document ' + shq(f.Policy) + '\naws iam detach-role-policy --role-name ' + to.label + ' --policy-arn arn:aws:iam::aws:policy/AdministratorAccess';
        break;
      default:
        tf = '# No Terraform template for edge kind ' + edge.kind + '\n';
        cli = '# Review ' + edge.id;
    }
    return { json: pj(f), terraform: tf, cli: cli };
  }

  /* Edge or node. For nodes, concatenates exploitable edges (all incident edges when no analysis is given). */
  function remediation(target, graph, analysis) {
    if (target && target.kind) return remediateEdge(target, graph);
    var edges = graph.edges.filter(function (e) {
      return (e.from === target.id || e.to === target.id) && (!analysis || analysis.vuln[e.id]);
    });
    var parts = edges.map(function (e) { return { e: e, r: remediateEdge(e, graph) }; });
    function join(key, c) { return parts.map(function (p) { return c + ' ' + p.e.from + ' -> ' + p.e.to + ' (' + p.e.kind + ')\n' + p.r[key]; }).join('\n'); }
    return { json: pj({ Description: 'Fixes for ' + target.label, Fixes: parts.map(function (p) { return { Edge: p.e.from + ' -> ' + p.e.to, Fix: JSON.parse(p.r.json) }; }) }), terraform: join('terraform', '#'), cli: join('cli', '#') };
  }

  /* ---------- attack simulation events ---------- */
  var SIM = {
    'public-s3': { svc: 's3', name: 's3:ListObjects', mitre: 'T1530', cli: function (e, f, t) { return 'aws s3 ls s3://' + t.label + ' --no-sign-request'; } },
    'public-blob': { name: 'ListBlobs', mitre: 'T1530', cli: function (e, f, t) { return 'az storage blob list --container-name ' + t.label + ' --account-name STORAGE_ACCOUNT --auth-mode login'; } },
    'leaked-creds': { svc: 's3', name: 's3:GetObject', mitre: 'T1552.001', cli: function (e, f, t) { return 'aws s3 cp s3://' + f.label + '/secrets/credentials.json - '; } },
    'assume': { svc: 'sts', name: 'sts:AssumeRole', mitre: 'T1552.005', cli: function (e, f, t) { return t.type === 'azure-identity' ? 'curl -H Metadata:true "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net"' : 'curl http://169.254.169.254/latest/meta-data/iam/security-credentials/' + t.label; } },
    'assume-role': { svc: 'sts', name: 'sts:AssumeRole', mitre: 'T1078.004', cli: function (e, f, t) { return 'aws sts assume-role --role-arn ' + (t.arn || 'arn:aws:iam::ACCOUNT:role/' + t.label) + ' --role-session-name pentest'; } },
    'passrole': { svc: 'iam', name: 'iam:PassRole', mitre: 'T1098.003', cli: function (e, f, t) { return 'aws ec2 run-instances --image-id ami-0abcdef1234567890 --instance-type t3.micro --iam-instance-profile Name=' + t.label; } },
    'attach-policy': { svc: 'iam', name: 'AttachRolePolicy', mitre: 'T1098.003', cli: function (e, f, t) { return 'aws iam attach-role-policy --role-name ' + t.label + ' --policy-arn arn:aws:iam::aws:policy/AdministratorAccess'; } },
    'iam-data': { name: null, mitre: 'T1530', cli: function (e, f, t) { return t.type === 's3' ? 'aws s3 sync s3://' + t.label + ' ./loot' : t.type === 'kms' ? 'aws kms decrypt --key-id ' + t.label + ' --ciphertext-blob fileb://data.enc' : 'aws rds generate-db-auth-token --hostname ' + t.label + ' --port 5432 --username app'; } },
    'open-sg': { name: 'ACCEPT', mitre: 'T1190', cli: function (e, f, t) { return 'nmap -Pn -p ' + (Number(e.port) || 443) + ' ' + t.label; } },
    'network': { name: 'ACCEPT', mitre: 'T1021', cli: function (e, f, t) { return 'nc -zv ' + t.label + ' ' + (Number(e.port) || 0); } },
    'irsa': { svc: 'sts', name: 'AssumeRoleWithWebIdentity', mitre: 'T1078.004', cli: function (e, f, t) { return 'kubectl exec ' + f.label + ' -- cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token'; } },
    'rbac': { name: 'GetSecretValue', mitre: 'T1555.006', cli: function (e, f, t) { return 'az keyvault secret list --vault-name ' + t.label + '\naz keyvault secret show --vault-name ' + t.label + ' --name db-password'; } }
  };

  var NETWORK_KINDS = ['open-sg', 'network'];

  function isAzureHop(from, to) { return /^(azure|keyvault)/.test(from.type + '') || /^(azure|keyvault)/.test(to.type + ''); }

  function simulationSource(edge, from, to) {
    var cloudOnly = ['attach-policy', 'passrole', 'assume-role', 'iam-data'].indexOf(edge.kind) >= 0;
    var azure = isAzureHop(from, to);
    var k8s = /^k8s/.test(to.type + '') || edge.kind === 'irsa';
    if (NETWORK_KINDS.indexOf(edge.kind) >= 0) return azure ? 'Azure NSG Flow Logs' : 'VPC Flow Logs';
    if (azure) return 'Azure Activity';
    if (cloudOnly || !k8s) return 'CloudTrail';
    return 'K8s Audit';
  }

  /* Azure-specific replacements for kinds whose default template is AWS flavoured */
  var SIM_AZURE = {
    'leaked-creds': { name: 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read', cli: function (e, f) { return 'az storage blob download --container-name ' + f.label + ' --account-name STORAGE_ACCOUNT --name secrets/credentials.json --file -'; } },
    'assume': { name: 'Microsoft.ManagedIdentity/userAssignedIdentities/assign/action' },
    'rbac': { name: 'Microsoft.KeyVault/vaults/secrets/getSecret/action' }
  };

  function simulationEvents(path, graph) {
    return path.map(function (e, i) {
      var from = graph.byId[e.from], to = graph.byId[e.to], m = SIM[e.kind] || { name: 'Unknown', mitre: '', cli: function () { return '# n/a'; } };
      var source = simulationSource(e, from, to);
      var az = isAzureHop(from, to) && SIM_AZURE[e.kind];
      var name = (az && az.name) || m.name || (to.type === 's3' ? 's3:GetObject' : 'rds-db:connect');
      var cli = az && az.cli ? az.cli(e, from, to) : m.cli(e, from, to);
      var svc = m.svc || (m.name ? '' : to.type === 's3' ? 's3' : 'rds-db');
      var shortName = name.replace(/^[a-z0-9-]+:/, '');
      var now = '2025-01-01T00:' + (i < 10 ? '0' + i : i) + ':00Z';
      var actor = from.id === 'internet' ? 'anonymous' : from.label;
      var srcIp = from.id === 'internet' ? '203.0.113.50' : '10.0.1.25';
      var json;
      if (source === 'CloudTrail') {
        json = { eventVersion: '1.08', eventTime: now, eventSource: (svc || name.split(':')[0] || 'aws') + '.amazonaws.com', eventName: shortName, awsRegion: 'us-east-1',
          sourceIPAddress: srcIp, userIdentity: { type: from.id === 'internet' ? 'Anonymous' : 'AssumedRole', principalId: actor },
          requestParameters: { resource: to.arn || to.label }, readOnly: /^(List|Get)/.test(shortName), simulated: true };
      } else if (source === 'Azure Activity') {
        json = { time: now, operationName: name, category: e.kind === 'rbac' ? 'Administrative' : 'Authorization', resourceId: to.arn || to.label,
          caller: actor, callerIpAddress: from.id === 'internet' ? '203.0.113.50' : '10.1.0.4', level: 'Informational', resultType: 'Success', simulated: true };
      } else if (source === 'VPC Flow Logs' || source === 'Azure NSG Flow Logs') {
        json = { version: 2, start: now, srcaddr: srcIp, dstaddr: '10.0.2.17', srcport: 49152, dstport: Number(e.port) || 0, protocol: 6, action: 'ACCEPT', 'log-status': 'OK',
          flow: from.label + ' -> ' + to.label, simulated: true };
      } else {
        json = { kind: 'Event', apiVersion: 'audit.k8s.io/v1', level: 'RequestResponse', stage: 'ResponseComplete', requestReceivedTimestamp: now,
          verb: 'create', user: { username: 'system:serviceaccount:default:' + actor }, objectRef: { resource: 'serviceaccounts', subresource: 'token', name: to.label },
          sourceIPs: ['10.0.2.17'], responseStatus: { code: 201 }, simulated: true };
      }
      return { hop: i + 1, from: from.label, to: to.label, edge: e.id, mitre: m.mitre, source: source, eventName: name, json: json, cli: cli };
    });
  }

  /* ---------- reports ---------- */
  function reportModel(state) {
    var g = state.graph, severed = state.severed || {};
    var cur = analyze(g, severed), init = analyze(g, {});
    var comp = mapCompliance(g, init, severed);
    var findings = g.edges.filter(function (e) { return init.vuln[e.id]; }).map(function (e) {
      return { id: e.id, kind: e.kind, from: g.byId[e.from].label, to: g.byId[e.to].label, label: e.label, weight: e.weight,
        status: severed[e.id] ? 'REMEDIATED' : 'OPEN', mitre: mitreFor(e, g), remediation: remediateEdge(e, g) };
    });
    return { g: g, severed: severed, cur: cur, init: init, comp: comp, findings: findings };
  }

  function pathLabels(p, g) { return ['Internet'].concat(p.map(function (e) { return g.byId[e.to].label; })); }

  function buildAuditFindings(state) {
    var m = reportModel(state), g = m.g;
    return {
      metadata: { tool: 'BlastRadius CSPM', name: g.name, provider: g.provider, preset: state.presetKey || 'custom', generatedAt: state.generatedAt || new Date().toISOString(), nodeCount: g.nodes.length, edgeCount: g.edges.length },
      initialScore: m.init.score, currentScore: m.cur.score,
      paths: m.cur.paths.map(function (p) { var d = describePath(p, g); return { route: pathLabels(p, g), hopCount: d.hopCount, exploitability: d.exploitability, blastRadius: d.blastRadius }; }),
      chokePoints: m.cur.choke,
      mitre: uniqueMitre(m.findings),
      compliance: m.comp,
      findings: m.findings
    };
  }

  function uniqueMitre(findings) {
    var seen = {}, out = [];
    findings.forEach(function (f) { f.mitre.forEach(function (t) { if (!seen[t.id]) { seen[t.id] = true; out.push(t); } }); });
    return out;
  }

  function buildExecutiveReport(state) {
    var m = reportModel(state), g = m.g, L = [];
    var gaps = m.comp.filter(function (c) { return c.status === 'GAP'; });
    var worst = m.cur.paths.map(function (p) { return describePath(p, g); });
    L.push('# BlastRadius Executive Security Report', '', '**Architecture:** ' + g.name + '  ', '**Provider:** ' + g.provider + '  ', '**Generated:** ' + (state.generatedAt || new Date().toISOString()), '');
    L.push('## Executive Summary', '');
    L.push('- Initial risk score: **' + m.init.score + '/100**', '- Current risk score: **' + m.cur.score + '/100**', '- Open attack paths: **' + m.cur.paths.length + '** (initially ' + m.init.paths.length + ')',
      '- Compliance gaps: **' + gaps.length + '** of ' + m.comp.length + ' mapped controls');
    if (m.cur.choke.top.length) L.push('- Critical choke point(s): ' + m.cur.choke.nodes.filter(function (n) { return n.critical; }).map(function (n) { return '**' + n.label + '** (severing removes ' + n.pathsEliminated + ' path' + (n.pathsEliminated === 1 ? '' : 's') + ')'; }).join(', '));
    L.push('', '## Architecture Topology', '', '| Node | Type | Provider | Crown jewel |', '|---|---|---|---|');
    g.nodes.forEach(function (n) { L.push('| ' + n.label + ' | ' + (TYPE_LABEL[n.type] || n.type) + ' | ' + (n.provider || g.provider) + ' | ' + (n.crownJewel ? 'yes' : 'no') + ' |'); });
    L.push('', '| From | To | Technique | Detail | Weight |', '|---|---|---|---|---|');
    g.edges.forEach(function (e) { L.push('| ' + g.byId[e.from].label + ' | ' + g.byId[e.to].label + ' | ' + e.kind + ' | ' + e.label + ' | ' + e.weight + ' |'); });
    L.push('', '## Attack Paths', '');
    if (!m.cur.paths.length) L.push('No route from the Internet to a crown jewel.');
    m.cur.paths.slice(0, 20).forEach(function (p, i) { var d = worst[i]; L.push((i + 1) + '. ' + pathLabels(p, g).join(' > ') + ' (hops: ' + d.hopCount + ', exploitability: ' + d.exploitability + ', data: ' + d.blastRadius.dataClass + ')'); });
    L.push('', '## MITRE ATT&CK Mapping', '', '| Technique | Name | Tactic |', '|---|---|---|');
    uniqueMitre(m.findings).forEach(function (t) { L.push('| ' + t.id + ' | ' + t.name + ' | ' + t.tactic + ' |'); });
    L.push('', '## Compliance Gaps', '', '| Framework | Control | Title | Status |', '|---|---|---|---|');
    m.comp.forEach(function (c) { L.push('| ' + c.framework + ' | ' + c.control + ' | ' + c.title + ' | ' + c.status + ' |'); });
    L.push('', '## Remediation', '');
    m.findings.forEach(function (f) {
      L.push('### ' + f.from + ' -> ' + f.to + ' (' + f.kind + ', ' + f.status + ')', '', 'Terraform:', '', '```hcl', f.remediation.terraform.replace(/\n$/, ''), '```', '', 'Policy JSON:', '', '```json', f.remediation.json, '```', '');
    });
    return L.join('\n');
  }

  function nodeFix(node, graph, analysis) {
    var edges = graph.edges.filter(function (e) { return (e.from === node.id || e.to === node.id) && analysis.vuln[e.id]; });
    return { Description: 'Fixes for ' + node.label, Fixes: edges.map(function (e) { return { Edge: e.from + ' -> ' + e.to, Fix: fixFor(e, graph) }; }) };
  }

  /* ---------- layout ---------- */
  function zoneOf(node) {
    if (!node) return 'compute';
    if (node.zone && ZONES[node.zone]) return node.zone;
    if (node.id === 'internet' || node.type === 'internet') return 'edge';
    if (node.crownJewel) return 'crown';
    if (node.type === 'alb' || node.type === 'k8s-ingress' || (node.type === 's3' && node.publicRead) || (node.type === 'azure-blob' && node.publicAccess && node.publicAccess !== 'None')) return 'edge';
    if (/^(role|azure-identity|k8s-sa|keyvault)$/.test(node.type)) return 'identity';
    if (/^(rds|s3|azure-blob|kms)$/.test(node.type)) return 'data';
    return 'compute';
  }

  var NODE_W = 136, NODE_H = 44;

  /* Zone columns left to right, nodes stacked inside their lane. Returns node positions and lane boxes. */
  function arrange(graph, W, H) {
    var present = ZONE_ORDER.filter(function (z) { return graph.nodes.some(function (n) { return zoneOf(n) === z; }); });
    var margin = 10, gap = 10, top = 46, bottom = 16, n = present.length || 1;
    var laneW = (W - 2 * margin - (n - 1) * gap) / n;
    var nb = {};
    graph.edges.forEach(function (e) { (nb[e.from] = nb[e.from] || []).push(e.to); (nb[e.to] = nb[e.to] || []).push(e.from); });
    var pos = {}, lanes = [];
    present.forEach(function (z, zi) {
      var list = graph.nodes.filter(function (nd) { return zoneOf(nd) === z; });
      var key = {};
      list.forEach(function (nd, i) {
        var ys = (nb[nd.id] || []).filter(function (id) { return pos[id]; }).map(function (id) { return pos[id].y; });
        key[nd.id] = ys.length ? ys.reduce(function (a, c) { return a + c; }, 0) / ys.length : 1e6 + i;
      });
      var idx = {}; list.forEach(function (nd, i) { idx[nd.id] = i; });
      list = list.slice().sort(function (p, q) { return key[p.id] - key[q.id] || idx[p.id] - idx[q.id]; });
      var x0 = margin + zi * (laneW + gap), avail = H - top - bottom;
      list.forEach(function (nd, i) { pos[nd.id] = { x: Math.round(x0 + laneW / 2), y: Math.round(top + avail * (i + 0.5) / list.length) }; });
      lanes.push({ zone: z, name: ZONES[z].name, subnet: ZONES[z].subnet, color: ZONES[z].color, x: Math.round(x0), y: 8, w: Math.round(laneW), h: H - 16, count: list.length });
    });
    return { pos: pos, lanes: lanes };
  }

  function layout(graph, W, H) { return arrange(graph, W, H).pos; }
  function zoneLanes(graph, W, H) { return arrange(graph, W, H).lanes; }

  /* Bounding box of node boxes and lanes, padded. */
  function graphBounds(pos, lanes) {
    var b = { minX: Infinity, minY: Infinity, maxX: -Infinity, maxY: -Infinity };
    Object.keys(pos).forEach(function (id) {
      b.minX = Math.min(b.minX, pos[id].x - NODE_W / 2); b.maxX = Math.max(b.maxX, pos[id].x + NODE_W / 2);
      b.minY = Math.min(b.minY, pos[id].y - NODE_H / 2); b.maxY = Math.max(b.maxY, pos[id].y + NODE_H / 2);
    });
    (lanes || []).forEach(function (l) {
      b.minX = Math.min(b.minX, l.x); b.maxX = Math.max(b.maxX, l.x + l.w);
      b.minY = Math.min(b.minY, l.y); b.maxY = Math.max(b.maxY, l.y + l.h);
    });
    if (b.minX === Infinity) return { minX: 0, minY: 0, maxX: 1, maxY: 1 };
    return b;
  }

  /* Pure fit: view {x,y,k} that centers bounds inside W x H. Never zooms in past 1 or out past 0.3. */
  function fitView(bounds, W, H, pad, maxK) {
    pad = pad === undefined ? 6 : pad;
    var bw = Math.max(1, bounds.maxX - bounds.minX), bh = Math.max(1, bounds.maxY - bounds.minY);
    var k = Math.max(0.3, Math.min(maxK || 1, (W - 2 * pad) / bw, (H - 2 * pad) / bh));
    return { x: (W - bw * k) / 2 - bounds.minX * k, y: (H - bh * k) / 2 - bounds.minY * k, k: k };
  }

  /* Nodes reachable from nodeId over open (unsevered) edges, excluding itself. */
  function downstreamCount(graph, nodeId, severed) {
    severed = severed || {};
    var adj = {}, seen = {}, q = [nodeId], count = 0;
    graph.edges.forEach(function (e) { if (!severed[e.id]) (adj[e.from] = adj[e.from] || []).push(e.to); });
    seen[nodeId] = true;
    while (q.length) {
      (adj[q.shift()] || []).forEach(function (t) { if (!seen[t]) { seen[t] = true; count++; q.push(t); } });
    }
    return count;
  }

  /* How hard it is to get into a node: driven by the cheapest open incoming edge from a reachable node. */
  function exploitDifficulty(graph, nodeId, severed) {
    severed = severed || {};
    if (nodeId === 'internet') return 'N/A';
    var adj = {}, reach = { internet: true }, q = ['internet'];
    graph.edges.forEach(function (e) { if (!severed[e.id]) (adj[e.from] = adj[e.from] || []).push(e.to); });
    while (q.length) { (adj[q.shift()] || []).forEach(function (t) { if (!reach[t]) { reach[t] = true; q.push(t); } }); }
    if (!reach[nodeId]) return 'Hardened';
    var best = Infinity;
    graph.edges.forEach(function (e) { if (!severed[e.id] && e.to === nodeId && reach[e.from]) best = Math.min(best, e.weight); });
    return best >= 20 ? 'Trivial' : best >= 16 ? 'Easy' : best >= 12 ? 'Moderate' : 'Hard';
  }

  /* Content of the hover tooltip card. */
  function nodeInspector(graph, nodeId, severed) {
    var n = graph.byId[nodeId];
    if (!n) return null;
    var z = ZONES[zoneOf(n)];
    return { id: n.id, title: n.label, icon: TYPE_ICON[n.type] || '\u25A0', type: TYPE_LABEL[n.type] || n.type, zone: z.name, subnet: z.subnet,
      downstream: downstreamCount(graph, n.id, severed), difficulty: exploitDifficulty(graph, n.id, severed), crownJewel: !!n.crownJewel, decoy: !!n.decoy };
  }

  function decoyNodes(graph) { return graph.nodes.filter(function (n) { return n.decoy; }).map(function (n) { return n.id; }); }

  /* ---------- real-world breach case studies (publicly reported facts only) ---------- */
  var CASE_STUDIES = {
    s3rds: {
      name: 'Accenture Unsecured S3 Buckets (with Toyota T-Connect as a related case)', year: '2017',
      badges: ['Public cloud storage', 'Exposed credentials and keys', 'No fine publicly reported'],
      whatHappened: 'Security researchers at UpGuard found four Amazon S3 buckets belonging to Accenture that anyone on the Internet could read. They held credentials, secret keys and other sensitive data. Anyone who found the bucket address could download the files, and the keys inside opened more doors. A related case: in 2022 Toyota said a contractor had published source code containing an access key to a data server on a public GitHub repository, which exposed about 296,000 customer records. That was a public code repository, not an S3 bucket, but the failure is the same: a secret left where the public can read it.',
      impact: 'UpGuard reported roughly 137GB of data in the exposed Accenture buckets. No regulatory fine has been publicly reported for either incident. Toyota reported about 296,000 customer records potentially exposed.',
      lesson: 'Never store keys in publicly readable storage, and turn on S3 Block Public Access for every bucket.',
      fidelity: 'Analogical match: the simulation shows a public bucket holding a role credential, as in the Accenture buckets. The Toyota case involved a public code repository instead.'
    },
    passrole: {
      name: 'Capital One Cloud Data Breach', year: 'July 2019',
      badges: ['SSRF', 'EC2 metadata role theft', '$270M+ total cost', '~106M people'],
      whatHappened: 'An attacker exploited a misconfigured web application firewall running on an EC2 instance using server-side request forgery (SSRF). That made the server call its own instance metadata service, which handed over temporary credentials for the attached IAM role. The role was allowed to list and read S3 buckets, so the attacker copied the data out.',
      impact: 'About 106 million people in the US and Canada were affected. The US Office of the Comptroller of the Currency fined Capital One $80M in 2020, and the company agreed to a $190M class action settlement. Together that is $270M+ before other costs.',
      lesson: 'Enforce IMDSv2 and give every instance role the smallest permissions it needs.',
      fidelity: 'Analogical match: the simulation uses an exposed admin port and an iam:PassRole escalation, while Capital One used SSRF. Both end in stolen instance role power.'
    },
    hardened: {
      name: 'Zero-Trust Reference Architecture', year: 'Reference design',
      badges: ['Reference design, no breach', 'IMDSv2', 'Private subnets', 'Least-privilege IAM'],
      whatHappened: 'This is not a breach. It is a design that blocks the common cloud attack chain. Only the load balancer faces the Internet, the app and database sit in private subnets and accept traffic only from the layer in front of them, IMDSv2 stops simple metadata theft, and IAM policies deny risky actions such as iam:PassRole.',
      impact: 'No breach and no loss. The score is 0 because no route exists from the Internet to the crown jewel.',
      lesson: 'Layered, least-privilege design removes the paths attackers rely on to move sideways.',
      fidelity: 'Reference design, not a real incident.'
    },
    azure: {
      name: 'Microsoft AI Research Azure SAS Token Exposure', year: '2023',
      badges: ['Over-permissive SAS token', 'Public GitHub repo', '38TB exposed', 'No fine publicly reported'],
      whatHappened: 'Wiz researchers found that Microsoft AI researchers had shared a link in a public GitHub repository containing an Azure Storage SAS token. The token was far too permissive and valid for a very long time, so it granted access to an entire storage account rather than a few files.',
      impact: 'About 38TB of data was exposed, including employee workstation backups, secrets, private keys and more than 30,000 internal Microsoft Teams messages. No fine has been publicly reported.',
      lesson: 'Scope SAS tokens to one container with a short expiry, or use Entra ID access instead.',
      fidelity: 'Analogical match: the simulation uses a public blob container that leads to a managed identity and Key Vault, while the real case was a leaked SAS token.'
    },
    eks: {
      name: 'Tesla Kubernetes Console Breach', year: '2018',
      badges: ['No-password K8s dashboard', 'Stolen AWS credentials', 'Cryptomining', 'No fine publicly reported'],
      whatHappened: 'RedLock researchers found that Tesla\'s Kubernetes administration console was reachable from the Internet with no password. One pod exposed AWS credentials, which gave access to data in an Amazon S3 bucket. Attackers also used the cluster to run cryptocurrency mining software.',
      impact: 'Tesla\'s cloud compute was used for cryptomining, and the exposed credentials reached an S3 bucket with sensitive data. No fine has been publicly reported.',
      lesson: 'Never expose cluster dashboards without authentication, and keep cloud credentials out of pods.',
      fidelity: 'Analogical match: the simulation shows a pod service account escalating to an AWS admin role, while Tesla\'s pod exposed static credentials.'
    },
    cicd: {
      name: 'Codecov Bash Uploader Supply Chain Breach', year: '2021',
      badges: ['Compromised CI script', 'Stolen CI secrets', '~29,000 customers potentially affected', 'HashiCorp, Twilio, Rapid7'],
      whatHappened: 'Attackers modified Codecov\'s Bash Uploader script, which customers ran inside their CI pipelines, roughly from January 31 to April 1, 2021. The altered script sent the pipeline\'s environment variables, which often held tokens and keys, to a server the attacker controlled.',
      impact: 'Codecov reported about 29,000 customers as potentially affected. HashiCorp, Twilio and Rapid7 publicly disclosed impact on their own systems. Exact total losses were not published.',
      lesson: 'Treat CI secrets as high-value targets: keep them short-lived, scoped, and never trust a script you download at build time without verifying it.',
      fidelity: 'Analogical match: the simulation uses leaked CI credentials that reach a production deploy role, while Codecov was a tampered build script.'
    },
    confused: {
      name: 'Uber Internal Systems Breach', year: '2022',
      badges: ['Contractor credentials + MFA fatigue', 'Hardcoded admin credentials', 'AWS and GCP consoles', 'No fine publicly tied to this incident'],
      whatHappened: 'An attacker used a contractor\'s compromised credentials and repeated MFA push requests until the contractor approved one. Inside the network the attacker found hardcoded admin credentials in PowerShell scripts on an internal share. They gave access to a privileged access management tool and to cloud consoles (AWS and GCP) and other internal systems.',
      impact: 'The attacker reached many internal systems and posted screenshots to prove it. No fine amount has been publicly tied to this incident, and no exact dollar loss was published.',
      lesson: 'Remove standing admin credentials from scripts and limit what any one vendor or contractor identity can reach.',
      fidelity: 'Analogy only: the cross-account trust in the simulation illustrates the over-broad trust and standing privilege problem. Uber\'s initial access was stolen contractor credentials, not a trust policy.'
    },
    ransom: {
      name: 'Code Spaces Cloud Account Takeover', year: 'June 2014',
      badges: ['Control panel compromise', 'Ransom demand', 'Backups deleted', 'Company shut down'],
      whatHappened: 'An attacker gained access to Code Spaces\' AWS control panel and demanded a ransom. When the company tried to regain control, the attacker deleted most customer data, backups and machine configurations.',
      impact: 'Code Spaces said it could not recover and shut down permanently. No exact dollar figure is claimed here.',
      lesson: 'Keep backups in a separate account with delete protection, and protect console access with MFA and least privilege.',
      fidelity: 'Analogical match: the simulation shows leaked admin credentials reaching backups and the production database.'
    },
    ssrf: {
      name: 'Capital One AWS Breach: SSRF to Instance Metadata Credentials', year: '2019',
      badges: ['SSRF through a misconfigured WAF', 'IMDSv1 credential theft', 'Over-permissioned role', '$270M in fines and settlements'],
      whatHappened: 'An attacker exploited a server-side request forgery flaw in a misconfigured web application firewall running on an EC2 instance. They made the server call the instance metadata service at 169.254.169.254, which handed back temporary credentials for the instance role. That role was allowed to list and read many S3 buckets, so the attacker copied the data out.',
      impact: 'Capital One disclosed that about 106 million people in the US and Canada were affected. It paid an $80M penalty to the OCC and agreed to a $190M class action settlement, about $270M in total.',
      lesson: 'Require IMDSv2 on every instance, block SSRF at the application, and give instance roles only the buckets they truly need.',
      fidelity: 'Close match: the simulation shows an Internet-facing server whose instance role credentials open storage and databases.'
    },
    rollback: {
      name: 'IAM Policy Version Rollback (Shadow Admin) Research Precedent', year: '2018',
      badges: ['Shadow admin', 'iam:SetDefaultPolicyVersion', 'Privilege escalation', 'No single named breach'],
      whatHappened: 'Rhino Security Labs documented that a principal holding only iam:SetDefaultPolicyVersion can flip a managed policy back to an older, more permissive version it did not write. If an old version once granted admin rights, the attacker becomes an administrator without creating any new policy. No public breach is attributed to this exact technique here.',
      impact: 'No dollar figure is claimed. Over-permissive IAM roles were central to the 2019 Capital One breach (about $270M), which shows how costly quiet privilege escalation can be.',
      lesson: 'Delete old policy versions, treat iam:SetDefaultPolicyVersion and iam:CreatePolicyVersion as admin-equivalent, and alert on any change of a default policy version.',
      fidelity: 'Analogical match: the simulation models the rollback as an escalation edge to an admin role. It is based on published research, not a single incident.'
    },
    layer: {
      name: 'Codecov Bash Uploader Supply-Chain Compromise', year: '2021',
      badges: ['Poisoned dependency', 'Secrets exfiltrated', 'CI environment variables', 'Supply-chain attack'],
      whatHappened: 'Attackers modified Codecov\'s Bash Uploader script so that it sent the environment variables of its users\' CI runs, including credentials and tokens, to a server they controlled. Customers ran the tampered script for about two months without noticing. A poisoned Lambda layer works the same way: every function that loads the layer runs the attacker\'s code with the function\'s role.',
      impact: 'Codecov said about 29,000 customers could have been affected. No single regulatory fine is claimed here.',
      lesson: 'Pin and verify layer and package hashes, restrict who can publish layer versions, and keep function roles away from broad secrets access.',
      fidelity: 'Analogical match: Codecov was a CI script, not a Lambda layer. The simulation shows the same idea, trusted code that leaks the credentials it runs with.'
    },
    snapshot: {
      name: 'Imperva Cloud WAF Database Snapshot Exposure and Public Snapshot Findings', year: '2019',
      badges: ['Database snapshot exposed', 'Stolen AWS API key', 'Customer API keys and certificates', 'Cross-account restore'],
      whatHappened: 'Imperva disclosed that a database snapshot containing email addresses, hashed and salted passwords, API keys and SSL certificates for a subset of its Cloud WAF customers had been exposed after an AWS API key was stolen. Separately, researchers have repeatedly found cloud snapshots shared publicly that anyone with an AWS account can copy and restore into their own account.',
      impact: 'Imperva said a subset of its Cloud WAF customers were affected and asked them to rotate keys and certificates. No exact dollar figure is claimed here.',
      lesson: 'Never share snapshots publicly, encrypt them with a customer-managed key that the outside world cannot use, and alert on ModifyDBSnapshotAttribute.',
      fidelity: 'Analogical match: Imperva\'s snapshot was exposed through a stolen key rather than a public share. The simulation shows the public-share variant.'
    }
  };

  /* ---------- plain-English stories per preset ---------- */
  var STORIES = {
    s3rds: {
      analogy: 'Think of this like leaving a filing cabinet unlocked in a public lobby (the acme-backups S3 bucket). Inside that cabinet is a spare master keycard (app-role). Anyone walking past can grab that keycard and walk straight into the bank vault (prod-customers-db).',
      steps: ['A stranger on the Internet opens the unlocked cabinet (acme-backups is publicly readable).', 'They find the spare master keycard (app-role credentials stored in the bucket).', 'The keycard works at the vault door (app-role may connect to the database).', 'They walk out with every customer record (prod-customers-db).'],
      consequence: 'Customer database theft: every customer record could be copied and sold or used for extortion, followed by breach notification costs and regulatory scrutiny.',
      oneClick: 'Sever the app-role to prod-customers-db edge by removing rds-db:connect from app-role. That vault door sits on 2 of 4 attack paths, so also turn on S3 Block Public Access on acme-backups and public-report-exports. Then also close the open web-server security group.',
      oneClickEdge: 'app-role>proddb:iam-data',
      celebrate: 'The cabinet is locked. Strangers can no longer reach the keycard, so the vault stays shut.'
    },
    passrole: {
      analogy: 'Think of this like a visitor who tricks the front desk (dev-bastion, with its door open to everyone) into handing over a staff badge (dev-role). That badge lets them stamp any other badge they like, so they print a master badge (admin-role) and open the ledger vault (prod-ledger-db).',
      steps: ['A stranger finds the open door on dev-bastion (SSH open to the Internet).', 'They take the staff badge that the machine carries (dev-role credentials).', 'The badge is allowed to hand out any other badge (iam:PassRole on *), so they pick the master one (admin-role).', 'The master badge opens the vault (prod-ledger-db).'],
      consequence: 'Full cloud account takeover: with admin rights an attacker can read or delete anything, steal the ledger database, or lock the company out.',
      oneClick: 'Sever the Internet to dev-bastion edge (open SSH) by closing port 22 to the world. Then also scope iam:PassRole on dev-role.',
      oneClickEdge: 'internet>bastion:open-sg',
      celebrate: 'The front door is shut. The badge cannot be stolen, so no master badge gets printed.'
    },
    hardened: {
      analogy: 'Think of this like a secure office building: visitors only reach a guarded lobby (edge-alb), staff areas have their own locked doors (private subnets), badges only open the rooms they need (least-privilege IAM), and nobody can print a master badge (iam:PassRole denied).',
      steps: ['Visitors can only talk to the guarded lobby (edge-alb).', 'The lobby only passes approved traffic to the app (app-server).', 'The app badge opens only its own database (prod-customers-db).', 'No route exists from the street to the vault.'],
      consequence: 'Nothing to fix here. If this design drifts, for example someone opens a database port to the world, the score rises and a path appears.',
      oneClick: 'Nothing to sever. Keep the guardrails in place and re-run the analysis after every infrastructure change.',
      oneClickEdge: null,
      celebrate: 'Zero attack paths. This is what a well-locked building looks like.'
    },
    azure: {
      analogy: 'Think of this like a storage room with a window left open to the street (public-blob-container). Inside is a note saying which employee ID tag the delivery van (vm-managed-identity) uses. The tag (app-managed-identity) opens the safe holding every password (prod-kv-secrets).',
      steps: ['A stranger reads files from the public container with no login.', 'They learn about the virtual machine and its built-in identity.', 'They use that identity, which is allowed to act as a Contributor on the vault.', 'They open the password safe (prod-kv-secrets).'],
      consequence: 'Secrets theft leading to account takeover: with every password and key in the vault, an attacker can sign in to other systems as your applications.',
      oneClick: 'Sever the Internet to public-blob-container edge by setting the container access level to private.',
      oneClickEdge: 'internet>blob:public-blob',
      celebrate: 'The window is shut. The identity tag stays private and the safe stays closed.'
    },
    eks: {
      analogy: 'Think of this like a reception desk (ingress-nginx) that lets any visitor through to a back office (compromised-pod). A drawer in that office holds a company badge (irsa-serviceaccount) that is allowed to rewrite the rules of who is an administrator, so the visitor promotes themselves to head of the organization (OrganizationAdmin).',
      steps: ['A stranger reaches the Kubernetes ingress from the Internet.', 'They take over a pod behind it (compromised-pod).', 'They read the service account token mounted in the pod.', 'The token may attach policies, so they grant themselves OrganizationAdmin.'],
      consequence: 'Full cloud account takeover and cryptojacking: an organization admin can create unlimited compute at your expense, read all data, and delete backups.',
      oneClick: 'Sever the Internet to ingress-nginx edge by closing the public listener or putting authentication in front of it. That one door sits on all 3 attack paths. Then disable automounted tokens on compromised-pod and metrics-pod.',
      oneClickEdge: 'internet>ingress:open-sg',
      celebrate: 'The badge is out of reach. The pod can no longer promote itself.'
    },
    cicd: {
      analogy: 'Think of this like a construction site where the build crew leaves a spare key to the delivery trucks (ci-deploy-role) in a skip bin at the curb (ci-build-artifacts, publicly readable). Anyone can take that key and drive the truck straight into the finished building (prod-deployer) to deliver whatever they like.',
      steps: ['A stranger reads the public build artifacts bucket (or pokes the open CI runner port).', 'They find the CI deploy credentials.', 'The CI role is trusted to assume the production deploy role.', 'They push their own code into production (prod-deployer).'],
      consequence: 'Supply chain compromise: attackers can ship malicious code to production, steal customer data, or reach every customer who trusts your software.',
      oneClick: 'Sever the ci-deploy-role to prod-deployer edge by removing sts:AssumeRole on the production deploy role. That edge sits on 2 of 4 attack paths. Then block public access on ci-build-artifacts and package-mirror, close the runner port and rotate the CI credentials.',
      oneClickEdge: 'ci-role>prod-deployer:assume-role',
      celebrate: 'The skip bin is locked and the runner is closed. The CI key no longer leaves the site.'
    },
    confused: {
      analogy: 'Think of this like a building that gives a visiting vendor (vendor-access-role) a pass that says "the front desk will vouch for me anywhere". The front desk (prod-admin-role trust) never checks who is asking, so a stranger borrowing the vendor pass can walk into the executive floor and open the ledger room (internal-ledger-db).',
      steps: ['A stranger reaches the vendor integration host from the Internet.', 'They use the vendor role the host carries.', 'The production admin role trusts that vendor role without extra checks.', 'The admin role opens the ledger database (internal-ledger-db).'],
      consequence: 'Full internal infrastructure takeover: a trusted third party identity becomes a way into your most sensitive systems, and the breach looks like normal vendor traffic.',
      oneClick: 'Sever the vendor-access-role to prod-admin-role edge by narrowing the trust policy (specific principal, external ID, and MFA).',
      oneClickEdge: 'vendor-role>admin-role:assume-role',
      celebrate: 'The vendor pass no longer works on the executive floor. Trust is now narrow and checked.'
    },
    ransom: {
      analogy: 'Think of this like a company that leaves its building master key (ops-console-admin) in an unlocked drawer in the lobby (ops-config-share). A thief takes it, walks into the safe (prod-customer-db) and the backup vault (backup-vault), copies what is inside and then demands payment to stay quiet.',
      steps: ['A stranger reads the public ops config bucket.', 'They find the console admin credentials.', 'They read and copy the production database.', 'They reach the backup vault and copy the backups too, then demand a ransom.'],
      consequence: 'Ransomware extortion: with live data and backups both reachable, the attacker holds copies of everything and can threaten to leak it. The graph models access only, so deletion is a further risk, not a modeled step.',
      oneClick: 'Sever the Internet to ops-config-share edge by blocking public access, then rotate the console admin credentials and move backups to a separate account.',
      oneClickEdge: 'internet>ops-config:public-s3',
      celebrate: 'The drawer is locked. The master key is safe, so the backups stay safe too.'
    },
    ssrf: {
      analogy: 'Think of a hotel front desk (public-web-app) that will phone any number a guest asks for. A stranger asks it to call the staff-only switchboard (the metadata service at 169.254.169.254), and the switchboard cheerfully reads out the master key code (ec2-instance-role). The stranger then walks into the records room (customer-pii-bucket) and the card vault (cardholder-db).',
      steps: ['A stranger sends a crafted request to the public web app.', 'The app is tricked into calling the instance metadata service and returns the role credentials.', 'The stranger uses the stolen credentials from their own laptop.', 'They read the customer bucket, the card database and the key service.'],
      consequence: 'Mass data theft: one forgotten server setting turns a web request into the full permissions of the instance role, as in the 2019 Capital One breach.',
      oneClick: 'Sever the public-web-app to ec2-instance-role credential edge by enforcing IMDSv2 (HttpTokens required, hop limit 1) and then trim the role to the buckets it needs.',
      oneClickEdge: 'web>ec2-role:assume',
      celebrate: 'The switchboard now demands a secret handshake. A stolen web request can no longer fetch the master key.'
    },
    rollback: {
      analogy: 'Think of a company handbook that keeps every old edition. One employee is allowed only to choose which edition is the official one. They pick a years-old edition that says "interns may open the vault" (shadow-admin-policy-role) and walk straight in.',
      steps: ['A stranger reads the public dev tooling share and finds pipeline role credentials.', 'They notice the role may set the default version of a managed policy.', 'They roll the policy back to an old admin-level version and become an administrator.', 'As admin they read the ledger database, the keys and the billing vault.'],
      consequence: 'Silent admin takeover: no new policy is created, so the change looks routine while the attacker gains the keys to everything.',
      oneClick: 'Sever the dev-pipeline-role to shadow-admin escalation edge by removing iam:SetDefaultPolicyVersion and deleting old non-default policy versions.',
      oneClickEdge: 'dev-role>shadow-admin:attach-policy',
      celebrate: 'The old editions are shredded. Nobody can pick an outdated rule book to give themselves the keys.'
    },
    layer: {
      analogy: 'Think of a restaurant chain that buys a shared spice mix (the Lambda layer) for every kitchen. A saboteur swaps the shared supplier\'s mix for a poisoned one. Every kitchen cooks with it and quietly mails a copy of the safe combination (lambda-exec-role credentials) to the saboteur.',
      steps: ['A stranger reads the public layer artifacts bucket and finds publisher credentials.', 'They publish a new layer version with a hidden credential stealer.', 'Order and invoice functions load the poisoned layer and run it with the execution role.', 'The stolen role reads the secrets export, the orders database and the keys.'],
      consequence: 'Supply-chain breach: one tainted dependency compromises every function that loads it and exposes the secrets they can reach.',
      oneClick: 'Sever the Internet to public-layer-artifacts edge by blocking public access, then restrict who can publish layer versions and pin layer hashes.',
      oneClickEdge: 'internet>layers:public-s3',
      celebrate: 'The supplier door is locked. Only checked ingredients reach the kitchens, so the safe combination stays secret.'
    },
    snapshot: {
      analogy: 'Think of photocopying your whole filing cabinet and leaving the copy on a table in the lobby with a sign saying "anyone may take this". A stranger takes the copy home (restores the snapshot in their own AWS account) and reads every record at leisure.',
      steps: ['A stranger finds database snapshots shared with all AWS accounts.', 'They copy the snapshot into their own account and restore it.', 'They read the full customer data, no password needed.', 'They also grab credentials from the open export share and reach the live database and keys.'],
      consequence: 'Complete database exfiltration: a restored snapshot is a perfect offline copy, and nothing in your own logs shows the data being read.',
      oneClick: 'Sever the Internet to snapshot-export-share edge by blocking public access, then make the snapshots private and encrypt them with a customer-managed key.',
      oneClickEdge: 'internet>export:public-s3',
      celebrate: 'The lobby copy is gone. Snapshots are private and encrypted, so a restore in a stranger\'s account fails.'
    }
  };

  /* Generic analogies used when a node, edge or path is selected, or for custom topologies. */
  var EDGE_STORY = {
    'public-s3': 'An unlocked cabinet in a public lobby: anyone walking past can read what is inside.',
    'public-blob': 'A storage room window left open to the street: anyone can look in and take files.',
    'open-sg': 'A door on the building that is open to everyone, not only staff.',
    'network': 'A hallway between two rooms with no guard, so someone inside one room can walk into the other.',
    'leaked-creds': 'A spare key card left in the cabinet: whoever opens it gets the key.',
    'assume': 'A staff badge carried by the machine: whoever controls the machine can use the badge.',
    'assume-role': 'A badge that lets its holder put on another badge, because the other role trusts it.',
    'irsa': 'A badge stored in a drawer inside the pod: anyone who takes over the pod takes the badge.',
    'passrole': 'The power to hand out any badge, including a master badge, to a new machine.',
    'attach-policy': 'The power to write new rules on a badge, such as making yourself an administrator.',
    'iam-data': 'A badge that is allowed to open a data room, so the holder can read everything in it.',
    'rbac': 'A role assignment that gives an identity broad rights over a safe full of secrets.'
  };

  var NODE_STORY = {
    internet: 'The street outside the building: anyone in the world can stand here.',
    s3: 'A filing cabinet full of files. If the cabinet is unlocked, anyone can read them.',
    'azure-blob': 'A filing cabinet full of files. If the cabinet is unlocked, anyone can read them.',
    ec2: 'A staff computer room. Whoever takes it over also gets the badge it carries.',
    'azure-vm': 'A staff computer room. Whoever takes it over also gets the badge it carries.',
    lambda: 'A small robot worker. Whoever controls it uses its badge.',
    role: 'A staff badge. The more doors it opens, the more dangerous it is when stolen.',
    'azure-identity': 'A staff badge. The more doors it opens, the more dangerous it is when stolen.',
    rds: 'A vault of structured records, such as customers or transactions.',
    alb: 'A guarded reception desk that decides which visitors go through.',
    keyvault: 'A safe holding passwords and keys for other systems.',
    'k8s-ingress': 'A reception desk in front of your containers.',
    'k8s-pod': 'A small back office running one application. A takeover here exposes the badge inside.',
    'k8s-sa': 'A badge stored for a pod, which can open cloud doors.',
    kms: 'The master key room: whoever holds these keys can unlock every locked box in the company.'
  };

  /* ---------- cinematic breach plan, damage ticker, defend live and sfx (pure, no DOM) ---------- */
  var PHASE_NAMES = ['Recon & Perimeter Sweep', 'Foothold & Credential Theft', 'Parallel Lateral Movement', 'Crown Jewel Exfiltration'];
  var PHASE_IDS = ['recon', 'foothold', 'lateral', 'exfil'];
  var PLAN_MS = { recon: 1400, foothold: 1600, firstHop: 1000, hop: 900, lateralPad: 300, exfil: 2400 };
  var DEFEND_HOP_MS = 2500;

  function buildPhasePlan(paths, graph, severed) {
    severed = severed || {};
    paths = paths || [];
    var maxLen = 0, open = {}, nodesOn = { internet: true };
    paths.forEach(function (p) {
      maxLen = Math.max(maxLen, p.length);
      p.forEach(function (e) { open[e.id] = true; nodesOn[e.from] = true; nodesOn[e.to] = true; });
    });
    var lateralMs = Math.max(1, maxLen - 1) * PLAN_MS.hop + PLAN_MS.lateralPad;
    var durs = [PLAN_MS.recon, PLAN_MS.foothold, lateralMs, PLAN_MS.exfil], t = 0;
    var plan = PHASE_IDS.map(function (id, i) {
      var ph = { id: id, index: i, name: PHASE_NAMES[i], label: 'Phase ' + (i + 1) + ': ' + PHASE_NAMES[i], startMs: t, endMs: t + durs[i], durationMs: durs[i] };
      t += durs[i];
      return ph;
    });
    var seenProbe = {};
    plan[0].probes = [];
    paths.forEach(function (p) { if (p.length && !seenProbe[p[0].id]) { seenProbe[p[0].id] = true; plan[0].probes.push(p[0].id); } });
    plan[1].hops = []; plan[2].hops = [];
    paths.forEach(function (p, pi) {
      p.forEach(function (e, i) {
        if (i === 0) plan[1].hops.push({ pathIndex: pi, hop: 0, edgeId: e.id, to: e.to, startMs: plan[1].startMs, endMs: plan[1].startMs + PLAN_MS.firstHop });
        else {
          var s = plan[2].startMs + (i - 1) * PLAN_MS.hop;
          plan[2].hops.push({ pathIndex: pi, hop: i, edgeId: e.id, to: e.to, startMs: s, endMs: s + PLAN_MS.hop });
        }
      });
    });
    plan[2].blocked = (graph && graph.edges ? graph.edges : []).filter(function (e) {
      var to = graph.byId && graph.byId[e.to];
      return !open[e.id] && nodesOn[e.from] && (severed[e.id] || (to && to.decoy));
    }).map(function (e) { return e.id; });
    plan[3].crowns = [];
    paths.forEach(function (p) { if (p.length && plan[3].crowns.indexOf(p[p.length - 1].to) < 0) plan[3].crowns.push(p[p.length - 1].to); });
    return plan;
  }

  function phaseAt(plan, ms) {
    var i = 0;
    while (i < plan.length - 1 && ms >= plan[i].endMs) i++;
    var ph = plan[i];
    return { index: i, phase: ph, progress: Math.max(0, Math.min(1, (ms - ph.startMs) / (ph.durationMs || 1))), done: ms >= plan[plan.length - 1].endMs };
  }

  function damageAt(breach, progress) {
    var b = breach || {}, p = Math.max(0, Math.min(1, Number(progress) || 0));
    return { records: Math.round((Number(b.records) || 0) * p), costM: Math.round((Number(b.costM) || 0) * p * 100) / 100, progress: p };
  }

  function defendTimeline(path, hopMs) {
    var step = hopMs > 0 ? hopMs : DEFEND_HOP_MS;
    return (path || []).map(function (e, i) { return { hop: i, edgeId: e.id, from: e.from, to: e.to, startMs: i * step, endMs: (i + 1) * step }; });
  }

  var BANNER_CONTAINED = '\uD83D\uDEE1\uFE0F BREACH CONTAINED! Crown Jewels Saved';
  var BANNER_BREACHED = '\uD83D\uDC80 CROWN JEWEL COMPROMISED!';
  var BANNER_DEFEND = '\uD83D\uDEE1\uFE0F DEFEND LIVE: Click & Sever the Critical Choke Point before the attacker reaches the Crown Jewel!';

  /* state: { paths: [{ blocked, reached }], elapsedMs } */
  function defendOutcome(st) {
    var ps = (st && st.paths) || [], ms = Math.max(0, Number(st && st.elapsedMs) || 0);
    if (ps.some(function (p) { return p.reached; })) return { status: 'breached', banner: BANNER_BREACHED, responseMs: null };
    if (ps.length && ps.every(function (p) { return p.blocked; })) return { status: 'contained', banner: BANNER_CONTAINED, responseMs: ms };
    return { status: 'running', banner: '', responseMs: null };
  }

  /* ---------- Defend Live: armed (pre-breach) and reactive (reaction-time) modes (pure) ---------- */
  var BANNER_BLOCKED = '\uD83D\uDEE1\uFE0F ATTACK BLOCKED: Defend Live Intercepted the Breach, 0 Records Exposed';
  var BADGE_ARMED = 'DEFENSE ARMED \u2014 PRE-BREACH SHIELD ACTIVE';
  var ARMED_PROMPT = '\uD83D\uDEE1\uFE0F Press Simulate Breach: the armed shield will intercept the attack';
  /* Reactive defense window in effective seconds (breach time at 1x). Simulation time advances at 1x or 2x, so the same 5 effective
     seconds take 5 s of wall time at 1x and 2.5 s at 2x. Clicking at or after this point, or once the attack reaches the target
     (whichever is earlier), lets the full scenario figures through. */
  var reactionWindowSec = 5;
  var REACTION_FULL_MS = reactionWindowSec * 1000;
  /* Time the defense needs to contain the attack once Defend Live is clicked, in effective milliseconds. */
  var CONTAIN_MS = 300;

  /* Wall-clock milliseconds the user has at a given speed (2x halves it). */
  function reactionWallMs(speed) {
    var s = Number(speed) > 0 ? Number(speed) : 1;
    return Math.round(REACTION_FULL_MS / s);
  }

  /* Share (0 to 1) of the scenario maxRecords / maxCost exposed after ms of uncontained attack. Smoothstep of t / window, so
     a 0.5 s click stays very low (3%, about 7% with the containment delay) and clicks around 4 s to 5 s approach the full figures (90% to 100%). */
  function reactionShare(ms, fullMs) {
    var f = Number(fullMs) > 0 ? Number(fullMs) : REACTION_FULL_MS, m = Number(ms) || 0;
    var x = Math.max(0, Math.min(1, m / f));
    return x * x * (3 - 2 * x);
  }

  /* Result of clicking Defend Live clickMs into a running breach. Damage keeps accruing until containment finishes at endMs. */
  function reactiveDefense(clickMs, fullMs, containMs) {
    var f = Number(fullMs) > 0 ? Number(fullMs) : REACTION_FULL_MS, click = Math.max(0, Number(clickMs) || 0);
    var cm = containMs === undefined ? CONTAIN_MS : Math.max(0, Number(containMs) || 0);
    var share = click >= f ? 1 : reactionShare(click + cm, f);
    return { full: share >= 1, share: share, clickMs: click, endMs: click + cm };
  }

  /* Armed Defend Live: where the attack is stopped on a path of pathLen hops. It enters, then is cut at the second hop. */
  function interceptHop(pathLen) { return Math.max(0, Math.min(1, (Number(pathLen) || 1) - 1)); }

  var SFX_PLANS = {
    sonar: [{ type: 'sine', freq: 1320, endFreq: 1320, dur: 0.35, gain: 0.08, delay: 0 }, { type: 'sine', freq: 880, endFreq: 880, dur: 0.5, gain: 0.05, delay: 0.18 }],
    win: [{ type: 'sine', freq: 523, endFreq: 523, dur: 0.18, gain: 0.07, delay: 0 }, { type: 'sine', freq: 659, endFreq: 659, dur: 0.18, gain: 0.07, delay: 0.16 }, { type: 'sine', freq: 784, endFreq: 784, dur: 0.4, gain: 0.07, delay: 0.32 }],
    lose: [{ type: 'sawtooth', freq: 440, endFreq: 110, dur: 0.6, gain: 0.06, delay: 0 }, { type: 'square', freq: 220, endFreq: 70, dur: 0.6, gain: 0.04, delay: 0.2 }],
    recon: [{ type: 'sine', freq: 1200, endFreq: 800, dur: 0.5, gain: 0.06, delay: 0 }, { type: 'sine', freq: 1200, endFreq: 800, dur: 0.5, gain: 0.025, delay: 0.25 }],
    zap: [{ type: 'sawtooth', freq: 900, endFreq: 120, dur: 0.18, gain: 0.05, delay: 0 }, { type: 'square', freq: 1800, endFreq: 400, dur: 0.1, gain: 0.025, delay: 0.04 }],
    shield: [{ type: 'square', freq: 140, endFreq: 90, dur: 0.12, gain: 0.05, delay: 0 }, { type: 'triangle', freq: 520, endFreq: 260, dur: 0.2, gain: 0.05, delay: 0.1 }],
    chime: [{ type: 'sine', freq: 880, endFreq: 880, dur: 0.3, gain: 0.07, delay: 0 }, { type: 'sine', freq: 660, endFreq: 660, dur: 0.3, gain: 0.07, delay: 0.3 }, { type: 'sine', freq: 880, endFreq: 880, dur: 0.45, gain: 0.07, delay: 0.6 }]
  };
  function sfxPlan(event) {
    var p = SFX_PLANS[event];
    return p ? p.map(function (t) { return { type: t.type, freq: t.freq, endFreq: t.endFreq, dur: t.dur, gain: t.gain, delay: t.delay }; }) : [];
  }

  /* ---------- chaos injector, attack surface metrics, blue team detection (pure, no DOM) ---------- */
  var CHAOS_KEYS = ['storage', 'perimeter', 'admin', 'leak'];
  var CHAOS_SID = 'ChaosWildcardAdmin';

  function cloneData(d) { return JSON.parse(JSON.stringify(d)); }

  function chaosActive(d) {
    var nodes = arr(d && d.nodes), sgs = arr(d && d.securityGroups), pols = arr(d && d.iamPolicies);
    return {
      storage: nodes.some(function (n) { return n.chaosExposed; }),
      perimeter: sgs.some(function (g) { return arr(g.ingress).some(function (r) { return r.chaos; }); }),
      admin: pols.some(function (p) { return arr(p.statements).some(function (s) { return s.Sid === CHAOS_SID; }); }),
      leak: nodes.some(function (n) { return n.chaosLeak && n.chaosLeak.length; })
    };
  }

  /* Returns { data, changed }. Turning a toggle off removes exactly what turning it on injected. */
  function applyChaos(d, key, on) {
    var out = cloneData(d), changed = false, nodes = arr(out.nodes);
    var live = function (n) { return !n.decoy; };
    if (key === 'storage') {
      nodes.forEach(function (n) {
        if (on && live(n) && n.type === 's3' && !n.publicRead) { n.chaosExposed = n.publicRead === undefined ? 'unset' : true; n.publicRead = true; changed = true; }
        else if (on && live(n) && n.type === 'azure-blob' && n.publicAccess !== 'blob' && n.publicAccess !== 'container') { n.publicAccess = 'blob'; n.chaosExposed = true; changed = true; }
        else if (!on && n.chaosExposed) {
          if (n.type === 's3') { if (!(n.chaosLeak && n.chaosLeak.length)) { if (n.chaosExposed === 'unset') delete n.publicRead; else n.publicRead = false; } } else n.publicAccess = 'none';
          delete n.chaosExposed; changed = true;
        }
      });
    } else if (key === 'perimeter') {
      var used = {};
      nodes.forEach(function (n) { if (live(n) && n.sg) used[n.sg] = true; });
      arr(out.securityGroups).forEach(function (g) {
        g.ingress = arr(g.ingress);
        if (on && used[g.id] && !g.ingress.some(function (r) { return isOpenCidr(r.cidr); })) { g.ingress.push({ port: 22, cidr: '0.0.0.0/0', chaos: true }); changed = true; }
        else if (!on && g.ingress.some(function (r) { return r.chaos; })) { g.ingress = g.ingress.filter(function (r) { return !r.chaos; }); changed = true; }
      });
    } else if (key === 'admin') {
      out.iamPolicies = arr(out.iamPolicies);
      nodes.forEach(function (n) {
        if (n.type !== 'role' || !live(n)) return;
        var entry = out.iamPolicies.filter(function (p) { return p.role === n.id; })[0];
        if (on && !n.privileged) {
          if (!entry) { entry = { role: n.id, chaos: true, statements: [] }; out.iamPolicies.push(entry); }
          entry.statements = arr(entry.statements);
          if (!entry.statements.some(function (s) { return s.Sid === CHAOS_SID; })) { entry.statements.push({ Sid: CHAOS_SID, Effect: 'Allow', Action: '*', Resource: '*' }); changed = true; }
        }
      });
      if (!on) {
        out.iamPolicies.forEach(function (p) {
          var before = arr(p.statements).length;
          p.statements = arr(p.statements).filter(function (s) { return s.Sid !== CHAOS_SID; });
          if (p.statements.length !== before) changed = true;
        });
        out.iamPolicies = out.iamPolicies.filter(function (p) { return !(p.chaos && !p.statements.length); });
      }
    } else if (key === 'leak') {
      var roles = nodes.filter(function (n) { return n.type === 'role' && live(n) && !n.privileged; });
      if (on) {
        var bucket = nodes.filter(function (n) { return n.type === 's3' && live(n) && !(n.chaosLeak && n.chaosLeak.length); })[0];
        var victim = bucket && roles.filter(function (r) { return arr(bucket.contains).indexOf(r.id) < 0; })[0];
        if (bucket && victim) {
          bucket.contains = arr(bucket.contains).concat([victim.id]);
          bucket.chaosLeak = [victim.id];
          if (!bucket.publicRead) { bucket.chaosLeakPublic = bucket.publicRead === undefined ? 'unset' : true; bucket.publicRead = true; }
          changed = true;
        }
      } else {
        nodes.forEach(function (n) {
          if (!(n.chaosLeak && n.chaosLeak.length)) return;
          n.contains = arr(n.contains).filter(function (r) { return n.chaosLeak.indexOf(r) < 0; });
          if (!n.contains.length) delete n.contains;
          if (n.chaosLeakPublic && !n.chaosExposed) { if (n.chaosLeakPublic === 'unset') delete n.publicRead; else n.publicRead = false; }
          delete n.chaosLeak; delete n.chaosLeakPublic; changed = true;
        });
      }
    }
    return { data: out, changed: changed };
  }

  var PRIV_ESC_ACTIONS = ['iam:PassRole', 'iam:AttachRolePolicy', 'iam:SetDefaultPolicyVersion', 'iam:CreatePolicyVersion'];

  function attackSurface(d, graph, analysis, severed) {
    severed = severed || {};
    var ports = graph.edges.filter(function (e) { return e.kind === 'open-sg' && !severed[e.id]; }).length;
    var overPriv = 0;
    graph.nodes.forEach(function (n) {
      if (n.type !== 'role' || n.decoy) return;
      var bad = arr(d && d.iamPolicies).some(function (p) {
        return p.role === n.id && arr(p.statements).some(function (s) {
          if (s.Effect !== 'Allow') return false;
          var acts = arr(s.Action), wildRes = arr(s.Resource).indexOf('*') >= 0;
          return acts.some(function (a) { return a === '*' || /:\*$/.test(a); }) || (wildRes && acts.some(function (a) { return PRIV_ESC_ACTIONS.indexOf(a) >= 0; }));
        });
      });
      if (bad) overPriv++;
    });
    var unenc = graph.nodes.filter(function (n) { return n.crownJewel && n.encrypted === false; }).length;
    var reached = {};
    analysis.paths.forEach(function (p) { p.forEach(function (e) { if (e.to !== 'internet') reached[e.to] = true; }); });
    var denom = Math.max(1, graph.nodes.length - 1);
    return { ports: ports, overPrivileged: overPriv, unencrypted: unenc, blastPct: Math.round(100 * Object.keys(reached).length / denom) };
  }

  /* ---------- node inspector quick toggles (pure) ---------- */
  function isBadStatement(s) {
    if (!s || s.Effect !== 'Allow') return false;
    var acts = arr(s.Action), wildRes = arr(s.Resource).indexOf('*') >= 0;
    return acts.some(function (a) { return a === '*' || /:\*$/.test(a); }) || (wildRes && acts.some(function (a) { return PRIV_ESC_ACTIONS.indexOf(a) >= 0; }));
  }

  function nodeSg(d, n) { return arr(d && d.securityGroups).filter(function (g) { return g.id === n.sg; })[0] || null; }

  /* Each toggle reports `on` = the secure control is enabled. */
  function nodeToggles(node, d) {
    if (!node) return [];
    var out = [], sg = nodeSg(d, node);
    if (node.type === 's3') out.push({ key: 'blockPublic', label: 'Block public access', on: !node.publicRead });
    if (node.type === 'azure-blob') out.push({ key: 'blockPublic', label: 'Block anonymous access', on: !(node.publicAccess === 'blob' || node.publicAccess === 'container') });
    if (node.type === 's3' || node.type === 'rds') out.push({ key: 'encryption', label: 'Encryption at rest', on: node.encrypted !== false });
    if (node.type === 'ec2' && node.role) out.push({ key: 'imdsv2', label: 'Require IMDSv2', on: imdsRequired(node) });
    if (sg && node.type !== 's3') out.push({ key: 'closeIngress', label: 'Close open ingress (0.0.0.0/0)', on: !arr(sg.ingress).some(function (r) { return isOpenCidr(r.cidr); }) });
    if (node.type === 'role') out.push({ key: 'leastPrivilege', label: 'Least-privilege policy', on: !arr(d && d.iamPolicies).some(function (p) { return p.role === node.id && arr(p.statements).some(isBadStatement); }) });
    return out;
  }

  /* Returns { data, changed }. secure=true enables the control, false removes it. Reversible: removed rules and statements are stashed. */
  function applyNodeToggle(d, nodeId, key, secure) {
    var out = cloneData(d), n = arr(out.nodes).filter(function (x) { return x.id === nodeId; })[0], changed = false;
    if (!n) return { data: out, changed: false };
    var cur = nodeToggles(n, out).filter(function (t) { return t.key === key; })[0];
    if (!cur || cur.on === !!secure) return { data: out, changed: false };
    if (key === 'blockPublic') {
      if (n.type === 's3') n.publicRead = !secure; else n.publicAccess = secure ? 'None' : 'blob';
      delete n.chaosExposed; changed = true;
    } else if (key === 'encryption') { n.encrypted = !!secure; changed = true; }
    else if (key === 'imdsv2') {
      n.metadataOptions = { httpTokens: secure ? 'required' : 'optional', httpEndpoint: 'enabled' }; changed = true;
    } else if (key === 'closeIngress') {
      var g = nodeSg(out, n);
      g.ingress = arr(g.ingress);
      if (secure) {
        g.closedIngress = arr(g.closedIngress).concat(g.ingress.filter(function (r) { return isOpenCidr(r.cidr); }));
        g.ingress = g.ingress.filter(function (r) { return !isOpenCidr(r.cidr); });
      } else {
        /* Only rules the inspector itself closed come back; with nothing stashed there is nothing to revert. */
        var back = arr(g.closedIngress);
        if (!back.length) return { data: out, changed: false };
        g.ingress = g.ingress.concat(back);
        delete g.closedIngress;
      }
      changed = true;
    } else if (key === 'leastPrivilege') {
      out.iamPolicies = arr(out.iamPolicies);
      var entry = out.iamPolicies.filter(function (p) { return p.role === n.id; })[0];
      if (secure) {
        entry.removedStatements = arr(entry.removedStatements).concat(arr(entry.statements).filter(isBadStatement));
        entry.statements = arr(entry.statements).filter(function (s) { return !isBadStatement(s); });
      } else {
        var rest = arr(entry.removedStatements);
        if (!rest.length) return { data: out, changed: false };
        entry.statements = arr(entry.statements).concat(rest);
        delete entry.removedStatements;
      }
      changed = true;
    }
    return { data: out, changed: changed };
  }

  /* ---------- clickable threat advisories (pure) ---------- */
  var ADVISORIES = {
    imds: { title: 'Enforce IMDSv2', edgeKinds: ['assume'], preset: 'ssrf' },
    storage: { title: 'Block public storage', edgeKinds: ['public-s3', 'public-blob'], preset: 's3rds' },
    cicd: { title: 'Short-lived CI/CD secrets', edgeKinds: ['leaked-creds'], preset: 'cicd' },
    passrole: { title: 'Review PassRole and wildcard admin', edgeKinds: ['passrole', 'attach-policy'], preset: 'passrole' },
    snapshot: { title: 'Keep snapshots private', edgeKinds: ['iam-data'], preset: 'snapshot' }
  };

  /* Exploitable edges of the advisory's kinds, with the nodes at their ends (choke points among them show their badge on the graph). */
  function advisoryTargets(graph, analysis, key) {
    var adv = ADVISORIES[key], nodes = {}, edges = {};
    if (!adv) return { nodes: nodes, edges: edges, count: 0 };
    graph.edges.forEach(function (e) {
      if (!analysis.vuln[e.id] || adv.edgeKinds.indexOf(e.kind) < 0) return;
      edges[e.id] = true; nodes[e.from] = true; nodes[e.to] = true;
    });
    delete nodes.internet;
    return { nodes: nodes, edges: edges, count: Object.keys(edges).length };
  }

  /* Countermeasure classes: edge kinds severed by each one-click action. */
  var COUNTERMEASURES = {
    isolate: { label: 'Isolate Node/SG', kinds: ['open-sg', 'network'], text: 'isolated node and security group exposure' },
    revoke: { label: 'Revoke Role Access', kinds: ['assume', 'assume-role', 'passrole', 'attach-policy', 'irsa', 'rbac'], text: 'revoked role access' },
    blockStorage: { label: 'Block Public Storage', kinds: ['public-s3', 'public-blob', 'leaked-creds'], text: 'blocked public storage' }
  };

  /* Currently exploitable, unsevered edges a countermeasure would cut. `focus` (a node id) limits isolate and revoke to edges touching that node when any exist. */
  function countermeasureEdges(graph, analysis, severed, key, focus) {
    var cm = COUNTERMEASURES[key];
    if (!cm) return [];
    var all = graph.edges.filter(function (e) { return analysis.hot[e.id] && !severed[e.id] && cm.kinds.indexOf(e.kind) >= 0; });
    if (focus && key !== 'blockStorage') {
      var near = all.filter(function (e) { return e.from === focus || e.to === focus; });
      if (near.length) return near;
    }
    return all;
  }

  var D3_CONTROLS = [
    { id: 'D3-IAMH', name: 'Identity & Access Hardening', desc: 'Remove escalation, role assumption and leaked credential edges.', kinds: ['assume', 'assume-role', 'passrole', 'attach-policy', 'irsa', 'rbac', 'leaked-creds'] },
    { id: 'D3-NSEG', name: 'Network Segmentation', desc: 'Close open perimeters and broad internal paths.', kinds: ['open-sg', 'network'] },
    { id: 'D3-SENC', name: 'Storage Encryption & Access Control', desc: 'Block public storage and unauthorized data reads.', kinds: ['public-s3', 'public-blob', 'iam-data'] }
  ];

  /* ACTIVE when every exploitable edge in the control's class is severed (or the class has none). */
  function d3fendStatus(graph, analysis, severed) {
    severed = severed || {};
    return D3_CONTROLS.map(function (c) {
      var edges = graph.edges.filter(function (e) { return analysis.vuln[e.id] && c.kinds.indexOf(e.kind) >= 0; });
      var done = edges.filter(function (e) { return severed[e.id]; }).length;
      return { id: c.id, name: c.name, desc: c.desc, total: edges.length, severed: done, status: done === edges.length ? 'ACTIVE' : 'PENDING' };
    });
  }

  var DETECT_TECH = { 'T1195.002': { id: 'T1195.002', name: 'Supply Chain Compromise: Compromise Software Supply Chain', tactic: 'Initial Access' }, 'T1537': { id: 'T1537', name: 'Transfer Data to Cloud Account', tactic: 'Exfiltration' } };
  function techOf(id) { return DETECT_TECH[id] || MITRE[id] || { id: id, name: id, tactic: '' }; }
  function qs(v) { return String(v === undefined || v === null ? '' : v).replace(/[^\w .:\/@*-]/g, ''); }

  var DETECT_BY_KIND = {
    'public-s3': function (f, t) { return { tech: 'T1530', title: 'Anonymous reads of a public bucket', q: 'fields @timestamp, eventName, sourceIPAddress, requestParameters.bucketName\n| filter eventSource = "s3.amazonaws.com" and requestParameters.bucketName = "' + qs(t.label) + '"\n| filter userIdentity.accountId = "ANONYMOUS_PRINCIPAL"\n| stats count(*) as reads by sourceIPAddress\n| sort reads desc' }; },
    'public-blob': function (f, t) { return { tech: 'T1530', title: 'Anonymous blob listing', q: '// Microsoft Sentinel (KQL)\nStorageBlobLogs\n| where AccountName == "' + qs(t.label) + '" and AuthenticationType == "Anonymous"\n| summarize reads = count() by CallerIpAddress, OperationName\n| order by reads desc' }; },
    'leaked-creds': function (f, t) { return { tech: 'T1552.001', title: 'Credential files read from a public bucket', q: 'fields @timestamp, eventName, sourceIPAddress, requestParameters.key\n| filter eventSource = "s3.amazonaws.com" and eventName = "GetObject" and requestParameters.bucketName = "' + qs(f.label) + '"\n| filter requestParameters.key like /cred|secret|\\.env|key/\n| sort @timestamp desc' }; },
    'assume': function (f, t) { return { tech: 'T1552.005', title: 'Instance role credentials used outside the VPC', q: 'fields @timestamp, eventName, sourceIPAddress, userIdentity.arn\n| filter userIdentity.type = "AssumedRole" and userIdentity.arn like /' + qs(t.label) + '/\n| filter sourceIPAddress not like /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/\n| stats count(*) as calls by sourceIPAddress, eventName\n| sort calls desc' }; },
    'assume-role': function (f, t) { return { tech: 'T1078.004', title: 'Unexpected AssumeRole into a privileged role', q: 'fields @timestamp, userIdentity.arn, sourceIPAddress, requestParameters.roleArn\n| filter eventSource = "sts.amazonaws.com" and eventName = "AssumeRole" and requestParameters.roleArn like /' + qs(t.label) + '/\n| stats count(*) as n by userIdentity.arn, sourceIPAddress\n| sort n desc' }; },
    'irsa': function (f, t) { return { tech: 'T1078.004', title: 'Web identity token exchanged for a cloud role', q: 'fields @timestamp, userIdentity.arn, sourceIPAddress\n| filter eventName = "AssumeRoleWithWebIdentity" and requestParameters.roleArn like /' + qs(t.label) + '/\n| stats count(*) as n by sourceIPAddress' }; },
    'passrole': function (f, t) { return { tech: 'T1098.003', title: 'PassRole to a privileged role', q: 'fields @timestamp, eventName, userIdentity.arn, requestParameters.iamInstanceProfile.name\n| filter eventSource in ["ec2.amazonaws.com", "lambda.amazonaws.com"] and eventName in ["RunInstances", "CreateFunction20150331", "AssociateIamInstanceProfile"]\n| filter requestParameters.iamInstanceProfile.name like /' + qs(t.label) + '/\n| sort @timestamp desc' }; },
    'attach-policy': function (f, t) { return { tech: 'T1098.003', title: 'Admin policy attached or policy version changed', q: 'fields @timestamp, eventName, userIdentity.arn, requestParameters.policyArn, requestParameters.versionId\n| filter eventSource = "iam.amazonaws.com" and eventName in ["AttachRolePolicy", "SetDefaultPolicyVersion", "CreatePolicyVersion"]\n| sort @timestamp desc' }; },
    'open-sg': function (f, t, e) { var admin = [22, 3389].indexOf(Number(e.port)) >= 0; return { tech: admin ? 'T1133' : 'T1190', title: 'Internet traffic accepted on tcp/' + qs(e.port) + ' to ' + qs(t.label), q: 'fields @timestamp, srcAddr, dstAddr, dstPort, action\n| filter dstPort = ' + (Number(e.port) || 443) + ' and action = "ACCEPT"\n| filter srcAddr not like /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/\n| stats count(*) as flows by srcAddr\n| sort flows desc' }; },
    'network': function (f, t, e) { return { tech: 'T1021', title: 'Lateral connections from ' + qs(f.label) + ' to ' + qs(t.label), q: 'fields @timestamp, srcAddr, dstAddr, dstPort, action\n| filter dstPort = ' + (Number(e.port) || 22) + ' and action = "ACCEPT"\n| stats count(*) as flows by srcAddr, dstAddr\n| sort flows desc' }; },
    'iam-data': function (f, t) {
      if (t.type === 'kms') return { tech: 'T1078.004', title: 'Key decrypt calls by ' + qs(f.label), q: 'fields @timestamp, eventName, userIdentity.arn, sourceIPAddress\n| filter eventSource = "kms.amazonaws.com" and eventName = "Decrypt" and userIdentity.arn like /' + qs(f.label) + '/\n| stats count(*) as decrypts by sourceIPAddress\n| sort decrypts desc' };
      if (t.type === 'rds') return { tech: 'T1078.004', title: 'Database snapshot or export activity', q: 'fields @timestamp, eventName, userIdentity.arn, sourceIPAddress\n| filter eventSource = "rds.amazonaws.com" and eventName in ["CreateDBSnapshot", "CopyDBSnapshot", "StartExportTask"]\n| sort @timestamp desc' };
      return { tech: 'T1530', title: 'Bulk reads by ' + qs(f.label), q: 'fields @timestamp, eventName, userIdentity.arn, requestParameters.bucketName\n| filter eventSource = "s3.amazonaws.com" and eventName = "GetObject" and requestParameters.bucketName = "' + qs(t.label) + '"\n| stats count(*) as objects by userIdentity.arn\n| sort objects desc' };
    },
    'rbac': function (f, t) { return { tech: 'T1555.006', title: 'Key Vault secret reads', q: '// Microsoft Sentinel (KQL)\nAzureDiagnostics\n| where ResourceProvider == "MICROSOFT.KEYVAULT" and Resource =~ "' + qs(t.label) + '" and OperationName in ("SecretGet", "SecretList")\n| summarize reads = count() by CallerIPAddress, identity_claim_appid_g\n| order by reads desc' }; }
  };

  /* Scenario specific rules keep the tailored MITRE technique and event names for the four newest scenarios. */
  var DETECT_BY_PRESET = {
    ssrf: function (g) { return { tech: 'T1552.005', title: 'IMDSv1 credential theft: role credentials used from outside the VPC', q: 'fields @timestamp, eventName, sourceIPAddress, userIdentity.arn\n| filter userIdentity.type = "AssumedRole" and userIdentity.arn like /ec2-instance-role/\n| filter sourceIPAddress not like /^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.)/\n| filter eventName in ["ListBuckets", "GetCallerIdentity", "ListObjects", "GetObject"]\n| stats count(*) as calls by sourceIPAddress, eventName\n| sort calls desc' }; },
    rollback: function (g) { return { tech: 'T1098.003', title: 'Default policy version rolled back (shadow admin)', q: 'fields @timestamp, userIdentity.arn, requestParameters.policyArn, requestParameters.versionId, sourceIPAddress\n| filter eventSource = "iam.amazonaws.com" and eventName = "SetDefaultPolicyVersion"\n| sort @timestamp desc' }; },
    layer: function (g) { return { tech: 'T1195.002', title: 'New Lambda layer version published or attached', q: 'fields @timestamp, eventName, userIdentity.arn, requestParameters.layerName, requestParameters.functionName\n| filter eventSource = "lambda.amazonaws.com" and eventName like /PublishLayerVersion|UpdateFunctionConfiguration/\n| sort @timestamp desc\n\n# Follow-up: secret reads by the function role\nfields @timestamp, userIdentity.arn, sourceIPAddress\n| filter eventSource = "secretsmanager.amazonaws.com" and eventName = "GetSecretValue" and userIdentity.arn like /lambda-exec-role/\n| stats count(*) as reads by sourceIPAddress' }; },
    snapshot: function (g) { return { tech: 'T1537', title: 'Snapshot shared publicly or with an external account', q: 'fields @timestamp, userIdentity.arn, requestParameters.dBSnapshotIdentifier, requestParameters.attributeName, requestParameters.valuesToAdd.0\n| filter eventSource = "rds.amazonaws.com" and eventName = "ModifyDBSnapshotAttribute"\n| filter requestParameters.attributeName = "restore" and requestParameters.valuesToAdd.0 not like /^1111/\n| sort @timestamp desc' }; }
  };

  function detectionFor(presetKey, graph, analysis) {
    var spec = null;
    if (presetKey && DETECT_BY_PRESET[presetKey]) spec = DETECT_BY_PRESET[presetKey](graph);
    else {
      var st = presetKey && STORIES[presetKey], edge = null;
      if (st && st.oneClickEdge) edge = graph.edges.filter(function (e) { return e.id === st.oneClickEdge; })[0];
      if (!edge && analysis.choke.edges.length) edge = graph.edges.filter(function (e) { return e.id === analysis.choke.edges[0].id; })[0];
      if (edge && DETECT_BY_KIND[edge.kind]) spec = DETECT_BY_KIND[edge.kind](graph.byId[edge.from], graph.byId[edge.to], edge);
    }
    if (!spec) return { technique: null, title: 'No open attack path, no detection needed', query: '# Nothing to detect: no exploitable path reaches a crown jewel.\n# Keep CloudTrail, VPC Flow Logs and GuardDuty enabled as a baseline.' };
    var tech = techOf(spec.tech);
    return { technique: tech, title: spec.title, query: '# MITRE ATT&CK ' + tech.id + ' ' + tech.name + '\n# CloudWatch Logs Insights: ' + spec.title + '\n' + spec.q };
  }

  var api = { nodeToggles: nodeToggles, applyNodeToggle: applyNodeToggle, ADVISORIES: ADVISORIES, advisoryTargets: advisoryTargets, COUNTERMEASURES: COUNTERMEASURES, countermeasureEdges: countermeasureEdges, imdsRequired: imdsRequired, chaosActive: chaosActive, applyChaos: applyChaos, attackSurface: attackSurface, d3fendStatus: d3fendStatus, detectionFor: detectionFor, D3_CONTROLS: D3_CONTROLS, CHAOS_KEYS: CHAOS_KEYS, PRESETS: PRESETS, CASE_STUDIES: CASE_STUDIES, STORIES: STORIES, EDGE_STORY: EDGE_STORY, NODE_STORY: NODE_STORY, validate: validate, buildGraph: buildGraph, analyze: analyze, findPaths: findPaths, fixFor: fixFor, nodeFix: nodeFix, layout: layout, TYPE_LABEL: TYPE_LABEL,
    ZONES: ZONES, ZONE_ORDER: ZONE_ORDER, TYPE_ICON: TYPE_ICON, zoneOf: zoneOf, zoneLanes: zoneLanes, graphBounds: graphBounds, fitView: fitView, downstreamCount: downstreamCount,
    exploitDifficulty: exploitDifficulty, nodeInspector: nodeInspector, decoyNodes: decoyNodes, chokePoints: chokePoints, describePath: describePath, MITRE: MITRE, mitreFor: mitreFor, mapCompliance: mapCompliance, remediation: remediation,
    simulationEvents: simulationEvents, buildAuditFindings: buildAuditFindings, buildExecutiveReport: buildExecutiveReport,
    buildPhasePlan: buildPhasePlan, phaseAt: phaseAt, damageAt: damageAt, defendTimeline: defendTimeline, defendOutcome: defendOutcome, sfxPlan: sfxPlan,
    ATTACK_TYPES: ATTACK_TYPES, PRESET_ATTACK: PRESET_ATTACK, attackProfile: attackProfile, reactionWindowSec: reactionWindowSec, BANNER_BLOCKED: BANNER_BLOCKED, BADGE_ARMED: BADGE_ARMED, ARMED_PROMPT: ARMED_PROMPT, REACTION_FULL_MS: REACTION_FULL_MS, CONTAIN_MS: CONTAIN_MS, reactionWallMs: reactionWallMs, reactionShare: reactionShare, reactiveDefense: reactiveDefense, interceptHop: interceptHop,
    BANNER_CONTAINED: BANNER_CONTAINED, BANNER_DEFEND: BANNER_DEFEND, BANNER_BREACHED: BANNER_BREACHED, PHASE_NAMES: PHASE_NAMES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;

  /* ---------- UI ---------- */
  var $ = function (id) { return document.getElementById(id); };
  var NS = 'http://www.w3.org/2000/svg';
  var VW = 1000, VH = 560;
  var state = { storyKey: null, initialPaths: 0, graph: null, severed: {}, sel: null, analysis: null, presetKey: 's3rds', initialScore: 0, tab: 'json',
    speed: 1, compromised: {}, view: { x: 0, y: 0, k: 1 }, query: '', geom: {}, pos: {}, fx: [], sfx: false, highlight: null, inspect: null };
  var sim = null;
  /* Defense / simulation state, kept separate so one never wipes the other.
     isSimulating: a breach animation is running. defendArmed: Defend Live was clicked before a breach, so the next Simulate Breach
     is blocked; Simulate Breach never clears it (only a second Defend Live click or Reset does). defendActive: the shield is
     currently acting (armed run intercepting, or a reactive click containing). breachStartTime: timestamp of the first frame of the
     running breach (ms, rAF clock). defendClickedAt: effective breach milliseconds at which a reactive Defend Live click landed, or null. */
  var isSimulating = false, defendArmed = false, defendActive = false, breachStartTime = null, defendClickedAt = null;
  api.defenseState = function () { return { isSimulating: isSimulating, defendArmed: defendArmed, defendActive: defendActive, paused: !!(sim && sim.paused), breachStartTime: breachStartTime, defendClickedAt: defendClickedAt, reactionWindowSec: reactionWindowSec }; };

  function el(tag, attrs, parent) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  function html(tag, cls, text, parent) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }

  function loadText() {
    var d;
    try { d = JSON.parse($('json').value); } catch (err) { $('error').textContent = 'Invalid JSON: ' + err.message; return false; }
    var v = validate(d);
    if (v) { $('error').textContent = 'Schema error: ' + v; return false; }
    $('error').textContent = '';
    stopSim(true);
    state.graph = buildGraph(d); state.data = d; state.severed = {}; state.sel = null; state.highlight = null;
    state.view = currentFit();
    var first = analyze(state.graph, {});
    state.primary = first.choke.top.length ? first.choke.top[0] : (first.choke.edges.length ? first.choke.edges[0].id : null);
    state.initialScore = first.score; state.initialPaths = first.paths.length;
    state.storyKey = PRESETS[state.presetKey] && JSON.stringify(d) === JSON.stringify(PRESETS[state.presetKey].data) ? state.presetKey : null;
    refresh();
    return true;
  }

  function loadPreset(key) {
    state.presetKey = key; state.inspect = null;
    $('json').value = JSON.stringify(PRESETS[key].data, null, 2);
    loadText();
  }

  function sevCol(score) { return score >= 70 ? '#ff2d55' : score >= 35 ? '#a855f7' : '#2bff9e'; }

  function pathKey(ids) { return ids.join('>'); }
  function selPathEdges() {
    var s = state.sel, g = state.graph;
    if (!s || s.type !== 'path') return null;
    return s.ids.map(function (id) { return g.edges.filter(function (e) { return e.id === id; })[0]; }).filter(Boolean);
  }

  function renderDelta(a) {
    var d = a.score - state.initialScore, b = $('delta');
    b.textContent = state.initialScore + ' -> ' + a.score + ' (' + (d > 0 ? '+' : '') + d + ' pts)';
    b.className = 'delta ' + (d < 0 ? 'down' : d > 0 ? 'up' : 'flat');
  }

  function renderChoke(a) {
    var box = $('chokelist'); box.innerHTML = '';
    if (!a.choke.nodes.length) { box.textContent = 'None.'; return; }
    a.choke.nodes.slice(0, 5).forEach(function (n) {
      var row = html('div', n.critical ? 'choke-item' : '', n.label + ': on ' + n.count + ' of ' + a.choke.totalPaths + ' paths', box);
      if (n.critical) html('span', 'badge-critical', 'CRITICAL CHOKE POINT', row);
    });
  }

  var CHAOS_LABEL = { storage: 'Expose Storage Publicly', perimeter: 'Open Perimeter 0.0.0.0/0', admin: 'Grant Wildcard Admin (*:*)', leak: 'Leak Creds in Bucket/Repo' };

  function renderChaos() {
    var act = chaosActive(state.data);
    CHAOS_KEYS.forEach(function (k) {
      var b = $('chaos-' + k);
      b.className = 'chaos-btn' + (act[k] ? ' on' : '');
      b.setAttribute('aria-pressed', act[k] ? 'true' : 'false');
    });
    var m = attackSurface(state.data, state.graph, state.analysis, state.severed);
    function put(id, v, hot) { var e = $(id); e.textContent = v; e.className = 'mval' + (hot ? ' hot' : ''); }
    put('m-ports', m.ports, m.ports > 0); put('m-roles', m.overPrivileged, m.overPrivileged > 0);
    put('m-unenc', m.unencrypted, m.unencrypted > 0); put('m-blast', m.blastPct + '%', m.blastPct >= 50);
  }

  function toggleChaos(key) {
    var d;
    try { d = JSON.parse($('json').value); } catch (err) { $('chaos-status').textContent = 'Fix the JSON first: ' + err.message; return; }
    var on = !chaosActive(d)[key], r = applyChaos(d, key, on);
    if (!r.changed) { $('chaos-status').textContent = 'Nothing to ' + (on ? 'inject' : 'remove') + ' for "' + CHAOS_LABEL[key] + '" in this topology.'; return; }
    $('json').value = JSON.stringify(r.data, null, 2);
    if (!loadText()) return;
    $('chaos-status').textContent = (on ? 'Injected: ' : 'Removed: ') + CHAOS_LABEL[key] + '. Score is now ' + state.analysis.score + '.';
    logLine(on ? 'bad' : 'info', '[chaos] ' + (on ? 'injected ' : 'removed ') + CHAOS_LABEL[key] + ', ' + state.analysis.paths.length + ' open path(s)');
  }

  function renderBlue() {
    var g = state.graph, a = state.analysis, key = PRESETS[state.presetKey] && g.name === PRESETS[state.presetKey].data.name ? state.presetKey : null;
    var det = detectionFor(key, g, a);
    $('detect-tech').textContent = det.technique ? 'MITRE ATT&CK ' + det.technique.id + ': ' + det.technique.name + ' (' + det.technique.tactic + ')' : det.title;
    $('detect-rule').textContent = det.query;
    var box = $('d3fend'); box.innerHTML = '';
    d3fendStatus(g, a, state.severed).forEach(function (c) {
      var row = html('div', 'd3-row', null, box);
      html('span', 'd3-id', c.id, row);
      var body = html('div', 'd3-body', c.name, row);
      html('small', '', c.desc + ' (' + c.severed + '/' + c.total + ' paths severed)', body);
      html('span', 'd3-status ' + (c.status === 'ACTIVE' ? 'active' : 'pending'), c.status, row);
    });
  }

  function renderCompliance(a) {
    var box = $('compliance'); box.innerHTML = '';
    var rows = mapCompliance(state.graph, a, state.severed);
    if (!rows.length) { box.textContent = 'No mapped controls.'; return; }
    var gaps = rows.filter(function (r) { return r.status === 'GAP'; }).length;
    html('div', 'csum', gaps + ' GAP / ' + (rows.length - gaps) + ' REMEDIATED', box);
    rows.forEach(function (r) {
      var row = html('div', 'crow', null, box);
      html('span', 'status ' + (r.status === 'GAP' ? 'gap' : 'ok'), r.status, row);
      html('span', 'fw', r.framework + ' ' + r.control, row);
      html('span', '', r.title, row);
    });
  }

  function renderPaths() {
    var a = state.analysis, g = state.graph, ol = $('paths'); ol.innerHTML = '';
    if (!a.paths.length) { html('li', 'none', 'No route from the Internet to a crown jewel.', ol); return; }
    a.paths.slice(0, 20).forEach(function (p) {
      var ids = p.map(function (e) { return e.id; });
      var li = html('li', state.sel && state.sel.type === 'path' && pathKey(state.sel.ids) === pathKey(ids) ? 'active' : '',
        ['Internet'].concat(p.map(function (e) { return g.byId[e.to].label; })).join(' > '), ol);
      li.addEventListener('click', function () { selectPath(ids); });
    });
  }

  /* ---------- plain-English story panel ---------- */
  function lbl(id) { return state.graph.byId[id] ? state.graph.byId[id].label : id; }

  function fillList(box, items) {
    box.textContent = '';
    items.forEach(function (t) { html('li', '', t, box); });
  }

  function fillCallout(box, cls, heading, text) {
    box.textContent = '';
    box.className = 'story-callout ' + cls;
    html('strong', '', heading, box);
    html('span', '', text, box);
  }

  function genericStory(g, a) {
    var p = a.paths[0] || findPaths(g, {})[0];
    if (!p) return { analogy: 'This architecture has no route from the Internet to a crown jewel, like a building where every inner door is locked.', steps: [], consequence: 'No exploitable route was found. Keep re-running the analysis after changes.', oneClick: 'Nothing to sever.' };
    var last = g.byId[p[p.length - 1].to];
    var takeover = last.type === 'role' || last.type === 'keyvault';
    return {
      analogy: 'A stranger on the Internet can follow a chain of weak doors, one after another, until they reach ' + last.label + '. Each step below is one door.',
      steps: p.map(function (e) { return lbl(e.from) + ' to ' + lbl(e.to) + ': ' + (EDGE_STORY[e.kind] || 'A weak link between two resources.'); }),
      consequence: takeover ? 'Account takeover: whoever reaches ' + last.label + ' gains control that can be used to read, change or delete other resources.' : 'Data theft: whoever reaches ' + last.label + ' can copy ' + (DATA_CLASS[last.type] || 'sensitive data').toLowerCase() + ' and use it for extortion or sale.',
      oneClick: ''
    };
  }

  function renderCase(key) {
    var c = key && CASE_STUDIES[key];
    var badges = $('case-badges');
    badges.textContent = '';
    if (!c) {
      $('case-title').textContent = 'No case study for a custom architecture';
      $('case-happened').textContent = 'Load one of the preset scenarios to see the real-world breach it is based on.';
      $('case-impact').textContent = '';
      $('case-lesson').textContent = '';
      $('case-fidelity').textContent = '';
      return;
    }
    $('case-title').textContent = c.name + ' (' + c.year + ')';
    html('span', 'badge year' + (key === 'hardened' ? ' ref' : ''), c.year, badges);
    c.badges.forEach(function (b) { html('span', 'badge' + (key === 'hardened' && /^Reference/.test(b) ? ' ref' : ''), b, badges); });
    $('case-happened').textContent = c.whatHappened;
    $('case-impact').textContent = c.impact;
    $('case-lesson').textContent = c.lesson;
    $('case-fidelity').textContent = c.fidelity || '';
  }

  function renderStory() {
    if (!$('story-panel') || !state.graph || !state.analysis) return;
    var intel = $('intel-scenario');
    if (intel) {
      var ap = attackProfile(state.storyKey || state.presetKey);
      intel.textContent = state.storyKey && ap.type !== 'none'
        ? 'Scenario attack type: ' + ap.label + '. Max exposure ' + fmtInt(ap.maxRecords) + ' records, $' + ap.maxCost.toFixed(2) + 'M (records: ' + ap.recordsSource + ', cost: ' + ap.costSource + ').'
        : 'Scenario attack type: none for this topology. Load a preset to see its maximum exposure.';
    }
    var g = state.graph, a = state.analysis, key = state.storyKey, s = state.sel;
    var open = a.paths.length, anyVuln = Object.keys(a.vuln).length > 0;
    var sevCount = Object.keys(state.severed).length;
    var base = (key && STORIES[key]) || genericStory(g, a);
    var blocked = anyVuln && open === 0;
    var status = $('story-status');
    if (!anyVuln) { status.className = 'story-status blocked'; status.textContent = 'No attack path in this design'; }
    else if (blocked) { status.className = 'story-status blocked'; status.textContent = 'Breach path blocked'; }
    else if (sevCount) { status.className = 'story-status open'; status.textContent = 'Progress: ' + (state.initialPaths - open) + ' of ' + state.initialPaths + ' attack paths blocked, ' + open + ' still open'; }
    else { status.className = 'story-status open'; status.textContent = 'Breach path open: ' + open + ' attack path' + (open === 1 ? '' : 's'); }

    var analogy = base.analogy, steps = base.steps || [];
    if (s && s.type === 'node' && g.byId[s.id]) {
      var n = g.byId[s.id];
      analogy = 'Selected: ' + n.label + '. ' + (NODE_STORY[n.type] || 'A resource in your cloud.') + (n.crownJewel ? ' This is a crown jewel, the thing an attacker is after.' : '');
      steps = [];
    } else if (s && s.type === 'edge') {
      var e = g.edges.filter(function (x) { return x.id === s.id; })[0];
      if (e) {
        analogy = 'Selected: ' + lbl(e.from) + ' to ' + lbl(e.to) + ' (' + e.label + '). ' + (EDGE_STORY[e.kind] || 'A link between two resources.') +
          (state.severed[e.id] ? ' This door is now closed.' : a.vuln[e.id] ? ' Attackers can use this door right now.' : ' No attack path uses this door.');
        steps = [];
      }
    } else if (s && s.type === 'path') {
      var sp = selPathEdges();
      if (sp && sp.length) {
        analogy = 'Selected attack path: Internet > ' + sp.map(function (x) { return lbl(x.to); }).join(' > ') + '. ' + (sp.every(function (x) { return state.severed[x.id]; }) ? 'Every door on this route is now closed.' : 'Each step below is one door the attacker walks through.');
        steps = sp.map(function (x) { return lbl(x.from) + ' to ' + lbl(x.to) + ': ' + (EDGE_STORY[x.kind] || 'A weak link between two resources.'); });
      }
    }
    $('story-analogy').textContent = analogy;
    fillList($('story-steps'), steps);

    if (blocked) {
      fillCallout($('story-consequence'), 'win', 'Breach path blocked!', key && STORIES[key] ? STORIES[key].celebrate : 'Every route from the Internet to a crown jewel is closed. Nice work.');
      fillCallout($('story-oneclick'), 'good', 'How to stop it in 1 click', 'Nothing left to sever. Use Restore all to see the attack again.');
    } else {
      fillCallout($('story-consequence'), 'bad', 'What happens if you don\'t fix this?', base.consequence);
      var top = a.choke.edges[0], oneClick = base.oneClick;
      var staticEdge = key && STORIES[key] && STORIES[key].oneClickEdge;
      var staticCount = (a.choke.edges.filter(function (x) { return x.id === staticEdge; })[0] || { count: 0 }).count;
      if (!anyVuln) oneClick = oneClick || 'Nothing to sever.';
      else if (!(staticEdge && a.vuln[staticEdge] && !state.severed[staticEdge] && staticCount >= top.count) && top) {
        var te = g.edges.filter(function (x) { return x.id === top.id; })[0];
        oneClick = 'Sever ' + lbl(te.from) + ' to ' + lbl(te.to) + ' (' + te.label + '). It sits on ' + top.count + ' of ' + open + ' open attack paths.';
      } else if (!oneClick && top) {
        var te2 = g.edges.filter(function (x) { return x.id === top.id; })[0];
        oneClick = 'Sever ' + lbl(te2.from) + ' to ' + lbl(te2.to) + ' (' + te2.label + '). It sits on ' + top.count + ' of ' + open + ' open attack paths.';
      }
      fillCallout($('story-oneclick'), 'good', 'How to stop it in 1 click', oneClick);
    }
    renderCase(key);
  }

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
    renderDelta(a);
    renderChoke(a);
    renderPaths();
    renderCompliance(a);
    renderChaos();
    renderBlue();
    draw();
    showSelection();
    updateProactive();
  }

  /* ---------- graph rendering ---------- */
  function matches(n) {
    var q = state.query;
    return !!q && (n.label + ' ' + n.id + ' ' + (TYPE_LABEL[n.type] || n.type)).toLowerCase().indexOf(q) >= 0;
  }

  function applyView(noAnim) {
    var vp = $('viewport');
    if (!vp) return;
    if (vp.classList) { if (noAnim) vp.classList.add('nodrag-anim'); else vp.classList.remove('nodrag-anim'); }
    vp.setAttribute('transform', 'translate(' + state.view.x + ',' + state.view.y + ') scale(' + state.view.k + ')');
  }

  function bez(g, f) {
    var u = 1 - f, mx = g.cx !== undefined ? g.cx : (g.p1.x + g.p2.x) / 2;
    return { x: u * u * u * g.p1.x + 3 * u * u * f * mx + 3 * u * f * f * mx + f * f * f * g.p2.x,
             y: u * u * u * g.p1.y + 3 * u * u * f * g.p1.y + 3 * u * f * f * g.p2.y + f * f * f * g.p2.y };
  }

  function draw() {
    var svg = $('graph'), g = state.graph, a = state.analysis;
    svg.setAttribute('viewBox', '0 0 ' + VW + ' ' + VH);
    svg.innerHTML = '';
    var vp = el('g', { id: 'viewport' }, svg);
    var arr2 = arrange(g, VW, VH), pos = arr2.pos;
    state.pos = pos;
    hideTip();
    arr2.lanes.forEach(function (l) {
      var lg = el('g', { 'class': 'lane lane-' + l.zone }, vp);
      el('rect', { x: l.x, y: l.y, width: l.w, height: l.h, rx: 12, fill: l.color, 'fill-opacity': 0.06, stroke: l.color, 'stroke-opacity': 0.4, 'stroke-dasharray': '6 4' }, lg);
      var ln = el('text', { x: l.x + 10, y: l.y + 18, 'class': 'lane-name', fill: l.color }, lg); ln.textContent = l.name;
      var ls = el('text', { x: l.x + 10, y: l.y + 31, 'class': 'lane-subnet' }, lg); ls.textContent = l.subnet;
    });
    var sp = selPathEdges(), spEdge = {}, spNode = {};
    if (sp) sp.forEach(function (e) { spEdge[e.id] = true; spNode[e.from] = true; spNode[e.to] = true; });
    var crit = {}; a.choke.nodes.forEach(function (n) { if (n.critical) crit[n.id] = true; });
    state.geom = {};
    g.edges.forEach(function (e) {
      var p1 = pos[e.from], p2 = pos[e.to];
      var mx = p1.x === p2.x ? p1.x + 78 : (p1.x + p2.x) / 2;
      state.geom[e.id] = { p1: p1, p2: p2, cx: mx };
      var d = 'M' + p1.x + ',' + p1.y + ' C' + mx + ',' + p1.y + ' ' + mx + ',' + p2.y + ' ' + p2.x + ',' + p2.y;
      var sev = state.severed[e.id], hot = a.hot[e.id];
      var cls = 'edge ' + (sev ? 'severed' : hot ? 'haunted' : 'dim') + (state.sel && state.sel.type === 'edge' && state.sel.id === e.id ? ' sel' : '') +
        (sp ? (spEdge[e.id] ? ' pathsel' : ' fade') : '') + (state.highlight && state.highlight.edges[e.id] ? ' adv' : '');
      var path = el('path', { d: d, 'class': cls }, vp);
      if (hot && !sev && !reducedMotion()) {
        var amb = el('circle', { r: 3, 'class': 'ambient' }, vp);
        el('animateMotion', { dur: '2.6s', repeatCount: 'indefinite', path: d }, amb);
      }
      var hit = el('path', { d: d, 'class': 'hit' }, vp);
      var onEdge = function () { if (isDefending() && defendClick('edge', e.id)) return; select('edge', e.id); };
      hit.addEventListener('click', onEdge);
      path.addEventListener('click', onEdge);
      var showLbl = sev || hot || (state.sel && state.sel.type === 'edge' && state.sel.id === e.id);
      var t = el('text', { x: p1.x === p2.x ? mx - 14 : mx, y: (p1.y + p2.y) / 2 - 6, 'class': 'elabel' + (showLbl ? ' on' : '') + (sp && !spEdge[e.id] ? ' fade' : '') }, vp);
      t.textContent = e.label;
    });
    var firstMatch = null;
    g.nodes.forEach(function (n) {
      var p = pos[n.id];
      var incident = g.edges.filter(function (e) { return (e.from === n.id || e.to === n.id) && a.vuln[e.id]; });
      var isVuln = incident.length > 0 && n.id !== 'internet';
      var allSev = isVuln && incident.every(function (e) { return state.severed[e.id]; });
      var m = matches(n);
      if (m && !firstMatch) firstMatch = n;
      var fade = (sp && !spNode[n.id]) || (state.query && !m);
      var cls = 'node' + (isVuln && !allSev ? ' vuln' : '') + (allSev ? ' safe' : '') + (n.crownJewel ? ' crown' : '') +
        (state.sel && state.sel.type === 'node' && state.sel.id === n.id ? ' sel' : '') + (state.compromised[n.id] ? ' compromised' : '') +
        (m ? ' match' : '') + (fade ? ' fade' : '') + (n.decoy ? ' decoy' : '') + (state.highlight && state.highlight.nodes[n.id] ? ' adv' : '');
      var grp = el('g', { 'class': cls, transform: 'translate(' + p.x + ',' + p.y + ')' }, vp);
      el('rect', { x: -68, y: -22, width: 136, height: 44, rx: 8 }, grp);
      var t1 = el('text', { y: -3 }, grp); t1.textContent = (n.crownJewel ? '\u2605 ' : '') + n.label;
      var t2 = el('text', { y: 12, 'class': 't' }, grp); t2.textContent = TYPE_LABEL[n.type] || n.type;
      if (crit[n.id]) {
        var bg = el('g', { 'class': 'chokebadge', transform: 'translate(0,-30)' }, grp);
        el('rect', { x: -56, y: -7, width: 112, height: 13, rx: 3 }, bg);
        var bt = el('text', { y: 3 }, bg); bt.textContent = 'CRITICAL CHOKE POINT';
      }
      grp.addEventListener('click', function () { state.inspect = n.id; if (isDefending() && defendClick('node', n.id)) { renderInspector(); return; } select('node', n.id); });
      grp.addEventListener('mouseenter', function (ev) { showTip(n.id, ev); });
      grp.addEventListener('mousemove', function (ev) { moveTip(ev); });
      grp.addEventListener('mouseleave', hideTip);
    });
    state.firstMatch = firstMatch ? pos[firstMatch.id] : null;
    var nowMs = Date.now();
    state.fx = state.fx.filter(function (f) { return nowMs - f.t0 < f.dur; });
    var fxs = el('g', { id: 'fxstatic', 'class': 'fxstatic' }, vp);
    state.fx.forEach(function (f) { renderFx(f, fxs); });
    el('g', { id: 'fxlive', 'class': 'fxlive' }, vp);
    applyView(true);
  }

  /* ---------- node inspector tooltip and fit ---------- */
  function hideTip() {
    var tip = $('node-tip');
    if (!tip) return;
    tip.className = 'node-tip';
    tip.style.display = 'none';
  }

  function moveTip(ev) {
    var tip = $('node-tip'), box = $('graphbox');
    if (!tip || !ev) return;
    var r = (box && box.getBoundingClientRect && box.getBoundingClientRect()) || { left: 0, top: 0, width: VW };
    var left = (ev.clientX || 0) - r.left + 14, top = (ev.clientY || 0) - r.top + 14;
    if (left + 250 > (r.width || VW)) left = Math.max(4, (ev.clientX || 0) - r.left - 254);
    tip.style.left = left + 'px'; tip.style.top = top + 'px';
  }

  function showTip(id, ev) {
    var tip = $('node-tip');
    if (!tip || !state.graph) return;
    var info = nodeInspector(state.graph, id, state.severed);
    if (!info) return;
    tip.textContent = '';
    var head = html('div', 'tip-head', null, tip);
    html('span', 'tip-icon', info.icon, head);
    html('span', 'tip-title', info.title, head);
    if (info.crownJewel) html('span', 'tip-tag crown', 'CROWN JEWEL', head);
    if (info.decoy) html('span', 'tip-tag decoy', 'HARDENED', head);
    [['Service', info.type], ['Zone', info.zone], ['Subnet', info.subnet],
      ['Blast radius', info.downstream + ' downstream node' + (info.downstream === 1 ? '' : 's')], ['Exploit difficulty', info.difficulty]].forEach(function (r) {
      var row = html('div', 'tip-row', null, tip);
      html('span', 'tip-k', r[0], row);
      html('span', 'tip-v', r[1], row);
    });
    tip.className = 'node-tip show';
    tip.style.display = 'block';
    moveTip(ev);
  }

  function currentFit() {
    var a2 = arrange(state.graph, VW, VH);
    return fitView(graphBounds(a2.pos, a2.lanes), VW, VH, 24, 2.2);
  }

  function fitGraph() {
    if (!state.graph) return;
    state.view = currentFit();
    applyView(false);
  }

  /* ---------- selection ---------- */
  function select(type, id) { state.sel = { type: type, id: id }; state.highlight = null; if (type !== 'node') state.inspect = null; renderPaths(); draw(); showSelection(); }

  function selectPath(ids) {
    if (state.sel && state.sel.type === 'path' && pathKey(state.sel.ids) === pathKey(ids)) state.sel = null;
    else state.sel = { type: 'path', ids: ids };
    state.highlight = null; state.inspect = null;
    renderPaths(); draw(); showSelection();
  }

  function selectedEdges() {
    var s = state.sel, g = state.graph, a = state.analysis;
    if (!s) return [];
    if (s.type === 'path') return selPathEdges();
    if (s.type === 'edge') return g.edges.filter(function (e) { return e.id === s.id; });
    return g.edges.filter(function (e) { return (e.from === s.id || e.to === s.id) && a.vuln[e.id]; });
  }

  function currentFix() {
    var s = state.sel, g = state.graph, a = state.analysis;
    if (!s) {
      var pid = state.primary;
      if (!pid) return null;
      var pe = g.edges.filter(function (x) { return x.id === pid; })[0];
      return pe ? remediation(pe, g, a) : remediation(g.byId[pid], g, a);
    }
    if (s.type === 'edge') return remediation(g.edges.filter(function (x) { return x.id === s.id; })[0], g, a);
    if (s.type === 'node') {
      if (!selectedEdges().length) return null;
      return remediation(g.byId[s.id], g, a);
    }
    var edges = selPathEdges(), parts = edges.map(function (e) { return { e: e, r: remediation(e, g, a) }; });
    function join(key) { return parts.map(function (p) { return '# ' + p.e.from + ' -> ' + p.e.to + ' (' + p.e.kind + ')\n' + p.r[key]; }).join('\n'); }
    return { json: JSON.stringify({ Description: 'Fixes for attack path', Fixes: parts.map(function (p) { return { Edge: p.e.from + ' -> ' + p.e.to, Fix: JSON.parse(p.r.json) }; }) }, null, 2), terraform: join('terraform'), cli: join('cli') };
  }

  var TAB_LABEL = { json: 'Copy fix JSON', terraform: 'Copy Terraform HCL', cli: 'Copy CLI commands' };

  function renderFix() {
    var fix = currentFix();
    var head = !state.sel && fix && state.primary && state.graph.byId[state.primary] ? '# Primary choke point remediation: ' + state.graph.byId[state.primary].label + '\n' : '';
    $('fix').textContent = fix ? (state.tab === 'json' ? '' : head) + fix[state.tab] : (state.sel ? 'No exploitable edges touch this selection.' : 'No exploitable attack path. Nothing to remediate.');
    $('copy').textContent = TAB_LABEL[state.tab];
    $('copy').disabled = !fix;
  }

  function setTab(tab) {
    state.tab = tab;
    ['json', 'terraform', 'cli'].forEach(function (t) {
      var b = $('tab-' + t);
      if (!b) return;
      b.className = 'tab' + (t === tab ? ' active' : '');
      b.setAttribute('aria-selected', t === tab ? 'true' : 'false');
    });
    renderFix();
  }

  function showSelection() {
    renderStory();
    var s = state.sel, g = state.graph, a = state.analysis, btn = $('sever'), pd = $('pathdetail');
    var sp = selPathEdges();
    if (sp && sp.length) {
      var d = describePath(sp, g);
      pd.className = 'detail';
      pd.textContent = 'Hops: ' + d.hopCount + '\nExploitability: ' + d.exploitability + '\nBlast radius: ' + d.blastRadius.crownJewel + ' (' + d.blastRadius.dataClass + '), ' + d.blastRadius.nodesCompromised + ' node(s) compromised';
    } else { pd.className = 'detail muted'; pd.textContent = 'Click an attack path to highlight it.'; }
    if (!s) { $('detail').textContent = 'Nothing selected.'; renderFix(); renderInspector(); btn.disabled = true; btn.textContent = 'Sever Attack Path'; return; }
    var edges = selectedEdges().filter(function (e) { return a.vuln[e.id]; });
    if (s.type === 'path') {
      $('detail').textContent = ['Internet'].concat(sp.map(function (e) { return g.byId[e.to].label; })).join(' > ') + '\nTechniques: ' + sp.map(function (e) { return e.kind; }).join(', ') +
        '\nStatus: ' + (sp.every(function (e) { return state.severed[e.id]; }) ? 'SEVERED' : 'exploitable');
    } else if (s.type === 'edge') {
      var e = g.edges.filter(function (x) { return x.id === s.id; })[0];
      $('detail').textContent = g.byId[e.from].label + ' -> ' + g.byId[e.to].label + '\nTechnique: ' + e.kind + ' (' + e.label + ')\nRisk weight: ' + e.weight + '\n' + (a.vuln[e.id] ? (state.severed[e.id] ? 'Status: SEVERED' : 'Status: exploitable') : 'Status: not on an attack path');
    } else {
      var n = g.byId[s.id];
      $('detail').textContent = n.label + ' (' + (TYPE_LABEL[n.type] || n.type) + ')' + (n.crownJewel ? '\nCrown jewel' : '') + '\nExploitable edges: ' + edges.length;
    }
    renderFix();
    renderInspector();
    btn.disabled = !edges.length;
    var allSev = edges.length && edges.every(function (x) { return state.severed[x.id]; });
    btn.textContent = allSev ? 'Restore Attack Path' : 'Sever Attack Path';
  }

  function toggleSever() {
    var edges = selectedEdges().filter(function (e) { return state.analysis.vuln[e.id]; });
    if (!edges.length) return;
    var allSev = edges.every(function (e) { return state.severed[e.id]; });
    edges.forEach(function (e) {
      if (allSev) delete state.severed[e.id];
      else {
        state.severed[e.id] = true;
        var m = edgeMid(e.id);
        addFx('shock', m.x, m.y, '', 'blue'); addFx('shield', m.x, m.y, '', 'flash'); addFx('lock', m.x, m.y - 14);
      }
    });
    if (!allSev) playSfx('shield');
    refresh();
    syncPaused();
  }

  function setAll(on) {
    state.severed = {};
    if (on) Object.keys(state.analysis.vuln).forEach(function (id) { state.severed[id] = true; });
    if (on) playSfx('shield');
    refresh();
  }

  function resetAll() {
    stopSim(true);
    state.severed = {}; state.sel = null; state.highlight = null; state.inspect = null; state.query = ''; $('search').value = '';
    state.view = currentFit();
    refresh();
  }

  /* ---------- telemetry console ---------- */
  function logLine(cls, text) {
    var body = $('console-body'), row = html('div', 'logline ' + (cls || ''), null, body);
    if (text) row.appendChild(document.createTextNode(text));
    while (body.children && body.children.length > 400) body.removeChild(body.children[0]);
    body.scrollTop = body.scrollHeight || 0;
    return row;
  }

  function logEvent(ev) {
    var row = logLine('');
    if (ev.mitre) html('span', 'mitre', ev.mitre, row);
    html('span', 'src', '[' + ev.source + '] ', row);
    row.appendChild(document.createTextNode('hop ' + ev.hop + ' (simulated): ' + ev.from + ' -> ' + ev.to + ' ' + ev.eventName + ' '));
    html('div', '', JSON.stringify(ev.json), row);
    html('div', 'cmd', '$ ' + ev.cli, row);
  }

  /* ---------- motion, effects, hud and sfx helpers ---------- */
  function reducedMotion() {
    try { return typeof window !== 'undefined' && !!window.matchMedia && !!window.matchMedia('(prefers-reduced-motion: reduce)').matches; }
    catch (err) { return false; }
  }

  var audio = null, audioMade = null;
  function audioCtor() {
    try { return typeof window !== 'undefined' ? (window.AudioContext || window.webkitAudioContext || null) : null; } catch (err) { return null; }
  }
  function ensureAudio() {
    var C2 = audioCtor();
    if (audio && audioMade === C2) return audio;
    try { audio = C2 ? new C2() : null; audioMade = C2; } catch (err) { audio = null; }
    return audio;
  }
  function playSfx(event) {
    if (!state.sfx || !audio) return;
    try {
      if (audio.state === 'suspended' && audio.resume) audio.resume();
      var t0 = audio.currentTime || 0;
      sfxPlan(event).forEach(function (tone) {
        var osc = audio.createOscillator(), gain = audio.createGain(), s0 = t0 + tone.delay;
        osc.type = tone.type;
        osc.frequency.setValueAtTime(tone.freq, s0);
        if (tone.endFreq !== tone.freq) osc.frequency.exponentialRampToValueAtTime(tone.endFreq, s0 + tone.dur);
        gain.gain.setValueAtTime(tone.gain, s0);
        gain.gain.exponentialRampToValueAtTime(0.0001, s0 + tone.dur);
        osc.connect(gain); gain.connect(audio.destination);
        osc.start(s0); osc.stop(s0 + tone.dur + 0.02);
      });
    } catch (err) { /* audio is optional; fail silently */ }
  }
  async function toggleSfx() {
    state.sfx = !state.sfx;
    var b = $('sfx');
    b.textContent = state.sfx ? '\uD83D\uDD0A SFX On' : '\uD83D\uDD07 SFX Off';
    b.className = 'btn sfx' + (state.sfx ? ' active' : '');
    b.setAttribute('aria-pressed', state.sfx ? 'true' : 'false');
    if (!state.sfx) return;
    /* The AudioContext must be created and resumed inside the user's click so Chrome autoplay policy allows it. */
    var ctx = ensureAudio();
    if (ctx && ctx.resume) { try { await ctx.resume(); } catch (err) { /* stay silent */ } }
    playSfx('sonar');
  }

  var FX_DUR = { radar: 1800, shock: 1100, pill: 2200, shield: 900, lock: 1400 };
  function addFx(kind, x, y, text, cls) {
    if (reducedMotion() && (kind === 'radar' || kind === 'shock' || kind === 'shield')) return;
    var f = { kind: kind, x: x, y: y, text: text || '', cls: cls || '', t0: Date.now(), dur: FX_DUR[kind] || 1200 };
    state.fx.push(f);
    var box = $('fxstatic');
    if (box) renderFx(f, box);
  }
  function renderFx(f, parent) {
    var age = Math.max(0, Date.now() - f.t0), delay = '-' + age + 'ms';
    var g = el('g', { transform: 'translate(' + f.x + ',' + f.y + ')', 'class': 'fx fx-' + f.kind }, parent), e;
    if (f.kind === 'pill') {
      e = el('g', { 'class': 'fx-pill ' + f.cls }, g);
      var w = 12 + f.text.length * 5.6;
      el('rect', { x: -w / 2, y: -9, width: w, height: 17, rx: 8 }, e);
      var t = el('text', { y: 3, 'text-anchor': 'middle' }, e); t.textContent = f.text;
    } else if (f.kind === 'lock') {
      e = el('g', { 'class': 'fx-pill lock' }, g);
      var lt = el('text', { y: 5, 'text-anchor': 'middle' }, e); lt.textContent = '\uD83D\uDD12';
    } else {
      e = el('circle', { r: 10, 'class': 'fx-ring ' + f.kind + ' ' + f.cls }, g);
    }
    e.style.animationDelay = delay;
  }
  function nodePos(id) { return state.pos[id] || { x: 0, y: 0 }; }
  function edgeMid(id) { var g = state.geom[id]; return g ? bez(g, 0.5) : { x: 0, y: 0 }; }

  function fmtInt(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function hudShow(on) { var h = $('hud'); if (h) { h.style.display = on ? '' : 'none'; if (!on) { h.className = 'hud'; setBadge('', ''); } } }
  function setBadge(text, cls) { var b = $('hud-badge'); if (!b) return; b.textContent = text; b.className = 'hud-badge' + (cls ? ' ' + cls : ''); b.style.display = text ? '' : 'none'; }
  function hudPhase(text) { $('hud-phase').textContent = text; }
  function hudDamage(d) {
    $('hud-records').textContent = 'Records Exposed: ' + fmtInt(d.records);
    $('hud-cost').textContent = 'Estimated Breach Cost: $' + d.costM.toFixed(2) + 'M';
  }
  function hudTimer(text, good) { var t = $('hud-timer'); if (!t) return; t.textContent = text ? '\u23F1 ' + text : ''; t.className = 'hud-timer' + (good ? ' good' : ''); t.style.display = text ? '' : 'none'; }
  function hudBar(frac) { $('hud-bar').style.width = Math.max(0, Math.min(100, frac * 100)) + '%'; }
  function hudBanner(text, cls) { var b = $('hud-banner'); b.textContent = text; b.className = 'hud-banner' + (cls ? ' ' + cls : ''); }
  function hudReset() { hudPhase(''); hudDamage(damageAt(null, 0)); hudBar(0); hudBanner('', ''); setBadge('', ''); hudTimer('', false); }
  function currentBreach() { var p = PRESETS[state.presetKey]; return p && p.breach ? p.breach : null; }

  function pillFor(kind) { return kind === 'passrole' || kind === 'attach-policy' || kind === 'assume-role' || kind === 'assume' || kind === 'irsa' ? ['\uD83D\uDD13 IAM Escalated', 'iam'] : ['\uD83D\uDD11 Token Stolen', 'token']; }

  /* ---------- breach simulation ---------- */
  function simPaths() {
    var a = state.analysis, sp = selPathEdges();
    if (sp && sp.length && sp.every(function (e) { return !state.severed[e.id]; })) return [sp];
    var seen = {}, out = [];
    a.paths.forEach(function (p) {
      var j = p[p.length - 1].to;
      if (!seen[j]) { seen[j] = true; out.push(p); }
    });
    return out;
  }

  function setSimUi() {
    var b = $('simulate'), d = $('defend-live-btn'), run = !!sim && sim.mode === 'breach';
    b.textContent = run ? '\u25A0 Stop Simulation' : '\u25B6 Simulate Breach';
    b.className = 'btn attack' + (run ? ' running' : '');
    if (d) {
      var reacting = run && !!sim.defense && !sim.defense.result;
      d.textContent = reacting ? '\uD83D\uDEE1\uFE0F Containing...' : defendArmed ? '\u25A0 Stop Defense' : '\uD83D\uDEE1\uFE0F Defend Live';
      d.className = 'btn defend' + (defendArmed || reacting ? ' running' : '');
    }
    var pb = $('sim-pause'), sb = $('sim-step'), paused = run && !!sim.paused;
    if (pb) { pb.style.display = run ? '' : 'none'; pb.textContent = paused ? '\u25B6 Resume' : '\u23F8 Pause'; pb.setAttribute('aria-pressed', paused ? 'true' : 'false'); }
    if (sb) { sb.style.display = run ? '' : 'none'; sb.disabled = !paused; }
    ['isolate', 'revoke', 'blockStorage'].forEach(function (k) { var c = $('cm-' + k); if (c) c.disabled = !isDefending(); });
  }

  /* 1-click severing of red edges and nodes works whenever Defend Live is armed or a breach is running. The Sever buttons and the S key
     work at any time. */
  function isDefending() { return defendArmed || (!!sim && sim.mode === 'breach'); }

  /* Badge shown while Defend Live is armed. */
  function updateProactive() {
    if (!defendArmed || !state.analysis || (sim && sim.mode !== 'proactive')) return;
    setBadge(BADGE_ARMED, 'good');
  }

  function stopSim(clear) {
    if (sim && sim.raf !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(sim.raf);
    var had = !!sim;
    if (sim) sim.paused = false;
    sim = null;
    isSimulating = false; defendActive = false; breachStartTime = null; defendClickedAt = null;
    if (clear) defendArmed = false;
    setSimUi();
    hudShow(false);
    if (clear) state.compromised = {};
    if (had && state.graph) draw();
  }

  function startLoop() {
    hudShow(true); hudReset();
    $('hud').className = 'hud' + (sim.armedRun ? ' defend' : '');
    setSimUi();
    if (sim.armedRun) setBadge(BADGE_ARMED, 'good');
    draw();
    sim.raf = requestAnimationFrame(simStep);
  }

  /* Scenario maxima for the damage ticker: maxRecords and maxCost of the scenario's attack type. */
  function activeBreach() { var p = attackProfile(state.presetKey); return { records: p.maxRecords, costM: p.maxCost }; }
  function activeFull() { return damageAt(activeBreach(), 1); }

  function simulate() {
    if (sim) {
      var wasArmedIdle = sim.mode === 'proactive';
      logLine('info', wasArmedIdle ? '[sim] Simulate Breach launched against Defend Live' : '[sim] stopped by operator');
      stopSim(false);
      if (!wasArmedIdle) return;
    }
    var paths = simPaths();
    state.compromised = {};
    if (!paths.length) {
      if (defendArmed) { blockedBreach(); return; }
      logLine('bad', '[sim] no viable path from Internet to a crown jewel'); draw(); return;
    }
    var plan = buildPhasePlan(paths, state.graph, state.severed), hops = [];
    var events = paths.map(function (p) { return simulationEvents(p, state.graph); });
    plan[1].hops.concat(plan[2].hops).forEach(function (h) {
      h.ev = events[h.pathIndex][h.hop];
      h.last = h.hop === paths[h.pathIndex].length - 1;
      h.key = h.pathIndex + ':' + h.hop;
      hops.push(h);
    });
    var crownMs = Math.min.apply(null, hops.filter(function (h) { return h.last; }).map(function (h) { return h.endMs; }));
    logLine('info', '[sim] breach simulation started (' + attackProfile(state.presetKey).label + '): ' + paths.length + ' path(s), speed ' + state.speed + 'x' + (defendArmed ? ', Defend Live armed: the attack will be intercepted' : ''));
    /* defendArmed is read, never cleared: it stays armed for the next run. */
    sim = { mode: 'breach', plan: plan, paths: paths, hops: hops, t: 0, last: null, raf: null, started: {}, done: {}, phase: -1, shield: false, crown: false,
      armedRun: defendArmed, crownMs: crownMs, fullMs: REACTION_FULL_MS, defense: null, blocked: {}, reached: {}, rawMs: 0, paused: false };
    isSimulating = true; defendActive = defendArmed; defendClickedAt = null; breachStartTime = null;
    startLoop();
  }

  /* Simulate Breach while armed and every path was already severed by hand: nothing to run, the attack is blocked. */
  function blockedBreach() {
    hudShow(true); hudReset();
    $('hud').className = 'hud defend';
    hudPhase('Breach simulation: every attack path was severed in advance');
    hudDamage(damageAt(null, 0));
    hudBanner(BANNER_BLOCKED, 'good');
    setBadge(BADGE_ARMED, 'good');
    logLine('info', '[sim] ' + BANNER_BLOCKED + '. $0 breach cost.');
    playSfx('win');
    draw();
  }

  function sevEdgeLive(edge) {
    if (state.severed[edge.id]) return false;
    state.severed[edge.id] = true;
    var m = edgeMid(edge.id);
    addFx('shock', m.x, m.y, '', 'blue'); addFx('shield', m.x, m.y, '', 'flash'); addFx('lock', m.x, m.y - 14);
    return true;
  }

  /* While armed, a single click on a red edge or node severs it immediately (optional extra hardening). */
  function defendClick(type, id) {
    var g = state.graph, a = state.analysis, any = false;
    var edges = g.edges.filter(function (e) { return type === 'edge' ? e.id === id : (e.from === id || e.to === id); })
      .filter(function (e) { return a.hot[e.id] && !state.severed[e.id]; });
    edges.forEach(function (e) { if (sevEdgeLive(e)) any = true; });
    if (any) { playSfx('shield'); logLine('info', '[defend] operator severed ' + (type === 'edge' ? 'edge ' + id : 'node ' + id + ' (' + edges.length + ' edge(s))'));
      state.sel = null; refresh(); syncPaused(); }
    return any;
  }

  function defend() {
    if (sim && sim.mode === 'breach') {
      if (sim.armedRun) logLine('info', '[defend] Defend Live is already intercepting this breach');
      else { reactToBreach(); syncPaused(); }
      return;
    }
    if (defendArmed) { /* armed and idle (or a finished armed run): second click disarms */
      logLine('info', '[defend] Defend Live disarmed');
      defendArmed = false; stopSim(false); return;
    }
    /* No breach is running: arm Defend Live. It stays armed through Simulate Breach until clicked again or reset. */
    state.severed = {}; state.sel = null;
    refresh(); fitGraph();
    var open = state.analysis.paths.length;
    state.compromised = {};
    if (!open) { logLine('bad', '[sim] no viable path from Internet to a crown jewel'); draw(); return; }
    defendArmed = true;
    sim = { mode: 'proactive', raf: null };
    hudShow(true); hudReset();
    $('hud').className = 'hud defend';
    setSimUi();
    hudPhase(ARMED_PROMPT);
    hudDamage(damageAt(null, 0));
    updateProactive();
    logLine('info', '[defend] Defend Live armed. The next Simulate Breach will be blocked (0 records, $0). Click Defend Live again to disarm.');
    draw();
  }

  /* Defend Live during a running breach: the breach keeps running, damage is scaled by how late the click came. */
  function reactToBreach() {
    if (sim.defense) { logLine('info', '[defend] already responding to this breach'); return; }
    var clickMs = sim.t, r = reactiveDefense(clickMs, sim.fullMs);
    defendClickedAt = clickMs; defendActive = true;
    sim.defense = { share: r.share, full: r.full, endMs: r.endMs, clickMs: clickMs, wallMs: 0, result: null };
    if (Object.keys(sim.reached).length) { sim.defense.full = true; sim.defense.share = 1; }
    $('hud').className = 'hud defend';
    setSimUi();
    var at = (clickMs / state.speed / 1000).toFixed(1);
    if (sim.defense.full) {
      defendActive = false;
      hudTimer('Too late', false);
      logLine('bad', '[defend] Defend Live clicked ' + at + 's into the breach (' + state.speed + 'x), after the attack reached its full impact. Full exposure.');
    } else {
      hudTimer('Containing', true);
      logLine('info', '[defend] Defend Live clicked ' + at + 's into the breach (' + state.speed + 'x). Partial containment, locking in ' + Math.round(r.share * 100) + '% of the scenario maxima (' + fmtInt(Math.round(attackProfile(state.presetKey).maxRecords * r.share)) + ' records).');
    }
  }

  function drawPacket(live, geo, f, cls) {
    var pt = bez(geo, Math.max(0, Math.min(1, f)));
    el('circle', { cx: pt.x, cy: pt.y, r: 6, 'class': cls }, live);
  }

  function compromise(edge, kind) {
    state.compromised[edge.to] = true;
    var p = nodePos(edge.to), pl = pillFor(kind);
    addFx('shock', p.x, p.y, '', 'red');
    addFx('pill', p.x, p.y - 28, pl[0], pl[1]);
    playSfx('zap');
  }

  function simStep(ts) {
    if (!sim || sim.paused) return;
    if (sim.last === null) { sim.last = ts; if (breachStartTime === null) breachStartTime = ts; }
    var raw = Math.min(ts - sim.last, 100); // clamp so hidden tabs or stalls cannot skip hops
    sim.t += raw * state.speed; sim.last = ts;
    sim.rawMs = raw;
    breachStep();
  }

  function breachStep() {
    var plan = sim.plan, pa = phaseAt(plan, sim.t), dirty = false, live = $('fxlive');
    if (pa.index !== sim.phase) {
      sim.phase = pa.index;
      if (!sim.defense) hudPhase(pa.phase.label);
      logLine('info', '[sim] ' + pa.phase.label);
      if (pa.index === 0) { var ip = nodePos('internet'); addFx('radar', ip.x, ip.y, '', 'sonar'); playSfx('recon'); }
      if (pa.index === 2 && !sim.shield) {
        sim.shield = true;
        plan[2].blocked.forEach(function (id) {
          var m = edgeMid(id); addFx('shield', m.x, m.y, '', 'flash'); addFx('lock', m.x, m.y - 14);
        });
        if (plan[2].blocked.length) playSfx('shield');
      }
    }
    var def = sim.defense;
    if (sim.armedRun) {
      /* Armed Defend Live: every attack path is cut at its intercept hop, before any crown jewel can fall. */
      sim.paths.forEach(function (p, pi) {
        if (sim.blocked[pi]) return;
        var k = interceptHop(p.length), h = sim.hops.filter(function (x) { return x.key === pi + ':' + k; })[0];
        if (h && sim.t >= h.startMs) {
          sim.blocked[pi] = true;
          var m = edgeMid(h.edgeId);
          addFx('shield', m.x, m.y, '', 'flash'); addFx('lock', m.x, m.y - 14);
          logLine('info', '[defend] attack intercepted before ' + (state.graph.byId[h.to] || { label: h.to }).label);
          playSfx('shield');
          dirty = true;
        }
      });
    }
    /* Edges the operator severed by hand during the breach stop any path that has not yet crossed them. */
    sim.paths.forEach(function (p, pi) {
      if (sim.blocked[pi] || sim.reached[pi]) return;
      var cut = p.filter(function (e, k) { return state.severed[e.id] && !sim.done[pi + ':' + k]; })[0];
      if (!cut) return;
      sim.blocked[pi] = true; dirty = true;
      logLine('info', '[defend] operator severed ' + cut.id + ': attack path ' + (pi + 1) + ' stopped');
    });
    if (!sim.armedRun && !sim.defense && !Object.keys(sim.reached).length && sim.paths.every(function (p, i) { return sim.blocked[i]; })) {
      /* Every path was cut by hand: counts as a click now, with no extra containment delay. */
      var sr = reactionShare(sim.t, sim.fullMs);
      sim.defense = { share: sr, full: false, endMs: sim.t, clickMs: sim.t, wallMs: 0, result: null };
      defendClickedAt = sim.t; defendActive = true;
      $('hud').className = 'hud defend';
    }
    sim.hops.forEach(function (h) {
      if (sim.blocked[h.pathIndex]) return;
      if (!sim.started[h.key] && sim.t >= h.startMs) {
        sim.started[h.key] = true;
        if (h.hop === 0) logLine('info', '[sim] attacker enters via Internet, target ' + state.graph.byId[sim.paths[h.pathIndex][0].to].label);
        logEvent(h.ev);
      }
      if (!sim.done[h.key] && sim.t >= h.endMs) {
        sim.done[h.key] = true;
        var edge = sim.paths[h.pathIndex][h.hop];
        compromise(edge, edge.kind);
        if (h.last) {
          sim.reached[h.pathIndex] = true;
          logLine('bad', '[sim] crown jewel compromised: ' + state.graph.byId[edge.to].label);
          if (!sim.crown) { sim.crown = true; playSfx('chime'); }
        }
        dirty = true;
      }
    });
    if (sim.armedRun && sim.paths.every(function (p, i) { return sim.blocked[i]; })) {
      hudDamage(damageAt(null, 0)); hudBar(0);
      hudBanner(BANNER_BLOCKED, 'good');
      hudPhase('Attack failed: Defend Live intercepted every path');
      logLine('info', '[defend] ' + BANNER_BLOCKED + '. $0 breach cost.');
      playSfx('win');
      sim = null; isSimulating = false; defendActive = false; setSimUi(); draw();
      return;
    }
    if (def && !def.result && !def.full && Object.keys(sim.reached).length) {
      /* The attack reached the crown jewel before containment finished: too late, the full figures land. */
      def.full = true; def.share = 1; defendActive = false; hudTimer('Too late', false);
      logLine('bad', '[defend] the attack reached the crown jewel before containment finished. Full exposure.');
    }
    if (def && !def.result && !def.full && sim.t >= def.endMs) {
      /* Containment complete: every path still open is cut and the tally locks at the scaled share. */
      sim.paths.forEach(function (p, pi) { if (!sim.blocked[pi]) { sim.blocked[pi] = true; var e = p[Math.min(p.length - 1, 1)], m = edgeMid(e.id); addFx('shield', m.x, m.y, '', 'flash'); addFx('lock', m.x, m.y - 14); } });
      var dmg = damageAt(activeBreach(), def.share), secs = def.clickMs / state.speed / 1000;
      def.result = 'contained';
      hudTimer('Contained', true);
      hudDamage(dmg); hudBar(0);
      hudBanner(BANNER_CONTAINED + ' in ' + secs.toFixed(1) + 's', 'good');
      hudPhase('Reaction time: ' + secs.toFixed(1) + 's. Damage locked in at ' + fmtInt(dmg.records) + ' records');
      logLine('info', '[defend] ' + BANNER_CONTAINED + ' Reaction time ' + secs.toFixed(1) + 's, locked at ' + fmtInt(dmg.records) + ' records / $' + dmg.costM.toFixed(2) + 'M');
      playSfx('win');
      sim = null; isSimulating = false; defendActive = false; setSimUi(); draw();
      return;
    }
    if (!sim.armedRun) {
      var rx = reactionShare(sim.t, sim.fullMs), uncontained = !def || def.full;
      if (!def) {
        var leftMs = Math.max(0, (Math.min(sim.fullMs, sim.crownMs) - sim.t) / state.speed);
        hudTimer(leftMs > 0 ? (leftMs / 1000).toFixed(1) + 's' : 'Full impact', false);
        hudBar(1 - Math.min(1, sim.t / sim.fullMs));
      }
      /* Ticker: climbs along the smoothstep curve to the full figures by the 5 s mark, never behind the exfiltration phase. */
      hudDamage(damageAt(activeBreach(), uncontained && pa.index === 3 ? Math.max(rx, pa.done ? 1 : pa.progress) : rx));
    }
    if (dirty) { draw(); live = $('fxlive'); }
    if (live) {
      live.innerHTML = '';
      sim.hops.forEach(function (h) {
        if (!sim.blocked[h.pathIndex] && sim.started[h.key] && !sim.done[h.key]) drawPacket(live, state.geom[h.edgeId], (sim.t - h.startMs) / (h.endMs - h.startMs), 'attacker packet');
      });
      if (pa.index === 3) {
        sim.paths.forEach(function (p, pi) {
          if (sim.blocked[pi]) return;
          for (var k = 0; k < 3; k++) {
            var u = (pa.progress * 2 + k / 3) % 1, L = p.length, idx = Math.min(L - 1, Math.floor(u * L)), fr = u * L - idx;
            var e = p[L - 1 - idx];
            if (state.geom[e.id]) drawPacket(live, state.geom[e.id], 1 - fr, 'exfil ' + (k % 2 ? 'red' : 'gold'));
          }
        });
      }
    }
    if (pa.done) {
      var n = Object.keys(state.compromised).length;
      hudDamage(activeFull());
      hudBanner(BANNER_BREACHED, 'bad');
      hudTimer('Breached', false); playSfx('lose');
      logLine('info', '[sim] simulation complete, ' + n + ' node(s) compromised');
      sim = null; isSimulating = false; defendActive = false; setSimUi(); draw();
      return;
    }
    if (!sim.paused) sim.raf = requestAnimationFrame(simStep);
  }

  /* ---------- pause, resume and hop stepping ---------- */
  /* While paused the effective breach time (sim.t) is frozen, so the 5 s reaction window does not elapse. A Defend Live click while
     paused is stamped with the frozen time. */
  function syncPaused() { if (sim && sim.mode === 'breach' && sim.paused) breachStep(); }

  function togglePause() {
    if (!sim || sim.mode !== 'breach') return;
    if (sim.paused) {
      sim.paused = false; sim.last = null;
      logLine('info', '[sim] resumed at ' + (sim.t / 1000).toFixed(1) + 's effective breach time');
      setSimUi();
      sim.raf = requestAnimationFrame(simStep);
    } else {
      sim.paused = true;
      if (sim.raf !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(sim.raf);
      sim.raf = null;
      logLine('info', '[sim] paused at ' + (sim.t / 1000).toFixed(1) + 's effective breach time (reaction window frozen)');
      setSimUi();
    }
  }

  /* Next hop boundary: the earliest start of a hop that has not begun, else the earliest end of a hop in progress. */
  function nextHopMs() {
    var live = sim.hops.filter(function (h) { return !sim.blocked[h.pathIndex]; });
    var starts = live.filter(function (h) { return !sim.started[h.key] && h.startMs > sim.t; }).map(function (h) { return h.startMs; });
    if (!starts.length) starts = live.filter(function (h) { return !sim.done[h.key] && h.endMs > sim.t; }).map(function (h) { return h.endMs; });
    return starts.length ? Math.min.apply(null, starts) : null;
  }

  function stepHop() {
    if (!sim || sim.mode !== 'breach' || !sim.paused) return;
    var t = nextHopMs();
    if (t === null) { logLine('info', '[sim] no further hop to step to'); return; }
    sim.t = t;
    logLine('info', '[sim] stepped one hop to ' + (t / 1000).toFixed(1) + 's');
    breachStep();
  }

  /* ---------- one-click blue team countermeasures ---------- */
  function setCmStatus(text) { var e = $('cm-status'); if (e) e.textContent = text; }

  function runCountermeasure(key) {
    var cm = COUNTERMEASURES[key];
    if (!cm || !state.graph || !isDefending()) return;
    var focus = state.sel && state.sel.type === 'node' ? state.sel.id : null;
    var edges = countermeasureEdges(state.graph, state.analysis, state.severed, key, focus), n = 0;
    edges.forEach(function (e) { if (sevEdgeLive(e)) n++; });
    if (!n) {
      logLine('info', '[defend] ' + cm.label + ': nothing exploitable to ' + (key === 'revoke' ? 'revoke' : key === 'isolate' ? 'isolate' : 'block'));
      setCmStatus(cm.label + ': no matching exploitable path.');
      return;
    }
    playSfx('shield');
    logLine('info', '[defend] ' + cm.label + ': ' + cm.text + ', severed ' + n + ' edge(s)' + (focus ? ' near ' + lbl(focus) : ''));
    refresh();
    setCmStatus(cm.label + ': severed ' + n + ' edge(s). ' + state.analysis.paths.length + ' open path(s), score ' + state.analysis.score + '.');
    syncPaused();
  }

  /* ---------- node inspector with quick misconfiguration toggles ---------- */
  function renderInspector() {
    var box = $('node-inspector');
    if (!box) return;
    var g = state.graph, n = g && state.inspect && g.byId[state.inspect];
    if (!n || n.id === 'internet') { box.style.display = 'none'; box.textContent = ''; return; }
    var info = nodeInspector(g, n.id, state.severed);
    box.textContent = '';
    box.style.display = '';
    var head = html('div', 'tip-head', null, box);
    html('span', 'tip-icon', info.icon, head);
    html('span', 'tip-title', info.title, head);
    html('span', 'muted', info.type + ' / ' + info.zone, head);
    html('div', 'muted', 'Blast radius: ' + info.downstream + ' downstream node' + (info.downstream === 1 ? '' : 's') + '. Exploit difficulty: ' + info.difficulty + '.', box);
    var toggles = nodeToggles(n, state.data);
    if (!toggles.length) html('div', 'muted', 'No quick toggles for this resource type.', box);
    var grid = html('div', 'insp-toggles', null, box);
    toggles.forEach(function (tg) {
      var b = html('button', 'chaos-btn' + (tg.on ? ' secure' : ' on'), tg.label + ': ' + (tg.on ? 'ON' : 'OFF'), grid);
      b.setAttribute('aria-pressed', tg.on ? 'true' : 'false');
      b.setAttribute('data-toggle', tg.key);
      if (!applyNodeToggle(state.data, n.id, tg.key, !tg.on).changed) { b.disabled = true; b.title = 'Nothing applied by the inspector to revert'; }
      b.addEventListener('click', function () { toggleNode(n.id, tg.key); });
    });
  }

  function toggleNode(nodeId, key) {
    var d;
    try { d = JSON.parse($('json').value); } catch (err) { $('error').textContent = 'Fix the JSON first: ' + err.message; return; }
    var node = arr(d.nodes).filter(function (x) { return x.id === nodeId; })[0];
    var cur = node && nodeToggles(node, d).filter(function (t) { return t.key === key; })[0];
    if (!cur) return;
    var r = applyNodeToggle(d, nodeId, key, !cur.on);
    if (!r.changed) { logLine('info', '[inspector] ' + cur.label + ' on ' + lbl(nodeId) + ' was not changed by the inspector, nothing to revert'); return; }
    var wasRunning = isDefending();
    if (sim) {
      /* A breach or armed Defend Live window is live: swap in the new topology without stopping it. Defense state, severed edges,
         compromised nodes and the effective breach clock are kept. Attack paths whose edges no longer exist are cut. */
      var dd;
      try { dd = JSON.parse(JSON.stringify(r.data)); } catch (e2) { return; }
      var v = validate(dd);
      if (v) { $('error').textContent = 'Schema error: ' + v; return; }
      $('error').textContent = '';
      $('json').value = JSON.stringify(r.data, null, 2);
      state.graph = buildGraph(dd); state.data = dd;
      var kept = {};
      Object.keys(state.severed || {}).forEach(function (id) { if (state.severed[id] && state.graph.edges.some(function (e) { return e.id === id; })) kept[id] = true; });
      state.severed = kept;
      state.storyKey = PRESETS[state.presetKey] && JSON.stringify(dd) === JSON.stringify(PRESETS[state.presetKey].data) ? state.presetKey : null;
      if (sim.mode === 'breach') {
        sim.paths.forEach(function (p, pi) {
          if (sim.blocked[pi] || sim.reached[pi]) return;
          if (p.some(function (e, k) { return !state.graph.edges.some(function (x) { return x.id === e.id; }) && !sim.done[pi + ':' + k]; })) { sim.blocked[pi] = true; logLine('info', '[inspector] attack path ' + (pi + 1) + ' no longer exists after the change'); }
        });
      }
    } else {
      var keepArmed = defendArmed, keepSevered = state.severed || {};
      $('json').value = JSON.stringify(r.data, null, 2);
      if (!loadText()) return;
      /* Keep the defender's progress: re-arm Defend Live and carry over severed edges that still exist. */
      defendArmed = keepArmed;
      Object.keys(keepSevered).forEach(function (id) { if (keepSevered[id] && state.graph.edges.some(function (e) { return e.id === id; })) state.severed[id] = keepSevered[id]; });
      setSimUi();
      if (defendArmed) setBadge(BADGE_ARMED, 'good');
    }
    state.inspect = nodeId; state.sel = { type: 'node', id: nodeId };
    refresh();
    syncPaused();
    logLine(cur.on ? 'bad' : 'info', '[inspector] ' + cur.label + ' ' + (cur.on ? 'disabled' : 'enabled') + ' on ' + lbl(nodeId) + ', ' + state.analysis.paths.length + ' open path(s), score ' + state.analysis.score + (wasRunning ? ' (running breach, Defend Live and severed edges kept)' : ''));
  }

  /* ---------- clickable threat advisories ---------- */
  function runAdvisory(key) {
    var adv = ADVISORIES[key];
    if (!adv || !state.graph) return;
    var t = advisoryTargets(state.graph, state.analysis, key), loaded = false;
    if (!t.count && adv.preset && state.presetKey !== adv.preset) {
      $('preset').value = adv.preset;
      loadPreset(adv.preset); fitGraph(); loaded = true;
      t = advisoryTargets(state.graph, state.analysis, key);
    }
    state.sel = null; state.inspect = null;
    state.highlight = t.count ? { nodes: t.nodes, edges: t.edges } : null;
    refresh();
    logLine('info', '[advisory] ' + adv.title + ': ' + (loaded ? 'loaded scenario "' + PRESETS[adv.preset].title + '", ' : '') +
      (t.count ? 'highlighted ' + t.count + ' exploitable edge(s) and ' + Object.keys(t.nodes).length + ' node(s)' : 'no exploitable exposure of this kind in the current topology'));
  }

  /* ---------- zoom, pan, search ---------- */
  function zoomBy(factor) {
    var v = state.view, k = Math.max(0.4, Math.min(4, v.k * factor)), r = k / v.k;
    v.x = VW / 2 - (VW / 2 - v.x) * r; v.y = VH / 2 - (VH / 2 - v.y) * r; v.k = k;
    applyView(false);
  }

  function centerOnMatch() {
    var p = state.firstMatch;
    if (!p) return;
    state.view.x = VW / 2 - p.x * state.view.k; state.view.y = VH / 2 - p.y * state.view.k;
    applyView(false);
  }

  function setupPan(svg) {
    var pts = {}, drag = null, pinch = null, MOVE_THRESHOLD = 5;
    function count() { return Object.keys(pts).length; }
    function dist() { var k = Object.keys(pts); return Math.sqrt(Math.pow(pts[k[0]].x - pts[k[1]].x, 2) + Math.pow(pts[k[0]].y - pts[k[1]].y, 2)); }
    function scale() {
      var r = svg.getBoundingClientRect && svg.getBoundingClientRect();
      var w = (r && r.width) || VW, h = (r && r.height) || VH;
      return VW / w > VH / h ? VW / w : VH / h; /* viewBox units per pixel under preserveAspectRatio meet */
    }
    function start(ev) {
      pts[ev.pointerId] = { x: ev.clientX, y: ev.clientY, sx: ev.clientX, sy: ev.clientY, captured: false };
      if (count() === 2) { drag = null; pinch = { d: dist() || 1 }; }
      else { drag = { x: ev.clientX, y: ev.clientY, vx: state.view.x, vy: state.view.y }; }
    }
    /* Capture lazily so a plain click still reaches the node or edge under the pointer. */
    function maybeCapture(ev, p) {
      if (p.captured) return;
      if (Math.abs(ev.clientX - p.sx) < MOVE_THRESHOLD && Math.abs(ev.clientY - p.sy) < MOVE_THRESHOLD) return;
      p.captured = true;
      if (svg.setPointerCapture && ev.pointerId !== undefined) { try { svg.setPointerCapture(ev.pointerId); } catch (err) { /* synthetic pointer */ } }
    }
    function move(ev) {
      var p = pts[ev.pointerId];
      if (!p) return;
      p.x = ev.clientX; p.y = ev.clientY;
      maybeCapture(ev, p);
      if (pinch && count() === 2) {
        var d = dist() || 1; zoomBy(d / pinch.d); pinch.d = d; return;
      }
      if (!drag) return;
      var s = scale();
      state.view.x = drag.vx + (ev.clientX - drag.x) * s; state.view.y = drag.vy + (ev.clientY - drag.y) * s;
      applyView(true);
    }
    function end(ev) {
      delete pts[ev.pointerId];
      pinch = null;
      var k = Object.keys(pts);
      drag = k.length === 1 ? { x: pts[k[0]].x, y: pts[k[0]].y, vx: state.view.x, vy: state.view.y } : null;
    }
    svg.addEventListener('pointerdown', start);
    svg.addEventListener('pointermove', move);
    svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', end); svg.addEventListener('pointerleave', end);
    svg.addEventListener('wheel', function (ev) { if (ev.preventDefault) ev.preventDefault(); zoomBy(ev.deltaY < 0 ? 1.15 : 1 / 1.15); });
  }

  /* ---------- exports and clipboard ---------- */
  function download(name, mime, text) {
    var blob = new Blob([text], { type: mime }), url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function reportState() { return { graph: state.graph, severed: state.severed, presetKey: state.presetKey, generatedAt: new Date().toISOString() }; }

  function copyText(text) {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { fallbackCopy(text); });
    }
    fallbackCopy(text);
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (err) { /* clipboard unavailable */ }
    document.body.removeChild(ta);
  }

  /* ---------- keyboard ---------- */
  function onKey(ev) {
    var tag = ev.target && ev.target.tagName ? String(ev.target.tagName).toUpperCase() : '';
    if (ev.key === 'Escape' && state.query) { state.query = ''; $('search').value = ''; draw(); return; }
    if (tag === 'TEXTAREA' || tag === 'INPUT' || tag === 'SELECT') return;
    var isSpace = ev.key === ' ' || ev.key === 'Spacebar';
    if (isSpace && (tag === 'BUTTON' || (ev.target && typeof ev.target.getAttribute === 'function' && ev.target.getAttribute('role') === 'button'))) return; /* let the focused button or role=button item (advisory) handle Space */
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var k = ev.key;
    if (k === ' ' || k === 'Spacebar') { if (ev.preventDefault) ev.preventDefault(); simulate(); }
    else if (k === 'd' || k === 'D') defend();
    else if (k === 's' || k === 'S') toggleSever();
    else if (k === 'r' || k === 'R') resetAll();
  }

  function init() {
    var sel = $('preset');
    Object.keys(PRESETS).forEach(function (k) {
      var o = document.createElement('option'); o.value = k; o.textContent = PRESETS[k].title; sel.appendChild(o);
    });
    sel.addEventListener('change', function () { loadPreset(sel.value); fitGraph(); });
    $('analyze').addEventListener('click', loadText);
    $('reset').addEventListener('click', function () { loadPreset(sel.value); });
    $('format-btn').addEventListener('click', function () {
      var badge = $('format-badge');
      try {
        $('json').value = JSON.stringify(JSON.parse($('json').value), null, 2);
        $('error').textContent = '';
        badge.textContent = '\u2713 JSON formatted'; badge.className = 'format-badge show';
        setTimeout(function () { badge.textContent = ''; badge.className = 'format-badge'; }, 2000);
      } catch (err) {
        badge.textContent = ''; badge.className = 'format-badge';
        $('error').textContent = 'Invalid JSON: ' + err.message;
      }
    });
    $('sever').addEventListener('click', toggleSever);
    $('severall').addEventListener('click', function () { setAll(true); });
    $('restore').addEventListener('click', function () { setAll(false); });
    $('copy').addEventListener('click', function () {
      if (!currentFix()) return;
      copyText($('fix').textContent);
      $('copy').textContent = '\u2713 Copied!';
      $('copy').className = 'btn copied';
      setTimeout(function () { $('copy').textContent = TAB_LABEL[state.tab]; $('copy').className = 'btn'; }, 1400);
    });
    ['json', 'terraform', 'cli'].forEach(function (t) { $('tab-' + t).addEventListener('click', function () { setTab(t); }); });
    $('simulate').addEventListener('click', simulate);
    $('defend-live-btn').addEventListener('click', defend);
    $('sfx').addEventListener('click', toggleSfx);
    $('sfx').textContent = '\uD83D\uDD07 SFX Off';
    $('speed').addEventListener('click', function () { state.speed = state.speed === 1 ? 2 : 1; $('speed').textContent = state.speed + 'x'; });
    $('zin').addEventListener('click', function () { zoomBy(1.25); });
    $('zout').addEventListener('click', function () { zoomBy(0.8); });
    $('fit').addEventListener('click', fitGraph);
    $('zreset').addEventListener('click', function () { state.view = { x: 0, y: 0, k: 1 }; applyView(false); });
    $('search').addEventListener('input', function () { state.query = $('search').value.trim().toLowerCase(); draw(); centerOnMatch(); });
    $('exp-md').addEventListener('click', function () {
      download('blastradius-executive-report-' + state.presetKey + '.md', 'text/markdown', buildExecutiveReport(reportState()));
    });
    $('exp-json').addEventListener('click', function () {
      download('blastradius-audit-findings-' + state.presetKey + '.json', 'application/json', JSON.stringify(buildAuditFindings(reportState()), null, 2));
    });
    $('console-toggle').addEventListener('click', function () {
      var c = $('console'), collapsed = c.className.indexOf('collapsed') >= 0;
      c.className = 'console' + (collapsed ? '' : ' collapsed');
      $('console-toggle').textContent = collapsed ? 'Collapse' : 'Expand';
      $('console-toggle').setAttribute('aria-expanded', collapsed ? 'true' : 'false');
    });
    $('sim-pause').addEventListener('click', togglePause);
    $('sim-step').addEventListener('click', stepHop);
    ['isolate', 'revoke', 'blockStorage'].forEach(function (k) { $('cm-' + k).addEventListener('click', function () { runCountermeasure(k); }); });
    Object.keys(ADVISORIES).forEach(function (k) {
      var li = $('adv-' + k);
      li.addEventListener('click', function () { runAdvisory(k); });
      li.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') { if (ev.preventDefault) ev.preventDefault(); runAdvisory(k); } });
    });
    CHAOS_KEYS.forEach(function (k) { $('chaos-' + k).addEventListener('click', function () { toggleChaos(k); }); });
    $('detect-copy').addEventListener('click', function () {
      copyText($('detect-rule').textContent);
      $('detect-copy').textContent = '\u2713 Copied!';
      setTimeout(function () { $('detect-copy').textContent = 'Copy detection rule'; }, 1400);
    });
    $('console-clear').addEventListener('click', function () { $('console-body').innerHTML = ''; });
    setupPan($('graph'));
    document.addEventListener('keydown', onKey);
    loadPreset('s3rds');
    fitGraph();
    logLine('info', '[sim] telemetry console ready. Press Space or Simulate Breach to replay the attack.');
  }
  init();
})(typeof window !== 'undefined' ? window : this);
