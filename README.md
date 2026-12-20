# iacguard

[![npm version](https://img.shields.io/npm/v/@farryq/iacguard.svg)](https://www.npmjs.com/package/@farryq/iacguard)
[![CI](https://github.com/farryq/iacguard/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/iacguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency local Terraform (`.tf`) security & cloud misconfiguration auditor.**

Catch public S3 ACLs, `0.0.0.0/0` security groups, unencrypted storage, publicly accessible RDS, hardcoded credentials, wildcard IAM policies, HTTP listeners, IMDSv1 (`http_tokens = "optional"`), disabled S3 public access blocks, and short KMS deletion windows in < 1 second.

## Highlights

- **10 High-Signal Cloud Security Rules**: `TF001`–`TF010`
- **SARIF 2.1.0 (`--format sarif`)**: Native GitHub Code Scanning upload
- **Baseline PR Diffing (`--save-baseline` / `--baseline`)**: Adopt on Day 1 without blocking on legacy infra debt
- **Inline Suppression & Config**: `# iacguard-disable-next-line <RULE>` and `.iacguardrc.json`

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/iacguard --demo

# Audit Terraform files in ./infra
npx @farryq/iacguard ./infra --fail-on-high

# Generate SARIF 2.1.0 report
npx @farryq/iacguard ./infra --format sarif --out iacguard.sarif
```

## License

MIT © [farryq](https://github.com/farryq)
