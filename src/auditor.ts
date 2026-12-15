import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium";

export interface IacFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface IacReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: IacFinding[];
}

export interface IacLintOptions {
  ignoreRules?: string[];
}

const SKIP_DIRS = new Set([".git", ".terraform", "node_modules", "dist", "build", ".venv"]);

function parseDisabledRules(commentLine: string): Set<string> | null {
  const m = commentLine.match(/iacguard-disable(?:-next-line|-line)?(?:\s+([A-Z0-9,\s_-]+))?/i);
  if (!m) return null;
  if (!m[1] || !m[1].trim()) return new Set(["*"]);
  return new Set(
    m[1]
      .split(/[,\s]+/)
      .map((r) => r.trim().toUpperCase())
      .filter(Boolean)
  );
}

export function lintTerraform(
  content: string,
  fileLabel = "main.tf",
  options: IacLintOptions = {}
): IacFinding[] {
  const findings: IacFinding[] = [];
  const ignoredSet = new Set((options.ignoreRules ?? []).map((r) => r.toUpperCase()));
  const lines = content.split(/\r?\n/);

  const suppressedAtLine = new Map<number, Set<string>>();
  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    if (/iacguard-disable-next-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo + 1, rules);
    } else if (/iacguard-disable-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo, rules);
    }
  });

  const push = (f: IacFinding) => {
    const ruleUpper = f.rule.toUpperCase();
    if (ignoredSet.has(ruleUpper)) return;
    const lineSup = suppressedAtLine.get(f.line);
    if (lineSup && (lineSup.has("*") || lineSup.has(ruleUpper))) return;
    findings.push(f);
  };

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) return;

    if (/\bacl\s*=\s*["']public-read(?:-write)?["']/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF001-PUBLIC-S3-ACL",
        severity: "critical",
        message: "S3 bucket ACL grants public internet access.",
        fix: 'Set acl = "private" and enable aws_s3_bucket_public_access_block.',
      });
    }

    if (/\b(?:cidr_blocks|ipv6_cidr_blocks)\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF002-OPEN-CIDR",
        severity: "high",
        message: "Security group rule opens ingress/egress to the entire internet (0.0.0.0/0 or ::/0).",
        fix: "Restrict CIDR blocks to specific VPC subnets or corporate IP ranges.",
      });
    }

    if (/\b(?:storage_encrypted|encrypted)\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF003-UNENCRYPTED-STORAGE",
        severity: "high",
        message: "Storage encryption at rest is explicitly disabled.",
        fix: "Set storage_encrypted = true / encrypted = true with a KMS key.",
      });
    }

    if (/\bpublicly_accessible\s*=\s*true\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF004-PUBLIC-RDS",
        severity: "critical",
        message: "Database instance is publicly accessible from the internet.",
        fix: "Set publicly_accessible = false and place RDS in private subnets.",
      });
    }

    if (
      /\b(?:password|secret_key|access_key|master_password)\s*=\s*["'][^$"']{6,}["']/i.test(trimmed) ||
      /\bAKIA[0-9A-Z]{16}\b/.test(trimmed)
    ) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF005-HARDCODED-SECRET",
        severity: "critical",
        message: "Hardcoded credential or AWS access key detected in Terraform source.",
        fix: "Use a sensitive variable, AWS Secrets Manager, or OIDC role assumption.",
      });
    }

    if (/\\?"(?:Action|Resource)\\?"\s*:\s*(?:\\?"\*\\?"|\[\s*\\?"\*\\?"\s*\])/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF006-WILDCARD-IAM",
        severity: "critical",
        message: "IAM policy grants wildcard (*) Action or Resource permissions.",
        fix: "Scope IAM Action and Resource ARNs to least privilege.",
      });
    }

    if (/\bprotocol\s*=\s*["']HTTP["']/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF007-HTTP-LISTENER",
        severity: "medium",
        message: "Load balancer listener uses unencrypted HTTP.",
        fix: 'Use protocol = "HTTPS" with a TLS 1.2+ ssl_policy or redirect HTTP -> HTTPS.',
      });
    }

    if (/\bhttp_tokens\s*=\s*["']optional["']/i.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF008-IMDSV1-ENABLED",
        severity: "high",
        message: "EC2 metadata service allows IMDSv1 (http_tokens = optional), increasing SSRF credential-theft risk.",
        fix: 'Set http_tokens = "required" to enforce IMDSv2.',
      });
    }

    if (/\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF009-S3-PUBLIC-BLOCK-OFF",
        severity: "high",
        message: "S3 public access block safeguard is disabled.",
        fix: "Set all four aws_s3_bucket_public_access_block flags to true.",
      });
    }

    const delMatch = trimmed.match(/\bdeletion_window_in_days\s*=\s*(\d+)/);
    if (delMatch && Number(delMatch[1]) < 7) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF010-SHORT-KMS-DELETION",
        severity: "medium",
        message: `KMS deletion_window_in_days=${delMatch[1]} is below the 7-day safety minimum.`,
        fix: "Set deletion_window_in_days to at least 7 (recommended: 30).",
      });
    }

    if (/\b(?:allUsers|allAuthenticatedUsers)\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF011-GCP-PUBLIC-IAM",
        severity: "critical",
        message: "GCP IAM binding grants access to allUsers or allAuthenticatedUsers.",
        fix: "Replace public principal with a specific serviceAccount, user, or group.",
      });
    }

    if (/\bsource_ranges\s*=\s*\[[^\]]*["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF012-GCP-OPEN-FIREWALL",
        severity: "high",
        message: "GCP firewall rule allows ingress from 0.0.0.0/0 or ::/0.",
        fix: "Restrict source_ranges to internal VPC CIDRs or IAP (35.235.240.0/20).",
      });
    }

    if (/\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF013-AZURE-PUBLIC-BLOB",
        severity: "critical",
        message: "Azure Storage Account permits anonymous public blob access.",
        fix: "Set allow_nested_items_to_be_public = false.",
      });
    }

    if (/\b(?:enable_https_traffic_only|https_traffic_only_enabled)\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF014-AZURE-HTTPS-OFF",
        severity: "high",
        message: "Azure Storage Account disables HTTPS-only traffic enforcement.",
        fix: "Set https_traffic_only_enabled = true.",
      });
    }

    if (/\bversioning\b[^}]*\benabled\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF015-BUCKET-VERSIONING-OFF",
        severity: "medium",
        message: "Object storage versioning is explicitly disabled (risks accidental data loss).",
        fix: "Enable bucket versioning for state and production data buckets.",
      });
    }

    if (/\\?"privileged\\?"\s*:\s*true\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF016-ECS-PRIVILEGED",
        severity: "critical",
        message: "ECS container definition runs with privileged: true.",
        fix: 'Set "privileged": false in ECS container definitions.',
      });
    }

    if (/\benable_logging\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF017-CLOUDTRAIL-DISABLED",
        severity: "high",
        message: "Audit logging (CloudTrail / access logs) is explicitly disabled.",
        fix: "Set enable_logging = true to preserve security audit trails.",
      });
    }

    if (/\baws_ebs_encryption_by_default\b/.test(content) && /\benabled\s*=\s*false\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF018-EBS-DEFAULT-UNENCRYPTED",
        severity: "high",
        message: "Account-wide EBS default encryption is disabled.",
        fix: "Set enabled = true on aws_ebs_encryption_by_default.",
      });
    }

    if (/\bsqs_managed_sse_enabled\s*=\s*false\b/.test(trimmed) || /\bkms_master_key_id\s*=\s*["']\s*["']/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF019-UNENCRYPTED-SQS-SNS",
        severity: "medium",
        message: "SQS queue or SNS topic has server-side encryption disabled or empty KMS key.",
        fix: "Enable sqs_managed_sse_enabled = true or specify a valid kms_master_key_id.",
      });
    }

    if (
      /["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(content) &&
      /\bfrom_port\s*=\s*(?:22|3389)\b/.test(trimmed)
    ) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF020-EXPOSED-SSH-RDP",
        severity: "high",
        message: "SSH (22) or RDP (3389) port is exposed in a file with public 0.0.0.0/0 or ::/0 CIDR rules.",
        fix: "Restrict SSH/RDP ingress to a bastion subnet or use AWS SSM Session Manager.",
      });
    }

    if (/\bbackup_retention_period\s*=\s*0\b/.test(trimmed) || /\bskip_final_snapshot\s*=\s*true\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF021-RDS-NO-BACKUP",
        severity: "high",
        message: "Database disables automated backups (backup_retention_period = 0) or final snapshot.",
        fix: "Set backup_retention_period >= 7 and skip_final_snapshot = false in production.",
      });
    }

    if (/\bendpoint_public_access\s*=\s*true\b/.test(trimmed)) {
      push({
        file: fileLabel,
        line: lineNo,
        rule: "TF022-EKS-PUBLIC-ENDPOINT",
        severity: "high",
        message: "EKS cluster control plane endpoint is publicly exposed to the internet.",
        fix: "Set endpoint_public_access = false or restrict public_access_cidrs to corporate IPs.",
      });
    }
  });

  return findings;
}

export function buildReport(findings: IacFinding[], scannedFiles: number): IacReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string, options: IacLintOptions = {}): IacReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];

  if (stat.isFile()) {
    files.push(abs);
  } else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && /\.tf$/i.test(entry.name)) files.push(full);
      }
    };
    walk(abs);
  }

  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: IacFinding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintTerraform(fs.readFileSync(fp, "utf8"), rel, options));
  }
  return buildReport(findings, files.length);
}

export function generateHardenedS3Terraform(
  resourceName = "app_assets",
  bucketName = "my-app-private-assets"
): string {
  return `resource "aws_s3_bucket" "${resourceName}" {
  bucket = "${bucketName}"
}

resource "aws_s3_bucket_public_access_block" "${resourceName}" {
  bucket                  = aws_s3_bucket.${resourceName}.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "${resourceName}" {
  bucket = aws_s3_bucket.${resourceName}.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "${resourceName}" {
  bucket = aws_s3_bucket.${resourceName}.id
  versioning_configuration {
    status = "Enabled"
  }
}
`;
}

export function buildDemoReport(): IacReport {
  const demoTf = `resource "aws_s3_bucket" "data" {
  bucket = "acme-prod-data"
  acl    = "public-read"
}

resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
  password            = "SuperSecretDbPass99!"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "optional"
  }
}
`;
  return buildReport(lintTerraform(demoTf, "infra/main.tf"), 1);
}
