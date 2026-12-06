import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoReport,
  filterReportWithBaseline,
  formatSarif,
  lintTerraform,
  loadBaseline,
  loadConfig,
  saveBaseline,
} from "../src/index.js";

describe("iacguard", () => {
  it("catches public S3, open CIDR, unencrypted RDS, public RDS, hardcoded secrets, IMDSv1, wildcard IAM & HTTP listeners", () => {
    const tf = `
resource "aws_s3_bucket" "b" { acl = "public-read" }
resource "aws_db_instance" "d" {
  publicly_accessible = true
  storage_encrypted = false
  password = "PlainTextPassword99"
}
resource "aws_security_group" "sg" { cidr_blocks = ["0.0.0.0/0"] }
resource "aws_lb_listener" "l" { protocol = "HTTP" }
resource "aws_instance" "i" { http_tokens = "optional" }
resource "aws_iam_policy" "p" { policy = "{\\"Action\\": \\"*\\"}" }
resource "aws_s3_bucket_public_access_block" "pab" { block_public_acls = false }
resource "aws_kms_key" "k" { deletion_window_in_days = 3 }
`;
    const rules = lintTerraform(tf).map((f) => f.rule);
    expect(rules).toContain("TF001-PUBLIC-S3-ACL");
    expect(rules).toContain("TF002-OPEN-CIDR");
    expect(rules).toContain("TF003-UNENCRYPTED-STORAGE");
    expect(rules).toContain("TF004-PUBLIC-RDS");
    expect(rules).toContain("TF005-HARDCODED-SECRET");
    expect(rules).toContain("TF006-WILDCARD-IAM");
    expect(rules).toContain("TF007-HTTP-LISTENER");
    expect(rules).toContain("TF008-IMDSV1-ENABLED");
    expect(rules).toContain("TF009-S3-PUBLIC-BLOCK-OFF");
    expect(rules).toContain("TF010-SHORT-KMS-DELETION");
  });

  it("supports inline suppression, baseline diffing, .iacguardrc.json, and SARIF 2.1.0", () => {
    const clean = `
# iacguard-disable-next-line TF007-HTTP-LISTENER
protocol = "HTTP"
acl = "private"
storage_encrypted = true
`;
    expect(lintTerraform(clean)).toHaveLength(0);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "iacguard-"));
    fs.writeFileSync(path.join(tmp, ".iacguardrc.json"), JSON.stringify({ failOnHigh: true }), "utf8");
    expect(loadConfig(tmp).failOnHigh).toBe(true);

    const demo = buildDemoReport();
    const bl = path.join(tmp, "baseline.json");
    saveBaseline(bl, demo.findings);
    const diff = filterReportWithBaseline(demo, loadBaseline(bl));
    expect(diff.suppressedByBaseline).toBe(demo.totalFindings);
    expect(diff.report.totalFindings).toBe(0);

    const sarif = JSON.parse(formatSarif(demo));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("iacguard");
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
