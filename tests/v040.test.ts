import { describe, expect, it } from "vitest";
import { lintTerraform } from "../src/auditor.js";

describe("iacguard v0.4.0 rules", () => {
  it("flags TF019-UNENCRYPTED-SQS-SNS", () => {
    const tf = `resource "aws_sqs_queue" "jobs" {\n  name = "jobs"\n  sqs_managed_sse_enabled = false\n}\n`;
    const findings = lintTerraform(tf, "queue.tf");
    expect(findings.some((f) => f.rule === "TF019-UNENCRYPTED-SQS-SNS")).toBe(true);
  });

  it("flags TF020-EXPOSED-SSH-RDP when port 22 or 3389 appears with 0.0.0.0/0", () => {
    const tf = `resource "aws_security_group" "bastion" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n`;
    const findings = lintTerraform(tf, "sg.tf");
    expect(findings.some((f) => f.rule === "TF020-EXPOSED-SSH-RDP")).toBe(true);
  });
});
