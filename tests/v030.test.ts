import { describe, expect, it } from "vitest";
import { lintTerraform } from "../src/index.js";

describe("iacguard v0.3.0 audit & container rules", () => {
  it("catches ECS privileged containers, disabled CloudTrail logging, and disabled default EBS encryption", () => {
    const tf = `
resource "aws_ecs_task_definition" "app" {
  container_definitions = "[{\\"privileged\\": true}]"
}
resource "aws_cloudtrail" "main" {
  enable_logging = false
}
resource "aws_ebs_encryption_by_default" "default" {
  enabled = false
}
`;
    const rules = lintTerraform(tf, "sec.tf").map((f) => f.rule);
    expect(rules).toContain("TF016-ECS-PRIVILEGED");
    expect(rules).toContain("TF017-CLOUDTRAIL-DISABLED");
    expect(rules).toContain("TF018-EBS-DEFAULT-UNENCRYPTED");
  });
});
