import { describe, expect, it } from "vitest";
import { lintTerraform } from "../src/auditor.js";

describe("iacguard v0.5.0 rules (22 multi-cloud rules)", () => {
  it("flags TF021-RDS-NO-BACKUP and TF022-EKS-PUBLIC-ENDPOINT", () => {
    const tf = `resource "aws_db_instance" "db" {\n  backup_retention_period = 0\n}\nresource "aws_eks_cluster" "k" {\n  vpc_config {\n    endpoint_public_access = true\n  }\n}\n`;
    const f = lintTerraform(tf, "infra.tf");
    expect(f.some((x) => x.rule === "TF021-RDS-NO-BACKUP")).toBe(true);
    expect(f.some((x) => x.rule === "TF022-EKS-PUBLIC-ENDPOINT")).toBe(true);
  });
});
