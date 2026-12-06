import { describe, expect, it } from "vitest";
import { lintTerraform } from "../src/index.js";

describe("iacguard v0.2.0 multi-cloud rules", () => {
  it("catches GCP public IAM, GCP open firewall, Azure public blob, Azure HTTP-only, and disabled versioning", () => {
    const tf = `
resource "google_storage_bucket_iam_member" "pub" { member = "allUsers" }
resource "google_compute_firewall" "open" { source_ranges = ["0.0.0.0/0"] }
resource "azurerm_storage_account" "pub" {
  allow_nested_items_to_be_public = true
  https_traffic_only_enabled = false
}
resource "aws_s3_bucket" "state" { versioning { enabled = false } }
`;
    const rules = lintTerraform(tf, "multi.tf").map((f) => f.rule);
    expect(rules).toContain("TF011-GCP-PUBLIC-IAM");
    expect(rules).toContain("TF012-GCP-OPEN-FIREWALL");
    expect(rules).toContain("TF013-AZURE-PUBLIC-BLOB");
    expect(rules).toContain("TF014-AZURE-HTTPS-OFF");
    expect(rules).toContain("TF015-BUCKET-VERSIONING-OFF");
  });
});
