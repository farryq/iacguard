import { describe, expect, it } from "vitest";
import { generateHardenedS3Terraform, lintTerraform } from "../src/index.js";

describe("iacguard v0.6.0 generateHardenedS3Terraform", () => {
  it("generates a hardened Terraform S3 module that passes lintTerraform with 0 findings", () => {
    const tf = generateHardenedS3Terraform("user_uploads", "acme-uploads-prod");
    expect(tf).toContain("aws_s3_bucket_public_access_block");
    expect(tf).toContain("sse_algorithm = \"AES256\"");
    expect(lintTerraform(tf, "s3.tf")).toHaveLength(0);
  });
});
