export {
  lintTerraform,
  auditPath,
  buildReport,
  buildDemoReport,
  generateHardenedS3Terraform,
  type Severity,
  type IacFinding,
  type IacReport,
  type IacLintOptions,
} from "./auditor.js";

export { formatTable, formatMarkdown, formatHtml, formatSarif } from "./reporter.js";

export {
  findingFingerprint,
  saveBaseline,
  loadBaseline,
  filterReportWithBaseline,
  loadConfig,
  type IacguardConfig,
  type BaselineFile,
} from "./baseline.js";
