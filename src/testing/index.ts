// Owns the public testing entrypoint (`@operation-leyline/cdk-platform/testing`)
// and the umbrella `assertPlatformGuardrails` assertion helper.

import {
  assertSecureCloudFrontDistributions,
  findInsecureCloudFrontDistributions,
  type CloudFrontSecurityOptions,
} from './cdn';
import {
  assertNoPhysicalNames,
  assertNoSecretEnvVars,
  findPhysicalNameViolations,
  findSecretEnvVarViolations,
  type SecretEnvVarAssertionOptions,
} from './hygiene';
import {
  assertNoWildcardIam,
  assertPinnedGitHubOidc,
  assertScopedServiceTrusts,
  findUnpinnedGitHubOidcTrusts,
  findUnscopedServiceTrusts,
  findWildcardIamStatements,
  type GitHubOidcAssertionOptions,
  type ServiceTrustAssertionOptions,
  type WildcardIamOptions,
} from './iam';
import { assertBoundedLogs, findUnboundedLogs } from './logs';
import {
  assertSecureS3Buckets,
  assertSecureSqsQueues,
  findInsecureS3Buckets,
  findInsecureSqsQueues,
  type S3SecurityAssertionOptions,
  type SqsSecurityAssertionOptions,
} from './storage';
import {
  assertDurableTables,
  findUndurableTables,
  type DurableTableAssertionOptions,
} from './tables';
import {
  assertNoViolations,
  referencesLogicalId,
  renderCfnValue,
  resourcesOfType,
  toTemplateJson,
  type CfnParameterRecord,
  type CfnResourceRecord,
  type CfnTemplate,
  type TemplateInput,
} from './template';

export interface PlatformGuardrailsOptions {
  readonly tables?: DurableTableAssertionOptions;
  readonly serviceTrusts?: ServiceTrustAssertionOptions;
  readonly wildcardIam?: WildcardIamOptions;
  readonly checkWildcardIam?: boolean;
  readonly githubOidc?: GitHubOidcAssertionOptions;
  readonly s3?: S3SecurityAssertionOptions;
  readonly sqs?: SqsSecurityAssertionOptions;
  readonly cloudFront?: CloudFrontSecurityOptions;
  readonly allowedPhysicalNames?: readonly string[];
  readonly secretEnvVars?: SecretEnvVarAssertionOptions;
}

/**
 * Runs the full platform security and durability check suite against a
 * synthesized `Template` or template JSON object:
 * - bounded Lambda & CloudWatch Logs retention,
 * - DynamoDB PITR and deletion protection,
 * - scoped AWS service trusts,
 * - optional wildcard IAM check (enabled by default; opt out via `checkWildcardIam: false`),
 * - pinned numeric GitHub OIDC trusts,
 * - S3 public-access block and TLS-only bucket policies,
 * - SQS TLS-only queue policies,
 * - CloudFront TLS 1.2 (2021) and 403 preservation,
 * - generated physical names and no secret Lambda environment variables.
 */
export function assertPlatformGuardrails(
  template: TemplateInput,
  options: PlatformGuardrailsOptions = {},
  label?: string,
): void {
  assertBoundedLogs(template, label);
  assertDurableTables(template, options.tables, label);
  assertScopedServiceTrusts(template, options.serviceTrusts, label);
  if (options.checkWildcardIam !== false) {
    assertNoWildcardIam(template, options.wildcardIam, label);
  }
  assertPinnedGitHubOidc(template, options.githubOidc, label);
  assertSecureS3Buckets(template, options.s3, label);
  assertSecureSqsQueues(template, options.sqs, label);
  assertSecureCloudFrontDistributions(template, options.cloudFront, label);
  assertNoPhysicalNames(template, options.allowedPhysicalNames, label);
  assertNoSecretEnvVars(template, options.secretEnvVars, label);
}

export {
  assertBoundedLogs,
  assertDurableTables,
  assertNoPhysicalNames,
  assertNoSecretEnvVars,
  assertNoViolations,
  assertNoWildcardIam,
  assertPinnedGitHubOidc,
  assertScopedServiceTrusts,
  assertSecureCloudFrontDistributions,
  assertSecureS3Buckets,
  assertSecureSqsQueues,
  findInsecureCloudFrontDistributions,
  findInsecureS3Buckets,
  findInsecureSqsQueues,
  findPhysicalNameViolations,
  findSecretEnvVarViolations,
  findUnboundedLogs,
  findUndurableTables,
  findUnpinnedGitHubOidcTrusts,
  findUnscopedServiceTrusts,
  findWildcardIamStatements,
  referencesLogicalId,
  renderCfnValue,
  resourcesOfType,
  toTemplateJson,
};
export type {
  CfnParameterRecord,
  CfnResourceRecord,
  CfnTemplate,
  CloudFrontSecurityOptions,
  DurableTableAssertionOptions,
  GitHubOidcAssertionOptions,
  S3SecurityAssertionOptions,
  SecretEnvVarAssertionOptions,
  ServiceTrustAssertionOptions,
  SqsSecurityAssertionOptions,
  TemplateInput,
  WildcardIamOptions,
};
