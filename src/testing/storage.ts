// Owns S3 bucket and SQS queue transport/public-access security assertions
// over synthesized CDK templates.

import {
  assertNoViolations,
  referencesLogicalId,
  resourcesOfType,
  type CfnResourceRecord,
  type TemplateInput,
} from './template';

export interface S3SecurityAssertionOptions {
  /** Require `VersioningConfiguration.Status === 'Enabled'` on every bucket. Defaults to `false`. */
  readonly requireVersioning?: boolean;
  /** Bucket logical ID patterns exempt from S3 security checks. */
  readonly exemptBucketLogicalIdPatterns?: ReadonlyArray<RegExp>;
}

export interface SqsSecurityAssertionOptions {
  /** Queue logical ID patterns exempt from SQS TLS checks. */
  readonly exemptQueueLogicalIdPatterns?: ReadonlyArray<RegExp>;
}

interface PolicyDocument {
  readonly Statement?: ReadonlyArray<{
    readonly Effect?: string;
    readonly Principal?: unknown;
    readonly Condition?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  }>;
}

function isWildcardPrincipal(principal: unknown): boolean {
  if (principal === '*') return true;
  if (principal && typeof principal === 'object') {
    const aws = (principal as Record<string, unknown>).AWS;
    return aws === '*' || (Array.isArray(aws) && aws.includes('*'));
  }
  return false;
}

function refusesPlaintextTransport(document: PolicyDocument | undefined): boolean {
  return (document?.Statement ?? []).some(statement => {
    if (statement.Effect !== 'Deny') return false;
    if (!isWildcardPrincipal(statement.Principal)) return false;
    const secureTransport = statement.Condition?.Bool?.['aws:SecureTransport'];
    return secureTransport === 'false' || secureTransport === false;
  });
}

function policiesForTarget(
  template: TemplateInput,
  policyType: 'AWS::S3::BucketPolicy' | 'AWS::SQS::QueuePolicy',
  targetLogicalId: string,
): Array<[string, CfnResourceRecord]> {
  return resourcesOfType(template, policyType).filter(([, policy]) => {
    const target = policyType === 'AWS::S3::BucketPolicy'
      ? policy.Properties?.Bucket
      : policy.Properties?.Queues;
    return referencesLogicalId(target, targetLogicalId);
  });
}

const PUBLIC_ACCESS_FLAGS = [
  'BlockPublicAcls',
  'BlockPublicPolicy',
  'IgnorePublicAcls',
  'RestrictPublicBuckets',
] as const;

/**
 * Finds any `AWS::S3::Bucket` in `template` missing full public-access block,
 * missing a single TLS-enforcing `AWS::S3::BucketPolicy`, or (when requested)
 * missing bucket versioning.
 */
export function findInsecureS3Buckets(
  template: TemplateInput,
  options: S3SecurityAssertionOptions = {},
): string[] {
  const violations: string[] = [];

  for (const [id, bucket] of resourcesOfType(template, 'AWS::S3::Bucket')) {
    if ((options.exemptBucketLogicalIdPatterns ?? []).some(pattern => pattern.test(id))) continue;

    const props = bucket.Properties ?? {};
    const pab = props.PublicAccessBlockConfiguration as Record<string, unknown> | undefined;
    for (const flag of PUBLIC_ACCESS_FLAGS) {
      if (pab?.[flag] !== true) {
        violations.push(`${id}: AWS::S3::Bucket missing PublicAccessBlockConfiguration.${flag}=true`);
      }
    }

    if (options.requireVersioning) {
      const versioning = props.VersioningConfiguration as Record<string, unknown> | undefined;
      if (versioning?.Status !== 'Enabled') {
        violations.push(`${id}: AWS::S3::Bucket missing VersioningConfiguration.Status="Enabled"`);
      }
    }

    const policies = policiesForTarget(template, 'AWS::S3::BucketPolicy', id);
    if (policies.length !== 1) {
      violations.push(`${id}: expected exactly 1 AWS::S3::BucketPolicy, found ${policies.length}`);
    } else if (!refusesPlaintextTransport(policies[0][1].Properties?.PolicyDocument as PolicyDocument | undefined)) {
      violations.push(`${id}: AWS::S3::BucketPolicy does not deny aws:SecureTransport=false`);
    }
  }

  return violations;
}

/** Asserts that every S3 bucket in `template` blocks public access and enforces TLS-only transport. */
export function assertSecureS3Buckets(
  template: TemplateInput,
  options: S3SecurityAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findInsecureS3Buckets(template, options), 'insecure S3 buckets', label);
}

/**
 * Finds any `AWS::SQS::Queue` in `template` missing a single TLS-enforcing
 * `AWS::SQS::QueuePolicy`.
 */
export function findInsecureSqsQueues(
  template: TemplateInput,
  options: SqsSecurityAssertionOptions = {},
): string[] {
  const violations: string[] = [];

  for (const [id] of resourcesOfType(template, 'AWS::SQS::Queue')) {
    if ((options.exemptQueueLogicalIdPatterns ?? []).some(pattern => pattern.test(id))) continue;
    const policies = policiesForTarget(template, 'AWS::SQS::QueuePolicy', id);
    if (policies.length !== 1) {
      violations.push(`${id}: expected exactly 1 AWS::SQS::QueuePolicy, found ${policies.length}`);
    } else if (!refusesPlaintextTransport(policies[0][1].Properties?.PolicyDocument as PolicyDocument | undefined)) {
      violations.push(`${id}: AWS::SQS::QueuePolicy does not deny aws:SecureTransport=false`);
    }
  }

  return violations;
}

/** Asserts that every SQS queue in `template` enforces TLS-only transport. */
export function assertSecureSqsQueues(
  template: TemplateInput,
  options: SqsSecurityAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findInsecureSqsQueues(template, options), 'insecure SQS queues', label);
}
