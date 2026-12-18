// Owns the two-rule versioned S3 Object Lock audit lifecycle helper
// (`auditEventLifecycle`). S3 rejects setting both `ExpirationInDays` and
// `ExpiredObjectDeleteMarker` in one lifecycle rule, so expiration and
// noncurrent/delete-marker cleanup are always emitted as two distinct rules.

import * as cdk from 'aws-cdk-lib';
import type * as s3 from 'aws-cdk-lib/aws-s3';

/** Default S3 Object Lock compliance retention period in days. */
export const AUDIT_LOCK_DAYS = 90;

/**
 * Default total retention period for audit events (just over one year and well
 * past the 90-day lock) before S3 lifecycle expires them.
 */
export const AUDIT_RETENTION_DAYS = 400;

/** Default number of days after becoming noncurrent before old versions are deleted. */
export const DEFAULT_NONCURRENT_EXPIRATION_DAYS = 1;

export interface AuditEventLifecycleOptions {
  /** Days before current audit objects receive a delete marker. Defaults to `400`. */
  readonly retentionDays?: number;
  /** Days before noncurrent versions are permanently removed. Defaults to `1`. */
  readonly noncurrentExpirationDays?: number;
  /**
   * Optional Object Lock duration in days. When supplied, the helper verifies
   * `retentionDays > lockDays` so lifecycle expiry never precedes the lock.
   */
  readonly lockDays?: number;
  /** Prefix used to build deterministic lifecycle rule IDs. Defaults to `'audit-events'`. */
  readonly ruleIdPrefix?: string;
}

function assertPositiveInteger(value: number, fieldName: string): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${fieldName} must be a positive integer, got ${value}`);
  }
}

/**
 * Produces the two-rule S3 lifecycle configuration required for versioned
 * Object Lock audit buckets:
 * 1. Places a delete marker on current versions after `retentionDays` (default 400).
 * 2. Permanently deletes noncurrent versions after `noncurrentExpirationDays`
 *    (default 1) and cleans up expired object delete markers.
 *
 * Objects still covered by an active Object Lock retention period are never
 * removed early by S3.
 */
export function auditEventLifecycle(options: AuditEventLifecycleOptions = {}): s3.LifecycleRule[] {
  const retentionDays = options.retentionDays ?? AUDIT_RETENTION_DAYS;
  const noncurrentExpirationDays = options.noncurrentExpirationDays ?? DEFAULT_NONCURRENT_EXPIRATION_DAYS;
  const ruleIdPrefix = (options.ruleIdPrefix ?? 'audit-events').trim();

  assertPositiveInteger(retentionDays, 'retentionDays');
  assertPositiveInteger(noncurrentExpirationDays, 'noncurrentExpirationDays');
  if (!ruleIdPrefix) {
    throw new Error('ruleIdPrefix must be non-empty');
  }
  if (options.lockDays !== undefined) {
    assertPositiveInteger(options.lockDays, 'lockDays');
    if (retentionDays <= options.lockDays) {
      throw new Error(
        `retentionDays (${retentionDays}) must be strictly greater than lockDays (${options.lockDays})`,
      );
    }
  }

  return [
    {
      id: `expire-${ruleIdPrefix}`,
      expiration: cdk.Duration.days(retentionDays),
    },
    {
      id: `expire-noncurrent-${ruleIdPrefix}`,
      noncurrentVersionExpiration: cdk.Duration.days(noncurrentExpirationDays),
      expiredObjectDeleteMarker: true,
    },
  ];
}
