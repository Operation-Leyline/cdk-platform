// Owns DynamoDB durability assertions over synthesized CDK templates.

import { assertNoViolations, resourcesOfType, type TemplateInput } from './template';

export interface DurableTableAssertionOptions {
  /** Logical ID patterns completely exempt from PITR and deletion protection checks. */
  readonly exemptTableLogicalIdPatterns?: ReadonlyArray<RegExp>;
  /** Logical ID patterns exempt from PITR only (deletion protection is still required). */
  readonly exemptPitrLogicalIdPatterns?: ReadonlyArray<RegExp>;
}

interface CfnPitr {
  readonly PointInTimeRecoveryEnabled?: boolean;
}

interface CfnReplica {
  readonly Region?: string;
  readonly PointInTimeRecoverySpecification?: CfnPitr;
  readonly DeletionProtectionEnabled?: boolean;
}

function matchesAny(value: string, patterns: ReadonlyArray<RegExp> | undefined): boolean {
  return (patterns ?? []).some(pattern => pattern.test(value));
}

/**
 * Finds any `AWS::DynamoDB::Table` or `AWS::DynamoDB::GlobalTable` replica in
 * `template` that lacks point-in-time recovery or deletion protection,
 * respecting explicit logical-ID exemptions.
 */
export function findUndurableTables(
  template: TemplateInput,
  options: DurableTableAssertionOptions = {},
): string[] {
  const violations: string[] = [];

  for (const [id, table] of resourcesOfType(template, 'AWS::DynamoDB::Table')) {
    if (matchesAny(id, options.exemptTableLogicalIdPatterns)) continue;
    const props = table.Properties ?? {};
    const pitr = props.PointInTimeRecoverySpecification as CfnPitr | undefined;
    const pitrExempt = matchesAny(id, options.exemptPitrLogicalIdPatterns);

    if (!pitrExempt && pitr?.PointInTimeRecoveryEnabled !== true) {
      violations.push(`${id}: AWS::DynamoDB::Table missing PointInTimeRecoveryEnabled=true`);
    }
    if (props.DeletionProtectionEnabled !== true) {
      violations.push(`${id}: AWS::DynamoDB::Table missing DeletionProtectionEnabled=true`);
    }
  }

  for (const [id, table] of resourcesOfType(template, 'AWS::DynamoDB::GlobalTable')) {
    if (matchesAny(id, options.exemptTableLogicalIdPatterns)) continue;
    const props = table.Properties ?? {};
    const replicas = props.Replicas as CfnReplica[] | undefined;
    if (!Array.isArray(replicas) || replicas.length === 0) {
      violations.push(`${id}: AWS::DynamoDB::GlobalTable defines no replicas`);
      continue;
    }
    const pitrExempt = matchesAny(id, options.exemptPitrLogicalIdPatterns);
    for (const replica of replicas) {
      const region = replica.Region ?? '<unknown-region>';
      if (!pitrExempt && replica.PointInTimeRecoverySpecification?.PointInTimeRecoveryEnabled !== true) {
        violations.push(`${id}: GlobalTable replica (${region}) missing PointInTimeRecoveryEnabled=true`);
      }
      if (replica.DeletionProtectionEnabled !== true) {
        violations.push(`${id}: GlobalTable replica (${region}) missing DeletionProtectionEnabled=true`);
      }
    }
  }

  return violations;
}

/** Asserts that every DynamoDB table and global-table replica in `template` has PITR and deletion protection. */
export function assertDurableTables(
  template: TemplateInput,
  options: DurableTableAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findUndurableTables(template, options), 'DynamoDB durability violations', label);
}
