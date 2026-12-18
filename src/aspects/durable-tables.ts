// Owns the DynamoDB durability policy aspect (`DurableTables`) and the default
// retained-table settings it expects. Enforces PITR and deletion protection at
// synth; never mutates table definitions or makes AWS API calls.

import * as cdk from 'aws-cdk-lib';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import type { IConstruct } from 'constructs';

/**
 * Baseline props for durable on-demand DynamoDB tables: pay-per-request
 * billing, point-in-time recovery, deletion protection, and retention on stack
 * deletion.
 */
export const RETAINED_TABLE_DEFAULTS = {
  billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
  pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
  deletionProtection: true,
  removalPolicy: cdk.RemovalPolicy.RETAIN,
} as const;

export interface DurableTablesProps {
  /**
   * Construct IDs of tables completely exempt from both PITR and deletion
   * protection enforcement (for example, disposable cache or scratch tables).
   * Defaults to empty (every table must satisfy both checks).
   */
  readonly exemptTableIds?: ReadonlySet<string>;
  /**
   * Construct IDs of tables exempt from point-in-time recovery only while
   * keeping deletion protection enabled (for example, rebuildable derived
   * telemetry tables where PITR doubles storage cost). Defaults to empty.
   */
  readonly exemptPitrTableIds?: ReadonlySet<string>;
}

interface PitrSpec {
  readonly pointInTimeRecoveryEnabled?: boolean;
}

interface ReplicaSpec {
  readonly region?: string;
  readonly pointInTimeRecoverySpecification?: PitrSpec;
  readonly deletionProtectionEnabled?: boolean;
}

function tableConstructId(node: cdk.CfnResource): string {
  // L2 Table / TableV2 wrap the L1 resource under a child named "Resource".
  return node.node.id === 'Resource' ? (node.node.scope?.node.id ?? node.node.id) : node.node.id;
}

function resolved<T>(node: cdk.CfnResource, value: T): T {
  return cdk.Stack.of(node).resolve(value);
}

/**
 * Enforces point-in-time recovery and deletion protection on every
 * `AWS::DynamoDB::Table` and every replica of every `AWS::DynamoDB::GlobalTable`
 * at synth time, failing closed on any non-compliant table not explicitly
 * exempted.
 */
export class DurableTables implements cdk.IAspect {
  private readonly exemptTableIds: ReadonlySet<string>;
  private readonly exemptPitrTableIds: ReadonlySet<string>;

  constructor(props: DurableTablesProps = {}) {
    this.exemptTableIds = props.exemptTableIds ?? new Set<string>();
    this.exemptPitrTableIds = props.exemptPitrTableIds ?? new Set<string>();
  }

  visit(node: IConstruct): void {
    if (node instanceof dynamodb.CfnTable) {
      this.checkTable(node);
    } else if (node instanceof dynamodb.CfnGlobalTable) {
      this.checkGlobalTable(node);
    }
  }

  private checkTable(node: dynamodb.CfnTable): void {
    const id = tableConstructId(node);
    if (this.exemptTableIds.has(id)) return;

    const pitr = resolved(node, node.pointInTimeRecoverySpecification) as PitrSpec | undefined;
    const protection = resolved(node, node.deletionProtectionEnabled);
    const pitrExempt = this.exemptPitrTableIds.has(id);

    if (!pitrExempt && pitr?.pointInTimeRecoveryEnabled !== true) {
      throw new Error(
        `${node.node.path}: DynamoDB table must enable point-in-time recovery (or be listed in exemptTableIds / exemptPitrTableIds)`,
      );
    }
    if (protection !== true) {
      throw new Error(
        `${node.node.path}: DynamoDB table must enable deletion protection (or be listed in exemptTableIds)`,
      );
    }
  }

  private checkGlobalTable(node: dynamodb.CfnGlobalTable): void {
    const id = tableConstructId(node);
    if (this.exemptTableIds.has(id)) return;

    const replicas = resolved(node, node.replicas) as ReplicaSpec[] | undefined;
    if (!Array.isArray(replicas) || replicas.length === 0) {
      throw new Error(`${node.node.path}: DynamoDB global table defines no replicas`);
    }

    const pitrExempt = this.exemptPitrTableIds.has(id);
    for (const replica of replicas) {
      const regionLabel = replica.region ?? '<unknown-region>';
      if (!pitrExempt && replica.pointInTimeRecoverySpecification?.pointInTimeRecoveryEnabled !== true) {
        throw new Error(
          `${node.node.path}: global table replica (${regionLabel}) must enable point-in-time recovery`,
        );
      }
      if (replica.deletionProtectionEnabled !== true) {
        throw new Error(
          `${node.node.path}: global table replica (${regionLabel}) must enable deletion protection`,
        );
      }
    }
  }
}
