// Owns the public surface of the platform CDK aspects and the convenience
// helper that registers them in the correct mutating-before-readonly order.

import * as cdk from 'aws-cdk-lib';
import type { IConstruct } from 'constructs';
import { DurableTables, RETAINED_TABLE_DEFAULTS, type DurableTablesProps } from './durable-tables';
import {
  BoundedFunctionLogs,
  DEFAULT_LOG_REMOVAL_POLICY,
  DEFAULT_LOG_RETENTION,
  createFunctionLogGroup,
  type BoundedFunctionLogsProps,
  type FunctionLogGroupProps,
} from './function-logs';
import {
  DEFAULT_SCOPED_SERVICES,
  DEFAULT_UNSCOPED_SERVICES,
  ScopedServiceTrusts,
  trustedServices,
  type ScopedServiceTrustsProps,
  type SourceArnBuilder,
  type TrustStatement,
} from './service-trusts';

export interface PlatformAspectsProps {
  readonly durableTables?: DurableTablesProps;
  readonly boundedFunctionLogs?: BoundedFunctionLogsProps;
  readonly scopedServiceTrusts?: ScopedServiceTrustsProps;
}

/**
 * Registers all three platform guardrail aspects on `scope` in the required
 * order: mutating aspects (`ScopedServiceTrusts`, `BoundedFunctionLogs`) run
 * before read-only checks (`DurableTables`).
 */
export function applyPlatformAspects(scope: IConstruct, props: PlatformAspectsProps = {}): void {
  cdk.Aspects.of(scope).add(new ScopedServiceTrusts(props.scopedServiceTrusts), {
    priority: cdk.AspectPriority.MUTATING,
  });
  cdk.Aspects.of(scope).add(new BoundedFunctionLogs(props.boundedFunctionLogs), {
    priority: cdk.AspectPriority.MUTATING,
  });
  cdk.Aspects.of(scope).add(new DurableTables(props.durableTables), {
    priority: cdk.AspectPriority.READONLY,
  });
}

export {
  BoundedFunctionLogs,
  DEFAULT_LOG_REMOVAL_POLICY,
  DEFAULT_LOG_RETENTION,
  DEFAULT_SCOPED_SERVICES,
  DEFAULT_UNSCOPED_SERVICES,
  DurableTables,
  RETAINED_TABLE_DEFAULTS,
  ScopedServiceTrusts,
  createFunctionLogGroup,
  trustedServices,
};
export type {
  BoundedFunctionLogsProps,
  DurableTablesProps,
  FunctionLogGroupProps,
  ScopedServiceTrustsProps,
  SourceArnBuilder,
  TrustStatement,
};
