// Owns the mutating `BoundedFunctionLogs` aspect and its `createFunctionLogGroup`
// factory so no Lambda function silently falls back to an unbounded
// `/aws/lambda/<name>` log group. Never configures log shipping extensions or
// service-specific tags directly; callers supply an optional `tagger`.

import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import type { Construct, IConstruct } from 'constructs';

/** Default retention for generated function log groups. */
export const DEFAULT_LOG_RETENTION = logs.RetentionDays.TWO_WEEKS;

/** Default removal policy for generated function log groups. */
export const DEFAULT_LOG_REMOVAL_POLICY = cdk.RemovalPolicy.DESTROY;

export interface FunctionLogGroupProps {
  /** Log retention period. Defaults to two weeks. */
  readonly retention?: logs.RetentionDays;
  /** CloudFormation removal policy. Defaults to `RemovalPolicy.DESTROY`. */
  readonly removalPolicy?: cdk.RemovalPolicy;
}

export interface BoundedFunctionLogsProps extends FunctionLogGroupProps {
  /**
   * Optional callback invoked whenever the aspect creates a `LogGroup`,
   * receiving the new `LogGroup` and the visited `AWS::Lambda::Function`
   * construct so callers can attach their own tags or metadata.
   */
  readonly tagger?: (logGroup: logs.LogGroup, fn: IConstruct) => void;
}

/**
 * Creates an explicit, bounded CloudWatch `LogGroup` with a CloudFormation-
 * generated physical name (never pinned), defaulting to two-week retention and
 * destruction with its owning stack.
 */
export function createFunctionLogGroup(
  scope: Construct,
  id: string,
  props: FunctionLogGroupProps = {},
): logs.LogGroup {
  return new logs.LogGroup(scope, id, {
    retention: props.retention ?? DEFAULT_LOG_RETENTION,
    removalPolicy: props.removalPolicy ?? DEFAULT_LOG_REMOVAL_POLICY,
  });
}

/**
 * Attaches an explicit bounded `LogGroup` to every `AWS::Lambda::Function`
 * resource (both L1 `lambda.CfnFunction` and raw `CfnResource` emitted by
 * `cdk.CustomResourceProvider`) that does not already configure
 * `LoggingConfig.LogGroup`.
 *
 * Without an explicit `LoggingConfig.LogGroup`, Lambda creates
 * `/aws/lambda/<name>` on first invocation with infinite retention and
 * outlives stack deletion. Register at `cdk.AspectPriority.MUTATING` so
 * read-only policy checks observe the attached log groups.
 */
export class BoundedFunctionLogs implements cdk.IAspect {
  private readonly retention: logs.RetentionDays;
  private readonly removalPolicy: cdk.RemovalPolicy;
  private readonly tagger?: (logGroup: logs.LogGroup, fn: IConstruct) => void;
  private readonly attached = new WeakSet<IConstruct>();

  constructor(props: BoundedFunctionLogsProps = {}) {
    this.retention = props.retention ?? DEFAULT_LOG_RETENTION;
    this.removalPolicy = props.removalPolicy ?? DEFAULT_LOG_REMOVAL_POLICY;
    this.tagger = props.tagger;
  }

  visit(node: IConstruct): void {
    if (this.attached.has(node)) return;

    if (node instanceof lambda.CfnFunction) {
      const logging = cdk.Stack.of(node).resolve(node.loggingConfig) as
        | lambda.CfnFunction.LoggingConfigProperty
        | undefined;
      if (logging?.logGroup) return;

      const logGroup = this.attachLogGroup(node);
      node.loggingConfig = { ...logging, logGroup: logGroup.logGroupName };
      this.attached.add(node);
    } else if (cdk.CfnResource.isCfnResource(node) && node.cfnResourceType === 'AWS::Lambda::Function') {
      // `CustomResourceProvider` renders a raw `CfnResource` without `LoggingConfig`.
      const logGroup = this.attachLogGroup(node);
      node.addPropertyOverride('LoggingConfig.LogGroup', logGroup.logGroupName);
      this.attached.add(node);
    }
  }

  private attachLogGroup(fn: cdk.CfnResource): logs.LogGroup {
    const scope = fn.node.scope;
    if (!scope) {
      throw new Error(`${fn.node.path}: cannot attach a LogGroup without a parent scope`);
    }
    const logGroup = createFunctionLogGroup(scope, `${fn.node.id}Logs`, {
      retention: this.retention,
      removalPolicy: this.removalPolicy,
    });
    this.tagger?.(logGroup, fn);
    return logGroup;
  }
}
