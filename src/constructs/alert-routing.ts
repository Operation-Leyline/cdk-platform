// Owns EventBridge-based operational alert routing (`AlertRouting`) and the
// generic AWS alert rule builders (`defaultAlertRules`, `organizationAlertRules`,
// `grantCustomAlerts`). Routes CloudWatch alarms, GuardDuty findings, Step
// Functions failures, S3 on-failure objects, and caller-defined custom rules
// to either a local SNS topic or a central hub EventBridge bus.

import * as cdk from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import type * as sns from 'aws-cdk-lib/aws-sns';
import { Construct, type IConstruct } from 'constructs';

/** Default GuardDuty severity threshold (medium and above). */
export const DEFAULT_GUARDDUTY_MIN_SEVERITY = 4;

/** Key prefix Lambda uses when saving discarded async/stream records to an S3 on-failure destination. */
export const LAMBDA_FAILURE_KEY_PREFIX = 'aws/lambda/';

/**
 * Step Functions Distributed Map child executions emit status events under
 * `<machineArn>/<mapLabel>`. Excluding them prevents per-item failures from
 * paging separately from the parent execution.
 */
export const DISTRIBUTED_MAP_CHILD_RUNS_WILDCARD = '*:stateMachine:*/*';

/** Where matched alert events are delivered: a local SNS topic (hub) or a hub EventBridge bus ARN (spoke). */
export type AlertDestination =
  | { readonly topic: sns.ITopic }
  | { readonly hubBusArn: string };

/** One EventBridge alert rule: its matching pattern and human-readable SNS message template. */
export interface AlertRuleSpec {
  readonly eventPattern: events.EventPattern;
  readonly message: events.RuleTargetInput;
}

export type DefaultAlertRuleName = 'Alarms' | 'Findings' | 'WorkflowFailures' | 'StreamFailures';

export interface DefaultAlertRulesOptions {
  /** Label prepended to formatted SNS alert lines. Defaults to `'Service'`. */
  readonly serviceName?: string;
  /** Minimum GuardDuty severity that pages. Defaults to `4` (medium). */
  readonly guardDutyMinSeverity?: number;
  /**
   * State machine ARN wildcards excluded from `WorkflowFailures`.
   * Defaults to `[DISTRIBUTED_MAP_CHILD_RUNS_WILDCARD]`.
   */
  readonly excludedStateMachineWildcards?: readonly string[];
  /**
   * S3 object key prefixes matched by `StreamFailures`.
   * Defaults to `[LAMBDA_FAILURE_KEY_PREFIX]`.
   */
  readonly s3FailureKeyPrefixes?: readonly string[];
  /** Optional prefix restricting `Alarms` to alarms whose name begins with this prefix. */
  readonly alarmNamePrefix?: string;
}

export interface AlertRoutingProps {
  /** SNS topic (hub) or hub EventBridge bus ARN (spoke) receiving matched alerts. */
  readonly destination: AlertDestination;
  /**
   * Complete set of rules to install. Defaults to `defaultAlertRules()`.
   * Pass `organizationAlertRules(...)` or a custom map to restrict rules.
   */
  readonly rules?: Readonly<Record<string, AlertRuleSpec>>;
  /** Additional service-specific rules merged alongside `rules`. Duplicate keys throw. */
  readonly extraRules?: Readonly<Record<string, AlertRuleSpec>>;
  /** Optional callback to tag each created `events.Rule` and forwarding `iam.Role`. */
  readonly tagger?: (resource: IConstruct) => void;
}

export interface CustomAlertEvent {
  readonly source: string;
  readonly detailType: string;
}

const field = (path: string): string => events.EventField.fromPath(path);
const eventLocation = `${field('$.region')} (account ${field('$.account')})`;

/**
 * Builds the standard AWS operational alert rules: CloudWatch alarm transitions
 * into `ALARM`, GuardDuty findings at or above `guardDutyMinSeverity`, Step
 * Functions `FAILED`/`TIMED_OUT` executions, and S3 on-failure objects.
 */
export function defaultAlertRules(
  options: DefaultAlertRulesOptions = {},
): Readonly<Record<DefaultAlertRuleName, AlertRuleSpec>> {
  const serviceName = (options.serviceName ?? 'Service').trim();
  if (!serviceName) {
    throw new Error('defaultAlertRules requires a non-empty serviceName');
  }
  const minSeverity = options.guardDutyMinSeverity ?? DEFAULT_GUARDDUTY_MIN_SEVERITY;
  if (!Number.isFinite(minSeverity) || minSeverity < 0) {
    throw new Error(`guardDutyMinSeverity must be a non-negative finite number, got ${minSeverity}`);
  }
  const excludedMachines = options.excludedStateMachineWildcards ?? [DISTRIBUTED_MAP_CHILD_RUNS_WILDCARD];
  const failurePrefixes = options.s3FailureKeyPrefixes ?? [LAMBDA_FAILURE_KEY_PREFIX];
  if (failurePrefixes.length === 0) {
    throw new Error('s3FailureKeyPrefixes must contain at least one prefix');
  }

  const alarmDetail: Record<string, unknown> = {
    state: { value: ['ALARM'] },
    ...(options.alarmNamePrefix ? { alarmName: [{ prefix: options.alarmNamePrefix }] } : {}),
  };

  const workflowDetail: Record<string, unknown> = {
    status: ['TIMED_OUT', 'FAILED'],
    ...(excludedMachines.length > 0
      ? { stateMachineArn: [{ 'anything-but': { wildcard: [...excludedMachines] } }] }
      : {}),
  };

  return {
    Alarms: {
      eventPattern: {
        source: ['aws.cloudwatch'],
        detailType: ['CloudWatch Alarm State Change'],
        detail: alarmDetail,
      },
      message: events.RuleTargetInput.fromText(
        `${serviceName} alarm ${field('$.detail.alarmName')} is ${field('$.detail.state.value')} in ${eventLocation}: ${field('$.detail.state.reason')}`,
      ),
    },
    Findings: {
      eventPattern: {
        source: ['aws.guardduty'],
        detailType: ['GuardDuty Finding'],
        detail: { severity: [{ numeric: ['>=', minSeverity] }] },
      },
      message: events.RuleTargetInput.fromText(
        `GuardDuty severity ${field('$.detail.severity')} in ${eventLocation}: ${field('$.detail.type')}: ${field('$.detail.title')}`,
      ),
    },
    WorkflowFailures: {
      eventPattern: {
        source: ['aws.states'],
        detailType: ['Step Functions Execution Status Change'],
        detail: workflowDetail,
      },
      message: events.RuleTargetInput.fromText(
        `${serviceName} workflow run ${field('$.detail.name')} of ${field('$.detail.stateMachineArn')} ended ${field('$.detail.status')} in ${eventLocation}`,
      ),
    },
    StreamFailures: {
      eventPattern: {
        source: ['aws.s3'],
        detailType: ['Object Created'],
        detail: { object: { key: failurePrefixes.map(prefix => ({ prefix })) } },
      },
      message: events.RuleTargetInput.fromText(
        `${serviceName} batch failed in ${eventLocation}, saved to s3://${field('$.detail.bucket.name')}/${field('$.detail.object.key')}`,
      ),
    },
  };
}

/**
 * Rule subset suitable for a shared or organization management account: routes
 * only CloudWatch alarms prefixed by `stackName-` plus GuardDuty findings.
 */
export function organizationAlertRules(
  stackName: string,
  options: Omit<DefaultAlertRulesOptions, 'alarmNamePrefix'> = {},
): Readonly<Pick<Record<DefaultAlertRuleName, AlertRuleSpec>, 'Alarms' | 'Findings'>> {
  if (!stackName.trim()) {
    throw new Error('organizationAlertRules requires a non-empty stackName');
  }
  const all = defaultAlertRules({ ...options, alarmNamePrefix: `${stackName}-` });
  return {
    Alarms: all.Alarms,
    Findings: all.Findings,
  };
}

/**
 * Installs one EventBridge rule per configured alert pattern on the region's
 * default bus, routing either directly to an SNS topic (hub) or via a single
 * shared forwarding role to a hub EventBridge bus (spoke).
 */
export class AlertRouting extends Construct {
  readonly rules: ReadonlyMap<string, events.Rule>;
  readonly forwardRole?: iam.Role;

  constructor(scope: Construct, id: string, props: AlertRoutingProps) {
    super(scope, id);

    const baseRules = props.rules ?? defaultAlertRules();
    const mergedEntries = new Map<string, AlertRuleSpec>(Object.entries(baseRules));
    for (const [name, spec] of Object.entries(props.extraRules ?? {})) {
      if (mergedEntries.has(name)) {
        throw new Error(`${this.node.path}: duplicate alert rule name "${name}" in extraRules`);
      }
      mergedEntries.set(name, spec);
    }
    if (mergedEntries.size === 0) {
      throw new Error(`${this.node.path}: AlertRouting requires at least one alert rule`);
    }

    let forwardTarget: targets.EventBus | undefined;
    if ('hubBusArn' in props.destination) {
      if (!props.destination.hubBusArn.trim()) {
        throw new Error(`${this.node.path}: destination.hubBusArn must be non-empty`);
      }
      const role = new iam.Role(this, 'ForwardRole', {
        assumedBy: new iam.ServicePrincipal('events.amazonaws.com'),
      });
      props.tagger?.(role);
      this.forwardRole = role;
      const hubBus = events.EventBus.fromEventBusArn(this, 'HubBus', props.destination.hubBusArn);
      forwardTarget = new targets.EventBus(hubBus, { role });
    }

    const createdRules = new Map<string, events.Rule>();
    for (const [name, spec] of mergedEntries) {
      const target =
        'topic' in props.destination
          ? new targets.SnsTopic(props.destination.topic, { message: spec.message })
          : forwardTarget!;
      const rule = new events.Rule(this, name, {
        eventPattern: spec.eventPattern,
        targets: [target],
      });
      props.tagger?.(rule);
      createdRules.set(name, rule);
    }
    this.rules = createdRules;
  }
}

/** Returns the default EventBridge bus ARN for an account and region. */
export function defaultBusArn(region: string, account: string, partition = 'aws'): string {
  return `arn:${partition}:events:${region}:${account}:event-bus/default`;
}

/**
 * Grants `grantee` permission to emit exactly one custom alert event (`source`
 * and `detailType`) onto its stack's default EventBridge bus.
 */
export function grantCustomAlerts(grantee: Construct & iam.IGrantable, event: CustomAlertEvent): void {
  if (!event.source.trim() || !event.detailType.trim()) {
    throw new Error('grantCustomAlerts requires non-empty source and detailType');
  }
  grantee.grantPrincipal.addToPrincipalPolicy(
    new iam.PolicyStatement({
      actions: ['events:PutEvents'],
      resources: [
        cdk.Stack.of(grantee).formatArn({
          service: 'events',
          resource: 'event-bus',
          resourceName: 'default',
        }),
      ],
      conditions: {
        StringEquals: {
          'events:source': event.source,
          'events:detail-type': event.detailType,
        },
      },
    }),
  );
}
