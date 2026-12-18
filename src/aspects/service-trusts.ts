// Owns confused-deputy trust conditions on IAM roles assumed by AWS services:
// attaches `aws:SourceAccount` and `aws:SourceArn` to classified services and
// fails closed at synth on unclassified ones. Never modifies permissions
// policies, federated/account principals, or the trusted principal itself.

import * as cdk from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import type { IConstruct } from 'constructs';

/** Produces the `aws:SourceArn` pattern for a service in a given region and account. */
export type SourceArnBuilder = (region: string, account: string) => string;

/**
 * Default AWS service principals bound to their owning account
 * (`aws:SourceAccount`) and resource family (`aws:SourceArn`) by
 * {@link ScopedServiceTrusts}.
 */
export const DEFAULT_SCOPED_SERVICES: Readonly<Record<string, SourceArnBuilder>> = {
  // ECS task roles support the account-wide ECS ARN pattern.
  'ecs-tasks.amazonaws.com': (region, account) => `arn:${cdk.Aws.PARTITION}:ecs:${region}:${account}:*`,
  // Step Functions cross-service confused-deputy prevention.
  'states.amazonaws.com': (region, account) => `arn:${cdk.Aws.PARTITION}:states:${region}:${account}:stateMachine:*`,
  // CodeDeploy cross-service confused-deputy prevention for deployment groups.
  'codedeploy.amazonaws.com': (region, account) => `arn:${cdk.Aws.PARTITION}:codedeploy:${region}:${account}:deploymentgroup:*`,
  // Firehose delivery roles act only for this account's delivery streams.
  'firehose.amazonaws.com': (region, account) => `arn:${cdk.Aws.PARTITION}:firehose:${region}:${account}:deliverystream/*`,
};

/**
 * Default AWS service principals permitted without aspect-injected
 * `aws:SourceAccount`, each with a documented rationale. Any service principal
 * outside both `scoped` and `unscoped` maps fails synth so new service trusts
 * are explicitly classified when introduced.
 */
export const DEFAULT_UNSCOPED_SERVICES: Readonly<Record<string, string>> = {
  'lambda.amazonaws.com':
    'function execution roles: bound by iam:PassRole in this account; Lambda documents no source key for execution role assumption',
  'logs.amazonaws.com':
    'subscription delivery: CloudWatch Logs documents scoping via aws:SourceArn naming the account log groups',
  'events.amazonaws.com':
    'EventBridge target forwarding roles: scoped at target policy; source condition requires live delivery verification per target',
};

export interface TrustStatement {
  readonly Effect?: string;
  readonly Action?: string | readonly string[];
  readonly Principal?: { readonly Service?: unknown };
  readonly Condition?: Readonly<Record<string, unknown>>;
}

export interface ScopedServiceTrustsProps {
  /**
   * Additional AWS service principals to bind with `aws:SourceAccount` and
   * `aws:SourceArn` (for example `ses.amazonaws.com` or `scheduler.amazonaws.com`).
   * Overrides entries in `DEFAULT_SCOPED_SERVICES` or `DEFAULT_UNSCOPED_SERVICES`
   * if the same service key is provided.
   */
  readonly extraServices?: Readonly<Record<string, SourceArnBuilder>>;
  /**
   * Additional AWS service principals explicitly permitted without
   * `aws:SourceAccount`, mapping each principal to a non-empty justification.
   */
  readonly extraUnscopedServices?: Readonly<Record<string, string>>;
  /**
   * Regular expressions matched against `node.node.path` for roles exempted
   * from service-trust enforcement. Defaults to empty.
   */
  readonly exemptRolePaths?: ReadonlyArray<RegExp>;
}

/** Returns the literal AWS service principals named in a trust statement; tokens yield none. */
export function trustedServices(statement: TrustStatement): string[] {
  const service = statement.Principal?.Service;
  const services = Array.isArray(service) ? service : service === undefined ? [] : [service];
  return services.filter((value): value is string => typeof value === 'string');
}

/**
 * Binds every IAM role trusting a classified AWS service principal to its
 * stack's account (`aws:SourceAccount`) and resource ARN pattern
 * (`aws:SourceArn`), and fails closed at synth on any unclassified service
 * principal.
 *
 * Register at `cdk.AspectPriority.MUTATING` so read-only policy checks see the
 * resulting trust policy conditions.
 */
export class ScopedServiceTrusts implements cdk.IAspect {
  private readonly scopedServices: Readonly<Record<string, SourceArnBuilder>>;
  private readonly unscopedServices: Readonly<Record<string, string>>;
  private readonly exemptRolePaths: ReadonlyArray<RegExp>;

  constructor(props: ScopedServiceTrustsProps = {}) {
    if (props.extraUnscopedServices) {
      for (const [service, reason] of Object.entries(props.extraUnscopedServices)) {
        if (!reason.trim()) {
          throw new Error(`extraUnscopedServices["${service}"] requires a non-empty justification`);
        }
      }
    }
    this.scopedServices = {
      ...DEFAULT_SCOPED_SERVICES,
      ...props.extraServices,
    };
    this.unscopedServices = {
      ...DEFAULT_UNSCOPED_SERVICES,
      ...props.extraUnscopedServices,
    };
    this.exemptRolePaths = props.exemptRolePaths ?? [];
  }

  visit(node: IConstruct): void {
    if (!(node instanceof iam.CfnRole)) return;
    if (this.exemptRolePaths.some(pattern => pattern.test(node.node.path))) return;

    const stack = cdk.Stack.of(node);
    const document = stack.resolve(node.assumeRolePolicyDocument) as
      | { Statement?: TrustStatement[] }
      | undefined;

    (document?.Statement ?? []).forEach((statement, index) => {
      if (statement.Effect !== 'Allow') return;
      const services = trustedServices(statement);
      for (const service of services) {
        const sourceArn = this.scopedServices[service];
        if (sourceArn) {
          if (services.length !== 1) {
            throw new Error(
              `${node.node.path}: one scoped service per trust statement (${service}); split multi-service statements so aws:SourceArn does not block sibling services`,
            );
          }
          const condition = `AssumeRolePolicyDocument.Statement.${index}.Condition`;
          node.addPropertyOverride(`${condition}.StringEquals.aws:SourceAccount`, stack.account);
          node.addPropertyOverride(`${condition}.ArnLike.aws:SourceArn`, sourceArn(stack.region, stack.account));
        } else if (!(service in this.unscopedServices)) {
          throw new Error(
            `${node.node.path}: ${service} is trusted without aws:SourceAccount; ` +
              'register it in extraServices or document a justified exception in extraUnscopedServices',
          );
        }
      }
    });
  }
}
