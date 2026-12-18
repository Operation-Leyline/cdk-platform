// Owns IAM security assertions over synthesized CDK templates:
// - confused-deputy guards (`aws:SourceAccount` + `aws:SourceArn`) on AWS service trusts,
// - disallowing wildcard IAM actions and `Resource: '*'` grants unless explicitly permitted,
// - numeric `repository_owner_id`/`repository_id` pinning on GitHub Actions OIDC trusts.

import {
  DEFAULT_SCOPED_SERVICES,
  DEFAULT_UNSCOPED_SERVICES,
  trustedServices,
  type TrustStatement,
} from '../aspects/service-trusts';
import {
  DEFAULT_OIDC_AUDIENCE,
  GITHUB_OIDC_ISSUER_HOST,
  parsePinnedGitHubSubject,
} from '../utils/github-oidc';
import {
  assertNoViolations,
  renderCfnValue,
  resourcesOfType,
  type TemplateInput,
} from './template';

export interface ServiceTrustAssertionOptions {
  /** Expected AWS account ID for `aws:SourceAccount`. If omitted, accepts a 12-digit account ID or `{ Ref: 'AWS::AccountId' }`. */
  readonly expectedAccount?: string;
  /**
   * Classified service principals requiring `aws:SourceAccount` and `aws:SourceArn`.
   * Maps each principal to an optional regex validating the rendered `aws:SourceArn`.
   * Merged with `DEFAULT_SCOPED_SERVICES` keys.
   */
  readonly extraScopedServices?: Readonly<Record<string, RegExp | undefined>>;
  /** Additional service principals explicitly allowed without `aws:SourceAccount`. */
  readonly extraUnscopedServices?: ReadonlySet<string>;
  /** Role logical ID patterns exempt from service-trust checking. */
  readonly exemptRoleLogicalIdPatterns?: ReadonlyArray<RegExp>;
}

interface IamPolicyStatement {
  readonly Effect?: string;
  readonly Action?: string | readonly string[];
  readonly Resource?: unknown;
  readonly Principal?: Readonly<Record<string, unknown>>;
  readonly Condition?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

function asArray<T>(value: T | readonly T[] | undefined): T[] {
  if (value === undefined) return [];
  return Array.isArray(value) ? [...value] : [value as T];
}

function matchesAccount(actual: unknown, expectedAccount?: string): boolean {
  if (expectedAccount !== undefined) {
    return actual === expectedAccount;
  }
  if (typeof actual === 'string' && /^\d{12}$/.test(actual)) return true;
  return (
    typeof actual === 'object' &&
    actual !== null &&
    (actual as Record<string, unknown>).Ref === 'AWS::AccountId'
  );
}

function defaultSourceArnPattern(service: string): RegExp {
  const prefix = service.split('.')[0];
  const serviceToken = prefix === 'ecs-tasks' ? 'ecs' : prefix;
  return new RegExp(`^arn:(aws|\\{AWS::Partition\\}):${serviceToken}:`);
}

function readConditionValue(
  condition: Readonly<Record<string, Readonly<Record<string, unknown>>>> | undefined,
  operators: readonly string[],
  key: string,
): unknown {
  if (!condition) return undefined;
  for (const op of operators) {
    const block = condition[op];
    if (block && Object.hasOwn(block, key)) {
      return block[key];
    }
  }
  return undefined;
}

/**
 * Finds any `AWS::IAM::Role` trust statement allowing an unclassified AWS
 * service principal, or allowing a scoped service principal without
 * `aws:SourceAccount` and `aws:SourceArn`.
 */
export function findUnscopedServiceTrusts(
  template: TemplateInput,
  options: ServiceTrustAssertionOptions = {},
): string[] {
  const violations: string[] = [];
  const scopedPatterns = new Map<string, RegExp>();
  for (const service of Object.keys(DEFAULT_SCOPED_SERVICES)) {
    scopedPatterns.set(service, defaultSourceArnPattern(service));
  }
  for (const [service, pattern] of Object.entries(options.extraScopedServices ?? {})) {
    scopedPatterns.set(service, pattern ?? defaultSourceArnPattern(service));
  }
  const unscoped = new Set<string>([
    ...Object.keys(DEFAULT_UNSCOPED_SERVICES),
    ...(options.extraUnscopedServices ?? []),
  ]);

  for (const [roleId, role] of resourcesOfType(template, 'AWS::IAM::Role')) {
    if ((options.exemptRoleLogicalIdPatterns ?? []).some(pattern => pattern.test(roleId))) continue;
    const trustDoc = role.Properties?.AssumeRolePolicyDocument as
      | { Statement?: TrustStatement[] }
      | undefined;

    for (const statement of trustDoc?.Statement ?? []) {
      if (statement.Effect !== 'Allow') continue;
      const condition = statement.Condition as
        | Readonly<Record<string, Readonly<Record<string, unknown>>>>
        | undefined;

      for (const service of trustedServices(statement)) {
        const expectedArnPattern = scopedPatterns.get(service);
        if (expectedArnPattern) {
          const sourceAccount = readConditionValue(condition, ['StringEquals'], 'aws:SourceAccount');
          if (!matchesAccount(sourceAccount, options.expectedAccount)) {
            violations.push(`${roleId}: service "${service}" missing matching aws:SourceAccount condition`);
          }
          const sourceArn = readConditionValue(
            condition,
            ['ArnLike', 'ArnEquals', 'StringLike', 'StringEquals'],
            'aws:SourceArn',
          );
          if (sourceArn === undefined) {
            violations.push(`${roleId}: service "${service}" missing aws:SourceArn condition`);
          } else {
            const renderedArn = renderCfnValue(sourceArn);
            if (!expectedArnPattern.test(renderedArn)) {
              violations.push(
                `${roleId}: service "${service}" aws:SourceArn (${renderedArn}) does not match ${expectedArnPattern}`,
              );
            }
          }
        } else if (!unscoped.has(service)) {
          violations.push(
            `${roleId}: unclassified AWS service principal "${service}" trusted without confused-deputy classification`,
          );
        }
      }
    }
  }

  return violations;
}

/** Asserts that every AWS service trust in `template` is classified and scoped against confused-deputy attacks. */
export function assertScopedServiceTrusts(
  template: TemplateInput,
  options: ServiceTrustAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findUnscopedServiceTrusts(template, options), 'unscoped IAM service trusts', label);
}

export interface WildcardIamOptions {
  /**
   * Specific IAM actions explicitly allowed to target `Resource: '*'`
   * (for example, `cloudwatch:PutMetricData` or `xray:PutTraceSegments`).
   */
  readonly allowResourceWildcardActions?: ReadonlySet<string>;
  /**
   * Action prefixes explicitly allowed to use `<prefix>:*` wildcards (empty by
   * default). Bare `'*'` is never allowed here.
   */
  readonly allowWildcardActionPrefixes?: ReadonlySet<string>;
  /** Policy or Role logical ID patterns exempt from wildcard checking. */
  readonly exemptLogicalIdPatterns?: ReadonlyArray<RegExp>;
}

function collectPolicyStatements(
  template: TemplateInput,
): Array<{ readonly owner: string; readonly statement: IamPolicyStatement }> {
  const entries: Array<{ readonly owner: string; readonly statement: IamPolicyStatement }> = [];

  for (const type of ['AWS::IAM::Policy', 'AWS::IAM::ManagedPolicy'] as const) {
    for (const [id, resource] of resourcesOfType(template, type)) {
      const doc = resource.Properties?.PolicyDocument as { Statement?: IamPolicyStatement[] } | undefined;
      for (const statement of doc?.Statement ?? []) {
        entries.push({ owner: id, statement });
      }
    }
  }

  for (const [roleId, role] of resourcesOfType(template, 'AWS::IAM::Role')) {
    const inlinePolicies = role.Properties?.Policies as
      | Array<{ PolicyName?: string; PolicyDocument?: { Statement?: IamPolicyStatement[] } }>
      | undefined;
    for (const inline of inlinePolicies ?? []) {
      const owner = `${roleId}/${inline.PolicyName ?? 'inline'}`;
      for (const statement of inline.PolicyDocument?.Statement ?? []) {
        entries.push({ owner, statement });
      }
    }
  }

  return entries;
}

/**
 * Finds `Allow` statements across `AWS::IAM::Policy`, `AWS::IAM::ManagedPolicy`,
 * and inline role policies that grant wildcard actions (`*` or `service:*`) or
 * `Resource: '*'` outside explicit allow-lists.
 */
export function findWildcardIamStatements(
  template: TemplateInput,
  options: WildcardIamOptions = {},
): string[] {
  const violations: string[] = [];
  const allowResourceWildcard = options.allowResourceWildcardActions ?? new Set<string>();
  const allowActionPrefixes = options.allowWildcardActionPrefixes ?? new Set<string>();
  const exemptPatterns = options.exemptLogicalIdPatterns ?? [];

  for (const { owner, statement } of collectPolicyStatements(template)) {
    if (exemptPatterns.some(pattern => pattern.test(owner))) continue;
    if (statement.Effect !== 'Allow') continue;

    const actions = asArray(statement.Action);
    for (const action of actions) {
      if (action === '*') {
        violations.push(`${owner}: Allow statement grants wildcard action "*"`);
      } else if (action.endsWith(':*')) {
        const prefix = action.slice(0, -2);
        if (!allowActionPrefixes.has(prefix)) {
          violations.push(`${owner}: Allow statement grants wildcard action "${action}"`);
        }
      }
    }

    const resources = asArray(statement.Resource);
    const hasWildcardResource = resources.some(resource => resource === '*');
    if (hasWildcardResource) {
      const disallowedActions = actions.filter(action => !allowResourceWildcard.has(action));
      if (disallowedActions.length > 0 || actions.length === 0) {
        violations.push(
          `${owner}: Allow statement grants Resource "*" for [${disallowedActions.join(', ') || '<none>'}]`,
        );
      }
    }
  }

  return violations;
}

/** Asserts that no IAM policy in `template` uses disallowed wildcard actions or `Resource: '*'`. */
export function assertNoWildcardIam(
  template: TemplateInput,
  options: WildcardIamOptions = {},
  label?: string,
): void {
  assertNoViolations(findWildcardIamStatements(template, options), 'wildcard IAM statements', label);
}

export interface GitHubOidcAssertionOptions {
  /** Expected JWT audience claim. Defaults to `'sts.amazonaws.com'`. */
  readonly expectedAudience?: string;
  /** Optional allowlist of numeric GitHub owner IDs (`repository_owner_id`). */
  readonly allowedOwnerIds?: ReadonlySet<number>;
  /** Optional allowlist of numeric GitHub repository IDs (`repository_id`). */
  readonly allowedRepositoryIds?: ReadonlySet<number>;
}

/**
 * Finds any `AWS::IAM::Role` GitHub Actions OIDC trust that lacks the expected
 * audience (`sts.amazonaws.com`), matches mutable org/repo names instead of
 * immutable numeric IDs, uses wildcard branches/environments, or falls outside
 * optional owner/repository ID allow-lists.
 */
export function findUnpinnedGitHubOidcTrusts(
  template: TemplateInput,
  options: GitHubOidcAssertionOptions = {},
): string[] {
  const violations: string[] = [];
  const expectedAudience = options.expectedAudience ?? DEFAULT_OIDC_AUDIENCE;
  const audKey = `${GITHUB_OIDC_ISSUER_HOST}:aud`;
  const subKey = `${GITHUB_OIDC_ISSUER_HOST}:sub`;

  for (const [roleId, role] of resourcesOfType(template, 'AWS::IAM::Role')) {
    const trustDoc = role.Properties?.AssumeRolePolicyDocument as
      | { Statement?: IamPolicyStatement[] }
      | undefined;

    for (const statement of trustDoc?.Statement ?? []) {
      if (statement.Effect !== 'Allow') continue;
      if (statement.Principal?.Federated === undefined) continue;
      if (!JSON.stringify(statement).includes(GITHUB_OIDC_ISSUER_HOST)) continue;

      const condition = statement.Condition;
      const aud = readConditionValue(condition, ['StringEquals'], audKey);
      if (aud !== expectedAudience) {
        violations.push(
          `${roleId}: GitHub OIDC trust requires StringEquals["${audKey}"]="${expectedAudience}", got ${JSON.stringify(aud)}`,
        );
      }

      const rawSub = readConditionValue(condition, ['StringLike', 'StringEquals'], subKey);
      const subjects = asArray(rawSub);
      if (subjects.length === 0) {
        violations.push(`${roleId}: GitHub OIDC trust missing "${subKey}" condition`);
        continue;
      }

      for (const subject of subjects) {
        if (typeof subject !== 'string') {
          violations.push(`${roleId}: GitHub OIDC "${subKey}" must be a literal pinned string`);
          continue;
        }
        const parsed = parsePinnedGitHubSubject(subject);
        if (!parsed) {
          violations.push(
            `${roleId}: GitHub OIDC "${subKey}" (${subject}) is not pinned by immutable numeric owner/repository IDs and an exact ref or environment`,
          );
          continue;
        }
        if (options.allowedOwnerIds && !options.allowedOwnerIds.has(parsed.ownerId)) {
          violations.push(`${roleId}: GitHub OIDC ownerId ${parsed.ownerId} is not in allowedOwnerIds`);
        }
        if (options.allowedRepositoryIds && !options.allowedRepositoryIds.has(parsed.repositoryId)) {
          violations.push(
            `${roleId}: GitHub OIDC repositoryId ${parsed.repositoryId} is not in allowedRepositoryIds`,
          );
        }
      }
    }
  }

  return violations;
}

/** Asserts that every GitHub OIDC trust in `template` is pinned by immutable numeric IDs and exact scope. */
export function assertPinnedGitHubOidc(
  template: TemplateInput,
  options: GitHubOidcAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findUnpinnedGitHubOidcTrusts(template, options), 'unpinned GitHub OIDC trusts', label);
}
