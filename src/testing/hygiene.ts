// Owns deployment hygiene assertions over synthesized CDK templates:
// - no hand-authored physical resource names (CloudFormation owns names so
//   replacements never collide),
// - no secret values, Secrets Manager dynamic references, or NoEcho parameters
//   placed in clear-text Lambda environment variables.

import {
  assertNoViolations,
  resourcesOfType,
  toTemplateJson,
  type TemplateInput,
} from './template';

const PHYSICAL_NAME_PROPERTIES = [
  'FunctionName',
  'TableName',
  'BucketName',
  'StateMachineName',
  'UserPoolName',
  'LogGroupName',
  'QueueName',
  'TopicName',
] as const;

const SECRET_ENV_NAME_RE = /(_KEY|_SECRET|_TOKEN|_PASSWORD)$/;

/**
 * Finds resources with hand-authored literal physical names (`Ref`/`Fn::*`
 * references are allowed). Documented exceptions can be passed as
 * `"Type:Property=value"` strings in `allow`.
 */
export function findPhysicalNameViolations(
  template: TemplateInput,
  allow: readonly string[] = [],
): string[] {
  const json = toTemplateJson(template);
  const allowSet = new Set(allow);
  const violations: string[] = [];

  for (const [id, resource] of Object.entries(json.Resources ?? {})) {
    const props = resource.Properties ?? {};
    for (const property of PHYSICAL_NAME_PROPERTIES) {
      const value = props[property];
      if (typeof value !== 'string') continue;
      if (allowSet.has(`${resource.Type}:${property}=${value}`)) continue;
      violations.push(`${id} (${resource.Type}): literal ${property}="${value}"`);
    }
  }

  return violations;
}

/** Asserts that `template` uses generated CloudFormation names rather than literal physical names. */
export function assertNoPhysicalNames(
  template: TemplateInput,
  allow: readonly string[] = [],
  label?: string,
): void {
  assertNoViolations(findPhysicalNameViolations(template, allow), 'hand-authored physical names', label);
}

export interface SecretEnvVarAssertionOptions {
  /** Environment variable names explicitly allowed (for example, public OAuth client IDs). */
  readonly allowNames?: ReadonlySet<string>;
}

/**
 * Finds Lambda environment variables that appear to carry secrets in clear
 * text: names ending in `_KEY`, `_SECRET`, `_TOKEN`, or `_PASSWORD`, values
 * using `resolve:secretsmanager`, or values referencing a `NoEcho: true`
 * CloudFormation parameter.
 */
export function findSecretEnvVarViolations(
  template: TemplateInput,
  options: SecretEnvVarAssertionOptions = {},
): string[] {
  const json = toTemplateJson(template);
  const allowNames = options.allowNames ?? new Set<string>();
  const violations: string[] = [];

  for (const [id, fn] of resourcesOfType(json, 'AWS::Lambda::Function')) {
    const env = fn.Properties?.Environment as { Variables?: Record<string, unknown> } | undefined;
    for (const [name, value] of Object.entries(env?.Variables ?? {})) {
      if (allowNames.has(name)) continue;

      if (SECRET_ENV_NAME_RE.test(name)) {
        violations.push(`${id}: environment variable "${name}" looks like a secret; read from Secrets Manager at runtime`);
      }
      const serialized = JSON.stringify(value);
      if (serialized.includes('resolve:secretsmanager')) {
        violations.push(`${id}: environment variable "${name}" uses a Secrets Manager dynamic reference`);
      }
      for (const match of serialized.matchAll(/"Ref":"([^"]+)"/g)) {
        const paramName = match[1];
        if (json.Parameters?.[paramName]?.NoEcho === true) {
          violations.push(`${id}: environment variable "${name}" references NoEcho parameter "${paramName}"`);
        }
      }
    }
  }

  return violations;
}

/** Asserts that no Lambda function in `template` carries secrets in its environment variables. */
export function assertNoSecretEnvVars(
  template: TemplateInput,
  options: SecretEnvVarAssertionOptions = {},
  label?: string,
): void {
  assertNoViolations(findSecretEnvVarViolations(template, options), 'secrets in Lambda environment', label);
}
