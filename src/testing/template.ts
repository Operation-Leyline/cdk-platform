// Owns CloudFormation template inspection primitives shared across all
// platform testing helpers. Accepts either an `aws-cdk-lib/assertions`
// `Template` instance or a plain synthesized template JSON object.

import * as assert from 'node:assert/strict';
import type { Template } from 'aws-cdk-lib/assertions';

export interface CfnResourceRecord {
  readonly Type: string;
  readonly Properties?: Readonly<Record<string, unknown>>;
  readonly DependsOn?: string | readonly string[];
  readonly DeletionPolicy?: string;
  readonly UpdateReplacePolicy?: string;
}

export interface CfnParameterRecord {
  readonly Type?: string;
  readonly NoEcho?: boolean;
  readonly Default?: unknown;
}

export interface CfnTemplate {
  readonly Resources?: Readonly<Record<string, CfnResourceRecord>>;
  readonly Parameters?: Readonly<Record<string, CfnParameterRecord>>;
  readonly Outputs?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

/** Either a CDK `Template` assertion wrapper or a raw CloudFormation template JSON object. */
export type TemplateInput = Template | CfnTemplate;

/** Normalizes a CDK `Template` or plain template object into its JSON representation. */
export function toTemplateJson(input: TemplateInput): CfnTemplate {
  if (typeof (input as Template).toJSON === 'function') {
    return (input as Template).toJSON() as CfnTemplate;
  }
  return input as CfnTemplate;
}

/** Returns `[logicalId, resource]` pairs for every resource of CloudFormation `type`. */
export function resourcesOfType(
  template: TemplateInput,
  type: string,
): Array<[string, CfnResourceRecord]> {
  const json = toTemplateJson(template);
  return Object.entries(json.Resources ?? {}).filter(([, resource]) => resource.Type === type);
}

/**
 * Renders a CloudFormation property value into a deterministic string so tests
 * can inspect joined strings and intrinsic references without brittle JSON
 * string matching.
 */
export function renderCfnValue(
  value: unknown,
  bindings: Readonly<Record<string, string>> = {},
): string {
  const ref = (name: string): string => (Object.hasOwn(bindings, name) ? String(bindings[name]) : `{${name}}`);
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return String(value);
  if (Array.isArray(value)) return value.map(part => renderCfnValue(part, bindings)).join(',');
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    if (Array.isArray(obj['Fn::Join'])) {
      const [sep, parts] = obj['Fn::Join'] as [string, unknown[]];
      return parts.map(part => renderCfnValue(part, bindings)).join(sep);
    }
    if (obj['Fn::Sub'] !== undefined) {
      const sub = obj['Fn::Sub'];
      const [pattern, variables] = Array.isArray(sub)
        ? (sub as [string, Record<string, unknown>])
        : [String(sub), {}];
      return pattern.replace(/\$\{([^}]+)\}/g, (_, name: string) => {
        if (name.startsWith('!')) return '${' + name.slice(1) + '}';
        return Object.hasOwn(variables, name) ? renderCfnValue(variables[name], bindings) : ref(name);
      });
    }
    if (obj['Fn::GetStackOutput'] && typeof obj['Fn::GetStackOutput'] === 'object') {
      const out = obj['Fn::GetStackOutput'] as Record<string, unknown>;
      return `{${String(out.StackName)}:${String(out.Region)}:${String(out.OutputName)}}`;
    }
    if (typeof obj.Ref === 'string') return ref(obj.Ref);
    if (obj['Fn::GetAtt'] !== undefined) {
      const attr = obj['Fn::GetAtt'];
      return ref(Array.isArray(attr) ? attr.join('.') : String(attr));
    }
    if (Array.isArray(obj['Fn::Select'])) {
      return `{select:${renderCfnValue(obj['Fn::Select'][1], bindings)}}`;
    }
    if (Array.isArray(obj['Fn::Split'])) {
      return `{split:${renderCfnValue(obj['Fn::Split'][1], bindings)}}`;
    }
  }
  return JSON.stringify(value);
}

/** Returns true if a CloudFormation property tree references `logicalId` via `Ref` or `Fn::GetAtt`. */
export function referencesLogicalId(value: unknown, logicalId: string): boolean {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(item => referencesLogicalId(item, logicalId));
  const obj = value as Record<string, unknown>;
  if (obj.Ref === logicalId) return true;
  if (Array.isArray(obj['Fn::GetAtt']) && obj['Fn::GetAtt'][0] === logicalId) return true;
  if (typeof obj['Fn::GetAtt'] === 'string' && obj['Fn::GetAtt'].startsWith(`${logicalId}.`)) return true;
  return Object.values(obj).some(child => referencesLogicalId(child, logicalId));
}

/** Fails with a readable assertion message listing every violation when `violations` is non-empty. */
export function assertNoViolations(
  violations: readonly string[],
  invariant: string,
  label?: string,
): void {
  const prefix = label ? `${label}: ${invariant}` : invariant;
  assert.deepEqual(
    violations,
    [],
    `${prefix}:\n${violations.map(v => `  - ${v}`).join('\n')}`,
  );
}
