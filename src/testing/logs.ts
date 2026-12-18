// Owns CloudWatch Logs retention assertions over synthesized CDK templates.

import { assertNoViolations, resourcesOfType, type TemplateInput } from './template';

/**
 * Finds any resource that would keep log lines indefinitely:
 * - an `AWS::Logs::LogGroup` (outside `DELIVERY` class) missing `RetentionInDays`,
 * - an `AWS::Lambda::Function` missing `LoggingConfig.LogGroup` (causing Lambda
 *   to auto-create an unbounded `/aws/lambda/<name>` group on first invoke),
 * - a legacy `Custom::LogRetention` custom resource.
 */
export function findUnboundedLogs(template: TemplateInput): string[] {
  const violations: string[] = [];

  for (const [id, group] of resourcesOfType(template, 'AWS::Logs::LogGroup')) {
    const props = group.Properties ?? {};
    if (props.LogGroupClass !== 'DELIVERY' && props.RetentionInDays === undefined) {
      violations.push(`${id}: AWS::Logs::LogGroup sets no RetentionInDays`);
    }
  }

  for (const [id, fn] of resourcesOfType(template, 'AWS::Lambda::Function')) {
    const loggingConfig = fn.Properties?.LoggingConfig as Record<string, unknown> | undefined;
    if (!loggingConfig?.LogGroup) {
      violations.push(`${id}: AWS::Lambda::Function sets no LoggingConfig.LogGroup`);
    }
  }

  for (const [id] of resourcesOfType(template, 'Custom::LogRetention')) {
    violations.push(`${id}: uses Custom::LogRetention instead of an explicit bounded LogGroup`);
  }

  return violations;
}

/** Asserts that every log group and Lambda function in `template` has bounded log retention. */
export function assertBoundedLogs(template: TemplateInput, label?: string): void {
  assertNoViolations(findUnboundedLogs(template), 'unbounded CloudWatch log retention', label);
}
