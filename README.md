# @operation-leyline/cdk-platform

Reusable AWS CDK security, durability, and operational guardrail aspects, constructs, utilities, and `cdk synth` test helpers.

## Install

```bash
npm install @operation-leyline/cdk-platform
```

Peer dependencies:

- `aws-cdk-lib` `^2.170.0`
- `constructs` `^10.0.0`

## Entrypoints

- `@operation-leyline/cdk-platform` — full public API (aspects, constructs, utilities, and testing helpers)
- `@operation-leyline/cdk-platform/aspects` — CDK policy aspects
- `@operation-leyline/cdk-platform/constructs` — reusable constructs and CDN security helpers
- `@operation-leyline/cdk-platform/utils` — GitHub OIDC pinning and S3 Object Lock audit lifecycle helpers
- `@operation-leyline/cdk-platform/testing` — `aws-cdk-lib/assertions` `Template` security and durability assertions

## Aspects

Register all three aspects in mutating-before-readonly order with `applyPlatformAspects`, or attach them individually:

```ts
import * as cdk from 'aws-cdk-lib';
import { applyPlatformAspects } from '@operation-leyline/cdk-platform';

const app = new cdk.App();
// ... define stacks ...

applyPlatformAspects(app, {
  durableTables: {
    exemptTableIds: new Set(['EphemeralCache']),
    exemptPitrTableIds: new Set(['DerivedMetrics']),
  },
  boundedFunctionLogs: {
    retention: cdk.aws_logs.RetentionDays.TWO_WEEKS,
  },
  scopedServiceTrusts: {
    extraServices: {
      'scheduler.amazonaws.com': (region, account) =>
        `arn:${cdk.Aws.PARTITION}:scheduler:${region}:${account}:schedule/*`,
    },
  },
});
```

- **`DurableTables`**: Enforces point-in-time recovery and deletion protection on every `AWS::DynamoDB::Table` and every replica of every `AWS::DynamoDB::GlobalTable`. Supports `exemptTableIds` (full exemption) and `exemptPitrTableIds` (PITR exemption with deletion protection still required).
- **`BoundedFunctionLogs`**: Attaches explicit bounded `LogGroup`s (default 2-week retention, `RemovalPolicy.DESTROY`) to L1 `CfnFunction` and `CustomResourceProvider` `AWS::Lambda::Function` resources lacking `LoggingConfig.LogGroup`. Accepts `{ retention, removalPolicy, tagger }`.
- **`ScopedServiceTrusts`**: Injects `aws:SourceAccount` and `aws:SourceArn` confused-deputy guards on AWS service principals (`ecs-tasks.amazonaws.com`, `states.amazonaws.com`, `codedeploy.amazonaws.com`, `firehose.amazonaws.com` by default) and fails closed at synth on unclassified service principals. Accepts `{ extraServices, extraUnscopedServices, exemptRolePaths }`.

## Constructs & Utilities

- **`AlertRouting`** (`defaultAlertRules`, `organizationAlertRules`, `defaultBusArn`, `grantCustomAlerts`): Routes CloudWatch alarm transitions, GuardDuty findings, Step Functions failures/timeouts, S3 on-failure objects, and custom rules to an SNS topic (hub) or a hub EventBridge bus via a single shared forwarding role (spoke).
- **`MonitoredQueue`** (`deadLetterAlarm`, `queueAgeAlarm`, `streamLagAlarm`, `bucketFailureDestination`, `streamFailureBucket`, `sweptDeadLetterQueues`, `standardQueueVisibility`): TLS-only SQS work queue + 14-day TLS-only dead-letter queue with explicit `alarmed`, `swept`, or `suppressed` monitoring modes.
- **CDN Security** (`VIEWER_TLS`, `BROWSER_SECURITY_HEADERS`, `NOT_INDEXED`, `DEFAULT_SANCTIONED_COUNTRIES`, `geoRestriction`, `missingKeysAreNotFound`): TLS 1.2 (2021) viewer policy, HSTS/frame/nosniff/referrer response headers, geo-restriction denylist builder, and distribution-scoped `s3:ListBucket` so missing S3 objects answer 404 instead of 403.
- **GitHub OIDC Pinning** (`githubOidcPrincipal`, `githubOidcConditions`, `githubImmutableSubject`, `mainBranchSubject`, `environmentSubject`, `isPinnedGitHubSubject`, `parsePinnedGitHubSubject`): Fails closed against mutable org/repo name matching and wildcard refs/environments by pinning immutable numeric `repository_owner_id` and `repository_id` values.
- **Audit Lifecycle** (`auditEventLifecycle`, `AUDIT_LOCK_DAYS`, `AUDIT_RETENTION_DAYS`): Two-rule versioned S3 lifecycle configuration compatible with S3 Object Lock buckets (separate current expiration and noncurrent/delete-marker cleanup rules).

## `cdk synth` Testing Helpers

```ts
import { Template } from 'aws-cdk-lib/assertions';
import {
  assertBoundedLogs,
  assertDurableTables,
  assertNoPhysicalNames,
  assertNoSecretEnvVars,
  assertNoWildcardIam,
  assertPinnedGitHubOidc,
  assertPlatformGuardrails,
  assertScopedServiceTrusts,
  assertSecureCloudFrontDistributions,
  assertSecureS3Buckets,
  assertSecureSqsQueues,
} from '@operation-leyline/cdk-platform/testing';

const template = Template.fromStack(stack);
assertPlatformGuardrails(template);
```

Each `assert*` helper has a corresponding pure `find*` function returning violation strings for custom reporting or negative tests.

## Development

```bash
npm ci
npm run typecheck
npm run build
npm test
```

## License

Apache-2.0. See [LICENSE](./LICENSE).
