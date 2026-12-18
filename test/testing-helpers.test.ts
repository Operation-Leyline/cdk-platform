import * as assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import {
  assertBoundedLogs,
  assertDurableTables,
  assertNoPhysicalNames,
  assertNoSecretEnvVars,
  assertNoWildcardIam,
  assertPinnedGitHubOidc,
  assertScopedServiceTrusts,
  assertSecureCloudFrontDistributions,
  assertSecureS3Buckets,
  assertSecureSqsQueues,
  findInsecureCloudFrontDistributions,
  findInsecureS3Buckets,
  findInsecureSqsQueues,
  findPhysicalNameViolations,
  findSecretEnvVarViolations,
  findUnboundedLogs,
  findUndurableTables,
  findUnpinnedGitHubOidcTrusts,
  findUnscopedServiceTrusts,
  findWildcardIamStatements,
} from '../src/testing';

function newStack(): cdk.Stack {
  const app = new cdk.App();
  return new cdk.Stack(app, 'VerifyStack', {
    env: { account: '111122223333', region: 'us-east-1' },
  });
}

describe('testing helpers: logs', () => {
  test('flags unbounded LogGroups, Lambdas without LoggingConfig, and Custom::LogRetention', () => {
    const stack = newStack();
    new logs.LogGroup(stack, 'ForeverLogs', { retention: logs.RetentionDays.INFINITE });
    new lambda.Function(stack, 'UnloggedFn', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
    });
    new cdk.CfnResource(stack, 'LegacyRetention', { type: 'Custom::LogRetention' });

    const template = Template.fromStack(stack);
    const violations = findUnboundedLogs(template);
    assert.equal(violations.length, 3);
    assert.throws(() => assertBoundedLogs(template), /unbounded CloudWatch log retention/);
  });

  test('permits DELIVERY class log groups without RetentionInDays', () => {
    const template = {
      Resources: {
        DeliveryLogs: {
          Type: 'AWS::Logs::LogGroup',
          Properties: { LogGroupClass: 'DELIVERY' },
        },
      },
    };
    assertBoundedLogs(template);
  });
});

describe('testing helpers: DynamoDB tables', () => {
  test('detects missing PITR and deletion protection and honors logical ID exemptions', () => {
    const stack = newStack();
    new dynamodb.Table(stack, 'Unprotected', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
    });
    new dynamodb.Table(stack, 'NoPitr', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      deletionProtection: true,
    });

    const template = Template.fromStack(stack);
    const violations = findUndurableTables(template);
    assert.equal(violations.length, 3); // Unprotected (2) + NoPitr (1)
    assert.throws(() => assertDurableTables(template), /DynamoDB durability violations/);

    assertDurableTables(template, {
      exemptTableLogicalIdPatterns: [/^Unprotected/],
      exemptPitrLogicalIdPatterns: [/^NoPitr/],
    });
  });
});

describe('testing helpers: IAM service trusts, wildcards, and GitHub OIDC', () => {
  test('detects unscoped and unclassified service trusts', () => {
    const stack = newStack();
    new iam.Role(stack, 'UnscopedStates', {
      assumedBy: new iam.ServicePrincipal('states.amazonaws.com'),
    });
    new iam.Role(stack, 'UnknownService', {
      assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com'),
    });

    const template = Template.fromStack(stack);
    const violations = findUnscopedServiceTrusts(template);
    assert.equal(violations.length, 3); // states missing SourceAccount + SourceArn, scheduler unclassified
    assert.throws(() => assertScopedServiceTrusts(template), /unscoped IAM service trusts/);
  });

  test('detects wildcard IAM actions and Resource "*" while allowing Deny "*" and explicit allowlists', () => {
    const stack = newStack();
    const role = new iam.Role(stack, 'AppRole', {
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      inlinePolicies: {
        InlineBroad: new iam.PolicyDocument({
          statements: [
            new iam.PolicyStatement({
              actions: ['s3:*'],
              resources: ['arn:aws:s3:::example-bucket/*'],
            }),
          ],
        }),
      },
    });
    role.addToPolicy(
      new iam.PolicyStatement({
        actions: ['dynamodb:GetItem'],
        resources: ['*'],
      }),
    );
    role.addToPolicy(
      new iam.PolicyStatement({
        actions: ['cloudwatch:PutMetricData'],
        resources: ['*'],
      }),
    );
    role.addToPolicy(
      new iam.PolicyStatement({
        effect: iam.Effect.DENY,
        actions: ['*'],
        resources: ['*'],
      }),
    );

    const template = Template.fromStack(stack);
    const violations = findWildcardIamStatements(template, {
      allowResourceWildcardActions: new Set(['cloudwatch:PutMetricData']),
    });
    assert.equal(violations.length, 2); // s3:* inline + dynamodb:GetItem on *
    assert.throws(() => assertNoWildcardIam(template), /wildcard IAM statements/);

    assertNoWildcardIam(template, {
      allowResourceWildcardActions: new Set(['cloudwatch:PutMetricData', 'dynamodb:GetItem']),
      allowWildcardActionPrefixes: new Set(['s3']),
    });
  });

  test('rejects mutable-name GitHub OIDC trusts and disallowed owner/repository IDs', () => {
    const stack = newStack();
    const provider = iam.OpenIdConnectProvider.fromOpenIdConnectProviderArn(
      stack,
      'GitHub',
      'arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com',
    );
    new iam.Role(stack, 'MutableRole', {
      assumedBy: new iam.OpenIdConnectPrincipal(provider, {
        StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
        StringLike: { 'token.actions.githubusercontent.com:sub': 'repo:example-org/example-repo:ref:refs/heads/main' },
      }),
    });

    const template = Template.fromStack(stack);
    const violations = findUnpinnedGitHubOidcTrusts(template);
    assert.equal(violations.length, 1);
    assert.match(violations[0], /not pinned by immutable numeric/);
    assert.throws(() => assertPinnedGitHubOidc(template), /unpinned GitHub OIDC trusts/);

    const wrongIdTemplate = {
      Resources: {
        DeployRole: {
          Type: 'AWS::IAM::Role',
          Properties: {
            AssumeRolePolicyDocument: {
              Statement: [
                {
                  Effect: 'Allow',
                  Principal: { Federated: 'arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com' },
                  Condition: {
                    StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' },
                    StringLike: { 'token.actions.githubusercontent.com:sub': 'repo:*@999/*@888:ref:refs/heads/main' },
                  },
                },
              ],
            },
          },
        },
      },
    };
    const idViolations = findUnpinnedGitHubOidcTrusts(wrongIdTemplate, {
      allowedOwnerIds: new Set([100001]),
      allowedRepositoryIds: new Set([200002]),
    });
    assert.equal(idViolations.length, 2);
  });
});

describe('testing helpers: storage, CloudFront, and deployment hygiene', () => {
  test('flags insecure S3 buckets and SQS queues', () => {
    const stack = newStack();
    new s3.Bucket(stack, 'OpenBucket', {});
    new sqs.Queue(stack, 'PlaintextQueue', {});

    const template = Template.fromStack(stack);
    assert.ok(findInsecureS3Buckets(template, { requireVersioning: true }).length >= 6);
    assert.throws(() => assertSecureS3Buckets(template), /insecure S3 buckets/);
    assert.equal(findInsecureSqsQueues(template).length, 1);
    assert.throws(() => assertSecureSqsQueues(template), /insecure SQS queues/);
  });

  test('flags CloudFront distributions with legacy TLS or 403 error rewrites', () => {
    const stack = newStack();
    const bucket = new s3.Bucket(stack, 'WebBucket', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
    });
    const certificate = acm.Certificate.fromCertificateArn(
      stack,
      'Cert',
      'arn:aws:acm:us-east-1:111122223333:certificate/00000000-0000-0000-0000-000000000000',
    );
    new cloudfront.Distribution(stack, 'LegacyDist', {
      domainNames: ['legacy.example.com'],
      certificate,
      minimumProtocolVersion: cloudfront.SecurityPolicyProtocol.TLS_V1_2_2019,
      defaultBehavior: { origin: origins.S3BucketOrigin.withOriginAccessControl(bucket) },
      errorResponses: [{ httpStatus: 403, responseHttpStatus: 200, responsePagePath: '/index.html' }],
    });

    const template = Template.fromStack(stack);
    const violations = findInsecureCloudFrontDistributions(template, {
      requireBrowserHeaders: true,
    });
    assert.ok(violations.some(v => v.includes('MinimumProtocolVersion')));
    assert.ok(violations.some(v => v.includes('must not rewrite HTTP 403')));
    assert.ok(violations.some(v => v.includes('missing ResponseHeadersPolicyId')));
    assert.throws(() => assertSecureCloudFrontDistributions(template), /insecure CloudFront distributions/);
  });

  test('flags literal physical names and clear-text secret Lambda environment variables', () => {
    const stack = newStack();
    const secretParam = new cdk.CfnParameter(stack, 'DbPass', { type: 'String', noEcho: true });
    new s3.Bucket(stack, 'NamedBucket', {
      bucketName: 'my-hardcoded-bucket',
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
    });
    new lambda.Function(stack, 'LeakyFn', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
      environment: {
        API_TOKEN: 'plain-value',
        DYNAMIC_REF: '{{resolve:secretsmanager:my-secret}}',
        PARAM_VAL: secretParam.valueAsString,
        PUBLIC_CLIENT_ID: 'ok-public-id',
      },
    });

    const template = Template.fromStack(stack);
    const nameViolations = findPhysicalNameViolations(template);
    assert.equal(nameViolations.length, 1);
    assert.throws(() => assertNoPhysicalNames(template), /hand-authored physical names/);
    assertNoPhysicalNames(template, ['AWS::S3::Bucket:BucketName=my-hardcoded-bucket']);

    const envViolations = findSecretEnvVarViolations(template);
    assert.equal(envViolations.length, 3);
    assert.throws(() => assertNoSecretEnvVars(template), /secrets in Lambda environment/);
  });

  test('package entrypoints export root and /testing subpaths cleanly', () => {
    // Verify compiled package exports match package.json entrypoints.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const rootPkg = require('../../dist/index.js') as Record<string, unknown>;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const testingPkg = require('../../dist/testing/index.js') as Record<string, unknown>;

    assert.equal(typeof rootPkg.DurableTables, 'function');
    assert.equal(typeof rootPkg.BoundedFunctionLogs, 'function');
    assert.equal(typeof rootPkg.ScopedServiceTrusts, 'function');
    assert.equal(typeof rootPkg.AlertRouting, 'function');
    assert.equal(typeof rootPkg.MonitoredQueue, 'function');
    assert.equal(typeof rootPkg.auditEventLifecycle, 'function');
    assert.equal(typeof rootPkg.githubOidcPrincipal, 'function');
    assert.equal(typeof rootPkg.assertPlatformGuardrails, 'function');
    assert.equal(typeof testingPkg.assertPlatformGuardrails, 'function');
    assert.equal(typeof testingPkg.assertBoundedLogs, 'function');
    assert.equal(typeof testingPkg.assertDurableTables, 'function');
    assert.equal(typeof testingPkg.assertScopedServiceTrusts, 'function');
    assert.equal(typeof testingPkg.assertNoWildcardIam, 'function');
    assert.equal(typeof testingPkg.assertPinnedGitHubOidc, 'function');
    assert.equal(typeof testingPkg.assertSecureS3Buckets, 'function');
    assert.equal(typeof testingPkg.assertSecureSqsQueues, 'function');
  });
});
