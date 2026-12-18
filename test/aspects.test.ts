import * as assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import {
  BoundedFunctionLogs,
  DurableTables,
  RETAINED_TABLE_DEFAULTS,
  ScopedServiceTrusts,
  applyPlatformAspects,
} from '../src/aspects';
import {
  assertBoundedLogs,
  assertDurableTables,
  assertPlatformGuardrails,
  assertScopedServiceTrusts,
  resourcesOfType,
} from '../src/testing';

function testStack(env: cdk.Environment = { account: '111122223333', region: 'us-east-1' }): {
  app: cdk.App;
  stack: cdk.Stack;
} {
  const app = new cdk.App();
  const stack = new cdk.Stack(app, 'TestStack', { env });
  return { app, stack };
}

describe('DurableTables aspect', () => {
  test('passes on an L2 DynamoDB table using RETAINED_TABLE_DEFAULTS', () => {
    const { app, stack } = testStack();
    new dynamodb.Table(stack, 'Orders', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      ...RETAINED_TABLE_DEFAULTS,
    });
    cdk.Aspects.of(app).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });

    const template = Template.fromStack(stack);
    assertDurableTables(template);
  });

  test('fails synth when a DynamoDB table omits point-in-time recovery', () => {
    const { app, stack } = testStack();
    new dynamodb.Table(stack, 'Orders', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      deletionProtection: true,
    });
    cdk.Aspects.of(app).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });

    assert.throws(() => app.synth(), /point-in-time recovery/i);
  });

  test('fails synth when a DynamoDB table omits deletion protection', () => {
    const { app, stack } = testStack();
    new dynamodb.Table(stack, 'Orders', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
    });
    cdk.Aspects.of(app).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });

    assert.throws(() => app.synth(), /deletion protection/i);
  });

  test('exempts tables named in exemptTableIds for both L2 Table and L1 CfnTable', () => {
    const { app, stack } = testStack();
    new dynamodb.Table(stack, 'EphemeralCache', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
    });
    new dynamodb.CfnTable(stack, 'RawScratch', {
      keySchema: [{ attributeName: 'pk', keyType: 'HASH' }],
      attributeDefinitions: [{ attributeName: 'pk', attributeType: 'S' }],
      billingMode: 'PAY_PER_REQUEST',
    });
    cdk.Aspects.of(app).add(
      new DurableTables({ exemptTableIds: new Set(['EphemeralCache', 'RawScratch']) }),
      { priority: cdk.AspectPriority.READONLY },
    );

    const template = Template.fromStack(stack);
    assert.equal(resourcesOfType(template, 'AWS::DynamoDB::Table').length, 2);
  });

  test('exemptPitrTableIds waives PITR while still enforcing deletion protection', () => {
    const { app: passApp, stack: passStack } = testStack();
    new dynamodb.Table(passStack, 'DerivedMetrics', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      deletionProtection: true,
    });
    cdk.Aspects.of(passApp).add(
      new DurableTables({ exemptPitrTableIds: new Set(['DerivedMetrics']) }),
      { priority: cdk.AspectPriority.READONLY },
    );
    assert.doesNotThrow(() => passApp.synth());

    const { app: failApp, stack: failStack } = testStack();
    new dynamodb.Table(failStack, 'DerivedMetrics', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      deletionProtection: false,
    });
    cdk.Aspects.of(failApp).add(
      new DurableTables({ exemptPitrTableIds: new Set(['DerivedMetrics']) }),
      { priority: cdk.AspectPriority.READONLY },
    );
    assert.throws(() => failApp.synth(), /deletion protection/i);
  });

  test('passes on CfnGlobalTable when every replica enables PITR and deletion protection', () => {
    const { app, stack } = testStack();
    new dynamodb.CfnGlobalTable(stack, 'GlobalDirectory', {
      keySchema: [{ attributeName: 'pk', keyType: 'HASH' }],
      attributeDefinitions: [{ attributeName: 'pk', attributeType: 'S' }],
      billingMode: 'PAY_PER_REQUEST',
      replicas: [
        {
          region: 'us-east-1',
          deletionProtectionEnabled: true,
          pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
        },
        {
          region: 'eu-west-1',
          deletionProtectionEnabled: true,
          pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
        },
      ],
    });
    cdk.Aspects.of(app).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });

    const template = Template.fromStack(stack);
    assertDurableTables(template);
  });

  test('fails synth when any replica of CfnGlobalTable lacks PITR or deletion protection', () => {
    const { app: missingPitrApp, stack: missingPitrStack } = testStack();
    new dynamodb.CfnGlobalTable(missingPitrStack, 'GlobalDirectory', {
      keySchema: [{ attributeName: 'pk', keyType: 'HASH' }],
      attributeDefinitions: [{ attributeName: 'pk', attributeType: 'S' }],
      billingMode: 'PAY_PER_REQUEST',
      replicas: [
        {
          region: 'us-east-1',
          deletionProtectionEnabled: true,
          pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
        },
        {
          region: 'eu-west-1',
          deletionProtectionEnabled: true,
        },
      ],
    });
    cdk.Aspects.of(missingPitrApp).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });
    assert.throws(() => missingPitrApp.synth(), /eu-west-1.*point-in-time recovery/i);

    const { app: missingProtApp, stack: missingProtStack } = testStack();
    new dynamodb.CfnGlobalTable(missingProtStack, 'GlobalDirectory', {
      keySchema: [{ attributeName: 'pk', keyType: 'HASH' }],
      attributeDefinitions: [{ attributeName: 'pk', attributeType: 'S' }],
      billingMode: 'PAY_PER_REQUEST',
      replicas: [
        {
          region: 'us-east-1',
          deletionProtectionEnabled: false,
          pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
        },
      ],
    });
    cdk.Aspects.of(missingProtApp).add(new DurableTables(), { priority: cdk.AspectPriority.READONLY });
    assert.throws(() => missingProtApp.synth(), /us-east-1.*deletion protection/i);
  });
});

describe('BoundedFunctionLogs aspect', () => {
  test('attaches an explicit 14-day destroyable LogGroup to functions missing LoggingConfig.LogGroup', () => {
    const { app, stack } = testStack();
    new lambda.Function(stack, 'Worker', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
    });
    cdk.Aspects.of(app).add(new BoundedFunctionLogs(), { priority: cdk.AspectPriority.MUTATING });

    const template = Template.fromStack(stack);
    assertBoundedLogs(template);
    const groups = resourcesOfType(template, 'AWS::Logs::LogGroup');
    assert.equal(groups.length, 1);
    assert.equal(groups[0][1].Properties?.RetentionInDays, 14);
    assert.equal(groups[0][1].DeletionPolicy, 'Delete');
  });

  test('does not overwrite an existing explicit LogGroup on a Lambda function', () => {
    const { app, stack } = testStack();
    const existing = new logs.LogGroup(stack, 'CustomLogs', {
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    new lambda.Function(stack, 'Worker', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
      logGroup: existing,
    });
    cdk.Aspects.of(app).add(new BoundedFunctionLogs(), { priority: cdk.AspectPriority.MUTATING });

    const template = Template.fromStack(stack);
    assertBoundedLogs(template);
    const groups = resourcesOfType(template, 'AWS::Logs::LogGroup');
    assert.equal(groups.length, 1);
    assert.equal(groups[0][1].Properties?.RetentionInDays, 30);
    assert.equal(groups[0][1].DeletionPolicy, 'Retain');
  });

  test('attaches a bounded LogGroup to raw AWS::Lambda::Function resources (CustomResourceProvider pattern)', () => {
    const { app, stack } = testStack();
    const role = new iam.Role(stack, 'ProviderRole', {
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
    });
    new cdk.CfnResource(stack, 'CustomProviderFn', {
      type: 'AWS::Lambda::Function',
      properties: {
        Runtime: 'nodejs22.x',
        Handler: 'index.handler',
        Role: role.roleArn,
        Code: { ZipFile: 'exports.handler = async () => {};' },
      },
    });
    const tagged: string[] = [];
    cdk.Aspects.of(app).add(
      new BoundedFunctionLogs({
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.RETAIN,
        tagger: (logGroup, fn) => {
          cdk.Tags.of(logGroup).add('owner', 'platform');
          tagged.push(fn.node.id);
        },
      }),
      { priority: cdk.AspectPriority.MUTATING },
    );

    const template = Template.fromStack(stack);
    assertBoundedLogs(template);
    assert.deepEqual(tagged, ['CustomProviderFn']);
    const groups = resourcesOfType(template, 'AWS::Logs::LogGroup');
    assert.equal(groups.length, 1);
    assert.equal(groups[0][1].Properties?.RetentionInDays, 7);
    assert.equal(groups[0][1].DeletionPolicy, 'Retain');
    const tags = groups[0][1].Properties?.Tags as Array<{ Key: string; Value: string }>;
    assert.deepEqual(tags, [{ Key: 'owner', Value: 'platform' }]);
  });
});

describe('ScopedServiceTrusts aspect', () => {
  test('injects aws:SourceAccount and aws:SourceArn for default scoped AWS services', () => {
    const { app, stack } = testStack();
    for (const [id, service] of [
      ['EcsRole', 'ecs-tasks.amazonaws.com'],
      ['StatesRole', 'states.amazonaws.com'],
      ['CodeDeployRole', 'codedeploy.amazonaws.com'],
      ['FirehoseRole', 'firehose.amazonaws.com'],
    ] as const) {
      new iam.Role(stack, id, { assumedBy: new iam.ServicePrincipal(service) });
    }
    cdk.Aspects.of(app).add(new ScopedServiceTrusts(), { priority: cdk.AspectPriority.MUTATING });

    const template = Template.fromStack(stack);
    assertScopedServiceTrusts(template, { expectedAccount: '111122223333' });
  });

  test('fails closed at synth on unclassified AWS service principals', () => {
    const { app, stack } = testStack();
    new iam.Role(stack, 'SchedulerRole', {
      assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com'),
    });
    cdk.Aspects.of(app).add(new ScopedServiceTrusts(), { priority: cdk.AspectPriority.MUTATING });

    assert.throws(() => app.synth(), /scheduler\.amazonaws\.com is trusted without aws:SourceAccount/);
  });

  test('scopes additional principals registered via extraServices while staying fail-closed', () => {
    const { app, stack } = testStack();
    new iam.Role(stack, 'SchedulerRole', {
      assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com'),
    });
    new iam.Role(stack, 'SesRole', {
      assumedBy: new iam.ServicePrincipal('ses.amazonaws.com'),
    });
    cdk.Aspects.of(app).add(
      new ScopedServiceTrusts({
        extraServices: {
          'scheduler.amazonaws.com': (region, account) =>
            `arn:${cdk.Aws.PARTITION}:scheduler:${region}:${account}:schedule/*`,
          'ses.amazonaws.com': (region, account) =>
            `arn:${cdk.Aws.PARTITION}:ses:${region}:${account}:*`,
        },
      }),
      { priority: cdk.AspectPriority.MUTATING },
    );

    const template = Template.fromStack(stack);
    assertScopedServiceTrusts(template, {
      expectedAccount: '111122223333',
      extraScopedServices: {
        'scheduler.amazonaws.com': undefined,
        'ses.amazonaws.com': undefined,
      },
    });
  });

  test('rejects a single trust statement combining a scoped service with another service principal', () => {
    const { app, stack } = testStack();
    new iam.CfnRole(stack, 'MixedRole', {
      assumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: 'sts:AssumeRole',
            Principal: { Service: ['states.amazonaws.com', 'lambda.amazonaws.com'] },
          },
        ],
      },
    });
    cdk.Aspects.of(app).add(new ScopedServiceTrusts(), { priority: cdk.AspectPriority.MUTATING });

    assert.throws(() => app.synth(), /one scoped service per trust statement/);
  });

  test('honors exemptRolePaths and validates extraUnscopedServices justifications', () => {
    assert.throws(
      () => new ScopedServiceTrusts({ extraUnscopedServices: { 'apigateway.amazonaws.com': '   ' } }),
      /non-empty justification/,
    );

    const { app, stack } = testStack();
    new iam.Role(stack, 'LegacyExemptRole', {
      assumedBy: new iam.ServicePrincipal('scheduler.amazonaws.com'),
    });
    cdk.Aspects.of(app).add(
      new ScopedServiceTrusts({ exemptRolePaths: [/LegacyExemptRole/] }),
      { priority: cdk.AspectPriority.MUTATING },
    );
    assert.doesNotThrow(() => app.synth());
  });
});

describe('applyPlatformAspects', () => {
  test('wires all three aspects in mutating-before-readonly order and satisfies assertPlatformGuardrails', () => {
    const { app, stack } = testStack();
    new dynamodb.Table(stack, 'PrimaryTable', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      ...RETAINED_TABLE_DEFAULTS,
    });
    new lambda.Function(stack, 'ApiHandler', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
    });
    new iam.Role(stack, 'WorkflowRole', {
      assumedBy: new iam.ServicePrincipal('states.amazonaws.com'),
    });

    applyPlatformAspects(app);

    const template = Template.fromStack(stack);
    assertPlatformGuardrails(template, {
      serviceTrusts: { expectedAccount: '111122223333' },
    });
  });
});
