import * as assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as events from 'aws-cdk-lib/aws-events';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sns from 'aws-cdk-lib/aws-sns';
import {
  AlertRouting,
  BROWSER_SECURITY_HEADERS,
  DEFAULT_SANCTIONED_COUNTRIES,
  MonitoredQueue,
  NOT_INDEXED,
  SQS_MAX_RETENTION,
  VIEWER_TLS,
  bucketFailureDestination,
  defaultAlertRules,
  defaultBusArn,
  geoRestriction,
  grantCustomAlerts,
  missingKeysAreNotFound,
  organizationAlertRules,
  standardQueueVisibility,
  streamFailureBucket,
  streamLagAlarm,
  sweptDeadLetterQueues,
} from '../src/constructs';
import {
  assertSecureCloudFrontDistributions,
  assertSecureS3Buckets,
  assertSecureSqsQueues,
  renderCfnValue,
  resourcesOfType,
} from '../src/testing';

function testStack(): cdk.Stack {
  const app = new cdk.App();
  return new cdk.Stack(app, 'TestStack', {
    env: { account: '111122223333', region: 'us-east-1' },
  });
}

describe('AlertRouting', () => {
  test('hub mode creates default AWS alert rules targeting the SNS topic with formatted messages', () => {
    const stack = testStack();
    const topic = new sns.Topic(stack, 'Alerts');
    const routing = new AlertRouting(stack, 'AlertRouting', {
      destination: { topic },
      rules: defaultAlertRules({ serviceName: 'Acme', guardDutyMinSeverity: 5 }),
      extraRules: {
        CustomFault: {
          eventPattern: { source: ['acme.alerts'], detailType: ['Acme Alert'] },
          message: events.RuleTargetInput.fromText(
            `Acme fault ${events.EventField.fromPath('$.detail.name')} in ${events.EventField.fromPath('$.account')}`,
          ),
        },
      },
    });

    assert.equal(routing.forwardRole, undefined);
    assert.equal(routing.rules.size, 5);

    const template = Template.fromStack(stack);
    const rules = resourcesOfType(template, 'AWS::Events::Rule');
    assert.equal(rules.length, 5);

    const sources = rules
      .map(([, r]) => ((r.Properties?.EventPattern as { source?: string[] })?.source ?? [])[0])
      .sort();
    assert.deepEqual(sources, ['acme.alerts', 'aws.cloudwatch', 'aws.guardduty', 'aws.s3', 'aws.states']);

    for (const [, rule] of rules) {
      const targets = rule.Properties?.Targets as Array<{ InputTransformer?: { InputTemplate?: string } }>;
      assert.equal(targets.length, 1);
      assert.ok(targets[0].InputTransformer?.InputTemplate?.includes('<account>'));
    }

    const guardDuty = rules.find(
      ([, r]) => ((r.Properties?.EventPattern as { source?: string[] })?.source ?? [])[0] === 'aws.guardduty',
    );
    assert.deepEqual(
      (guardDuty?.[1].Properties?.EventPattern as { detail?: unknown })?.detail,
      { severity: [{ numeric: ['>=', 5] }] },
    );
  });

  test('spoke mode creates a single shared forwarding role targeting the hub EventBridge bus', () => {
    const stack = testStack();
    const hubBusArn = defaultBusArn('us-east-1', '222233334444');
    assert.equal(hubBusArn, 'arn:aws:events:us-east-1:222233334444:event-bus/default');

    const taggedCount: number[] = [];
    const routing = new AlertRouting(stack, 'SpokeRouting', {
      destination: { hubBusArn },
      tagger: () => taggedCount.push(1),
    });

    assert.ok(routing.forwardRole);
    assert.equal(taggedCount.length, 5); // 1 role + 4 default rules

    const template = Template.fromStack(stack);
    assert.equal(resourcesOfType(template, 'AWS::IAM::Role').length, 1);
    const rules = resourcesOfType(template, 'AWS::Events::Rule');
    assert.equal(rules.length, 4);
    for (const [, rule] of rules) {
      const targets = rule.Properties?.Targets as Array<{ Arn?: string; RoleArn?: unknown }>;
      assert.equal(targets[0].Arn, hubBusArn);
      assert.ok(targets[0].RoleArn);
    }
  });

  test('organizationAlertRules restricts alarms to the given stackName prefix and keeps GuardDuty findings', () => {
    const stack = testStack();
    const topic = new sns.Topic(stack, 'Alerts');
    new AlertRouting(stack, 'OrgRouting', {
      destination: { topic },
      rules: organizationAlertRules('OrgStack', { serviceName: 'Org' }),
    });

    const template = Template.fromStack(stack);
    const rules = resourcesOfType(template, 'AWS::Events::Rule');
    assert.equal(rules.length, 2);

    const alarmRule = rules.find(
      ([, r]) => ((r.Properties?.EventPattern as { source?: string[] })?.source ?? [])[0] === 'aws.cloudwatch',
    );
    assert.deepEqual(alarmRule?.[1].Properties?.EventPattern, {
      source: ['aws.cloudwatch'],
      'detail-type': ['CloudWatch Alarm State Change'],
      detail: {
        state: { value: ['ALARM'] },
        alarmName: [{ prefix: 'OrgStack-' }],
      },
    });
  });

  test('fails closed on invalid rule configurations and grants scoped custom alert publishing', () => {
    const stack = testStack();
    const topic = new sns.Topic(stack, 'Alerts');

    assert.throws(
      () => new AlertRouting(stack, 'Empty', { destination: { topic }, rules: {} }),
      /at least one alert rule/,
    );
    assert.throws(
      () =>
        new AlertRouting(stack, 'Duplicate', {
          destination: { topic },
          extraRules: {
            Alarms: {
              eventPattern: { source: ['x'] },
              message: events.RuleTargetInput.fromText('dup'),
            },
          },
        }),
      /duplicate alert rule name/,
    );
    assert.throws(
      () => new AlertRouting(stack, 'BlankBus', { destination: { hubBusArn: '  ' } }),
      /hubBusArn must be non-empty/,
    );
    assert.throws(() => organizationAlertRules(''), /non-empty stackName/);

    const fn = new lambda.Function(stack, 'Emitter', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
    });
    grantCustomAlerts(fn, { source: 'acme.alerts', detailType: 'Acme Alert' });
    assert.throws(() => grantCustomAlerts(fn, { source: '', detailType: 'x' }), /non-empty/);

    const template = Template.fromStack(stack);
    const policies = resourcesOfType(template, 'AWS::IAM::Policy');
    const statement = policies
      .flatMap(([, p]) => (p.Properties?.PolicyDocument as { Statement: Array<Record<string, unknown>> }).Statement)
      .find(s => s.Action === 'events:PutEvents');
    assert.deepEqual(statement?.Condition, {
      StringEquals: {
        'events:source': 'acme.alerts',
        'events:detail-type': 'Acme Alert',
      },
    });
  });
});

describe('MonitoredQueue and stream helpers', () => {
  test('alarmed mode creates TLS-only queue + 14-day DLQ + dead-letter and age alarms', () => {
    const stack = testStack();
    const roles: string[] = [];
    const lane = new MonitoredQueue(stack, 'Writes', {
      maxReceiveCount: 3,
      monitoring: {
        mode: 'alarmed',
        maxMessageAge: cdk.Duration.minutes(10),
        deadLetterAlarmDescription: 'Investigate failed writes',
      },
      queueProps: { fifo: true, visibilityTimeout: standardQueueVisibility(cdk.Duration.seconds(30)) },
      tagger: (_res, role) => roles.push(role),
    });

    assert.ok(lane.deadLetterAlarm);
    assert.ok(lane.queueAgeAlarm);
    assert.equal(lane.sweepKey, undefined);
    assert.deepEqual(roles, ['dlq', 'queue', 'alarm', 'alarm']);

    const template = Template.fromStack(stack);
    assertSecureSqsQueues(template);

    const queues = resourcesOfType(template, 'AWS::SQS::Queue');
    assert.equal(queues.length, 2);
    const dlq = queues.find(([, q]) => q.Properties?.MessageRetentionPeriod === SQS_MAX_RETENTION.toSeconds());
    assert.ok(dlq, 'DLQ has 14-day retention');
    assert.equal(dlq?.[1].Properties?.FifoQueue, true, 'DLQ inherits fifo from work queue');

    const work = queues.find(([, q]) => q.Properties?.RedrivePolicy !== undefined);
    assert.equal((work?.[1].Properties?.RedrivePolicy as { maxReceiveCount?: number })?.maxReceiveCount, 3);
    assert.equal(work?.[1].Properties?.VisibilityTimeout, 180);

    const alarms = resourcesOfType(template, 'AWS::CloudWatch::Alarm');
    assert.equal(alarms.length, 2);
    const dlqAlarm = alarms.find(([, a]) => a.Properties?.MetricName === 'ApproximateNumberOfMessagesVisible');
    assert.equal(dlqAlarm?.[1].Properties?.Threshold, 1);
    assert.equal(dlqAlarm?.[1].Properties?.EvaluationPeriods, 1);
    assert.equal(dlqAlarm?.[1].Properties?.TreatMissingData, 'notBreaching');
    assert.equal(dlqAlarm?.[1].Properties?.AlarmDescription, 'Investigate failed writes');

    const ageAlarm = alarms.find(([, a]) => a.Properties?.MetricName === 'ApproximateAgeOfOldestMessage');
    assert.equal(ageAlarm?.[1].Properties?.Threshold, 600);
    assert.equal(ageAlarm?.[1].Properties?.EvaluationPeriods, 3);
    assert.equal(ageAlarm?.[1].Properties?.TreatMissingData, 'notBreaching');
  });

  test('swept mode creates zero alarms, registers the DLQ for discovery, and rejects duplicate keys', () => {
    const stack = testStack();
    const laneA = new MonitoredQueue(stack, 'Compactions', {
      maxReceiveCount: 5,
      monitoring: { mode: 'swept', sweepKey: 'compactions-dlq' },
    });
    assert.equal(laneA.deadLetterAlarm, undefined);
    assert.equal(laneA.queueAgeAlarm, undefined);
    assert.equal(laneA.sweepKey, 'compactions-dlq');

    const swept = sweptDeadLetterQueues([stack]);
    assert.deepEqual([...swept.keys()], ['compactions-dlq']);
    assert.equal(swept.get('compactions-dlq'), laneA.deadLetterQueue);

    const template = Template.fromStack(stack);
    assertSecureSqsQueues(template);
    assert.equal(resourcesOfType(template, 'AWS::CloudWatch::Alarm').length, 0);

    new MonitoredQueue(stack, 'Duplicate', {
      maxReceiveCount: 5,
      monitoring: { mode: 'swept', sweepKey: 'compactions-dlq' },
    });
    assert.throws(() => sweptDeadLetterQueues([stack]), /duplicate swept dead-letter queue key/);
  });

  test('suppressed mode creates zero alarms and does not register for sweep', () => {
    const stack = testStack();
    const lane = new MonitoredQueue(stack, 'ReleaseGateWrites', {
      maxReceiveCount: 3,
      monitoring: { mode: 'suppressed' },
    });
    assert.equal(lane.deadLetterAlarm, undefined);
    assert.equal(lane.queueAgeAlarm, undefined);
    assert.equal(sweptDeadLetterQueues([stack]).size, 0);

    const template = Template.fromStack(stack);
    assertSecureSqsQueues(template);
    assert.equal(resourcesOfType(template, 'AWS::CloudWatch::Alarm').length, 0);
  });

  test('validates maxReceiveCount and consumerTimeout inputs', () => {
    const stack = testStack();
    assert.throws(
      () => new MonitoredQueue(stack, 'Zero', { maxReceiveCount: 0, monitoring: { mode: 'suppressed' } }),
      /positive integer/,
    );
    assert.throws(() => standardQueueVisibility(cdk.Duration.seconds(0)), /positive/);
  });

  test('streamFailureBucket, bucketFailureDestination, and streamLagAlarm wire stream observability safely', () => {
    const stack = testStack();
    const bucket = streamFailureBucket(stack, 'StreamFailures');
    const consumer = new lambda.Function(stack, 'Consumer', {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: 'index.handler',
      code: lambda.Code.fromInline('exports.handler = async () => {};'),
    });
    streamLagAlarm(stack, 'ConsumerLag', consumer);

    const dlq = bucketFailureDestination(bucket, '111122223333');
    const bound = dlq.bind({} as lambda.IEventSourceMapping, consumer);
    assert.equal(bound.destination, bucket.bucketArn);

    const template = Template.fromStack(stack);
    assertSecureS3Buckets(template, { requireVersioning: true });
    // Native NotificationConfiguration avoids synthesizing a custom resource Lambda.
    assert.equal(resourcesOfType(template, 'AWS::Lambda::Function').length, 1);

    const [[, cfnBucket]] = resourcesOfType(template, 'AWS::S3::Bucket');
    assert.deepEqual(cfnBucket.Properties?.NotificationConfiguration, {
      EventBridgeConfiguration: { EventBridgeEnabled: true },
    });
    assert.equal(cfnBucket.DeletionPolicy, 'Retain');

    const [[, lagAlarm]] = resourcesOfType(template, 'AWS::CloudWatch::Alarm');
    assert.equal(lagAlarm.Properties?.MetricName, 'IteratorAge');
    assert.equal(lagAlarm.Properties?.Threshold, 180_000);
    assert.equal(lagAlarm.Properties?.EvaluationPeriods, 3);

    const policies = resourcesOfType(template, 'AWS::IAM::Policy');
    const s3Statement = policies
      .flatMap(([, p]) => (p.Properties?.PolicyDocument as { Statement: Array<Record<string, unknown>> }).Statement)
      .find(s => Array.isArray(s.Action) && s.Action.includes('s3:PutObject'));
    assert.deepEqual(s3Statement?.Condition, {
      StringEquals: { 's3:ResourceAccount': '111122223333' },
    });
  });
});

describe('CDN security helpers', () => {
  test('synthesizes TLSv1.2_2021, browser headers, geo denylist, and scoped s3:ListBucket', () => {
    const stack = testStack();
    const bucket = new s3.Bucket(stack, 'Assets', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
    });
    const headersPolicy = new cloudfront.ResponseHeadersPolicy(stack, 'Headers', {
      securityHeadersBehavior: BROWSER_SECURITY_HEADERS,
      customHeadersBehavior: { customHeaders: [NOT_INDEXED] },
    });
    const certificate = acm.Certificate.fromCertificateArn(
      stack,
      'Cert',
      'arn:aws:acm:us-east-1:111122223333:certificate/00000000-0000-0000-0000-000000000000',
    );
    const distribution = new cloudfront.Distribution(stack, 'Site', {
      domainNames: ['app.example.com'],
      certificate,
      defaultBehavior: {
        origin: origins.S3BucketOrigin.withOriginAccessControl(bucket),
        responseHeadersPolicy: headersPolicy,
      },
      minimumProtocolVersion: VIEWER_TLS,
      geoRestriction: geoRestriction(),
    });
    missingKeysAreNotFound(bucket, distribution);

    const template = Template.fromStack(stack);
    assertSecureS3Buckets(template);
    assertSecureCloudFrontDistributions(template, {
      expectedMinTls: 'TLSv1.2_2021',
      expectedDeniedCountries: DEFAULT_SANCTIONED_COUNTRIES,
      requireBrowserHeaders: true,
    });

    const [[, policy]] = resourcesOfType(template, 'AWS::S3::BucketPolicy');
    const statements = (policy.Properties?.PolicyDocument as { Statement: Array<Record<string, unknown>> }).Statement;
    const listStmt = statements.find(s => s.Action === 's3:ListBucket');
    assert.ok(listStmt, 'bucket policy includes s3:ListBucket for CloudFront');
    assert.equal((listStmt?.Principal as { Service?: string })?.Service, 'cloudfront.amazonaws.com');
    const sourceArn = renderCfnValue(
      ((listStmt?.Condition as { StringEquals?: Record<string, unknown> })?.StringEquals ?? {})['AWS:SourceArn'],
    );
    assert.match(sourceArn, /^arn:\{AWS::Partition\}:cloudfront::111122223333:distribution\/\{Site/);
  });

  test('geoRestriction rejects empty lists and invalid country codes', () => {
    assert.throws(() => geoRestriction([]), /at least one/);
    assert.throws(() => geoRestriction(['us']), /Invalid ISO 3166-1 alpha-2/);
    assert.throws(() => geoRestriction(['USA']), /Invalid ISO 3166-1 alpha-2/);
  });
});
