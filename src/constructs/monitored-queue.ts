// Owns TLS-only monitored SQS queues (`MonitoredQueue`), swept dead-letter
// queue discovery (`sweptDeadLetterQueues`), and stream/queue failure alarms
// and S3 failure destinations. Enforces TLS (`enforceSSL: true`) on every queue
// and bucket it creates.

import * as cdk from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as iam from 'aws-cdk-lib/aws-iam';
import type * as lambda from 'aws-cdk-lib/aws-lambda';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import { Construct, type IConstruct } from 'constructs';

/** Maximum SQS message retention period (14 days), used for dead-letter queues. */
export const SQS_MAX_RETENTION = cdk.Duration.days(14);

/** Default oldest-message age ceiling before `queueAgeAlarm` pages. */
export const DEFAULT_QUEUE_MAX_AGE = cdk.Duration.minutes(15);

/** Default iterator-age ceiling before `streamLagAlarm` pages. */
export const DEFAULT_STREAM_LAG_LIMIT = cdk.Duration.minutes(3);

const NOT_BREACHING = cloudwatch.TreatMissingData.NOT_BREACHING;

/** Tracks swept dead-letter queues registered in a construct tree by their sweep key. */
const SWEPT_DLQ_KEYS = new WeakMap<IConstruct, string>();

/**
 * Recommended SQS visibility timeout for a Lambda event source mapping:
 * six times the consumer's timeout so throttled retries do not redeliver
 * while an invocation is still running.
 */
export function standardQueueVisibility(consumerTimeout: cdk.Duration): cdk.Duration {
  const seconds = consumerTimeout.toSeconds();
  if (seconds <= 0) {
    throw new Error(`consumerTimeout must be positive, got ${seconds}s`);
  }
  return cdk.Duration.seconds(seconds * 6);
}

export interface DeadLetterAlarmOptions {
  readonly description?: string;
}

/**
 * Pages on the first visible message in `dlq`. Missing data is treated as
 * non-breaching so an idle dead-letter queue stays green.
 */
export function deadLetterAlarm(
  scope: Construct,
  id: string,
  dlq: sqs.IQueue,
  options: DeadLetterAlarmOptions = {},
): cloudwatch.Alarm {
  return new cloudwatch.Alarm(scope, id, {
    metric: dlq.metricApproximateNumberOfMessagesVisible(),
    threshold: 1,
    evaluationPeriods: 1,
    treatMissingData: NOT_BREACHING,
    alarmDescription: options.description,
  });
}

/**
 * Pages when a queue's oldest message remains older than `maxAge` (default
 * 15 minutes) for three consecutive periods, ignoring transient spikes while
 * catching wedged consumers.
 */
export function queueAgeAlarm(
  scope: Construct,
  id: string,
  queue: sqs.IQueue,
  maxAge: cdk.Duration = DEFAULT_QUEUE_MAX_AGE,
): cloudwatch.Alarm {
  return new cloudwatch.Alarm(scope, id, {
    metric: queue.metricApproximateAgeOfOldestMessage(),
    threshold: maxAge.toSeconds(),
    evaluationPeriods: 3,
    treatMissingData: NOT_BREACHING,
  });
}

export interface StreamLagAlarmOptions {
  /** Maximum iterator age before paging. Defaults to 3 minutes. */
  readonly maxLag?: cdk.Duration;
  /** Evaluation periods at 5-minute granularity. Defaults to 3 (15 minutes). */
  readonly evaluationPeriods?: number;
  /** Metric evaluation period. Defaults to 5 minutes. */
  readonly period?: cdk.Duration;
  readonly description?: string;
}

/**
 * Pages when a Lambda stream consumer's maximum `IteratorAge` exceeds `maxLag`
 * (default 3 minutes) across `evaluationPeriods` (default 3 five-minute periods).
 */
export function streamLagAlarm(
  scope: Construct,
  id: string,
  consumer: lambda.IFunction,
  options: StreamLagAlarmOptions = {},
): cloudwatch.Alarm {
  const maxLag = options.maxLag ?? DEFAULT_STREAM_LAG_LIMIT;
  return new cloudwatch.Alarm(scope, id, {
    metric: consumer.metric('IteratorAge', {
      statistic: 'Maximum',
      period: options.period ?? cdk.Duration.minutes(5),
    }),
    threshold: maxLag.toMilliseconds(),
    evaluationPeriods: options.evaluationPeriods ?? 3,
    treatMissingData: NOT_BREACHING,
    alarmDescription: options.description,
  });
}

/**
 * On-failure S3 destination for a Lambda event source mapping, scoping the
 * handler's S3 write grant to `account` via `s3:ResourceAccount` so a recreated
 * bucket of the same name in another account can never receive failed batches.
 */
export function bucketFailureDestination(bucket: s3.IBucket, account: string): lambda.IEventSourceDlq {
  if (!account.trim()) {
    throw new Error('bucketFailureDestination requires a non-empty account');
  }
  return {
    bind: (_mapping, handler) => {
      handler.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ['s3:PutObject', 's3:ListBucket'],
          resources: [bucket.bucketArn, bucket.arnForObjects('*')],
          conditions: { StringEquals: { 's3:ResourceAccount': account } },
        }),
      );
      return { destination: bucket.bucketArn };
    },
  };
}

export interface StreamFailureBucketProps {
  /** Optional callback to tag the created bucket. */
  readonly tagger?: (bucket: s3.Bucket) => void;
  /** Optional additional lifecycle rules. Defaults to none (operators resolve/replay failed batches). */
  readonly lifecycleRules?: readonly s3.LifecycleRule[];
}

/**
 * Creates a retained, versioned, TLS-only, public-access-blocked S3 bucket
 * that emits `Object Created` events directly to EventBridge via the native
 * CloudFormation `NotificationConfiguration` property (avoiding CDK's
 * bucket-notification custom resource Lambda).
 */
export function streamFailureBucket(
  scope: Construct,
  id: string,
  props: StreamFailureBucketProps = {},
): s3.Bucket {
  const bucket = new s3.Bucket(scope, id, {
    encryption: s3.BucketEncryption.S3_MANAGED,
    blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
    enforceSSL: true,
    versioned: true,
    removalPolicy: cdk.RemovalPolicy.RETAIN,
    lifecycleRules: props.lifecycleRules ? [...props.lifecycleRules] : undefined,
  });
  // Use CloudFormation's native property so CDK does not synthesize a custom resource handler.
  (bucket.node.defaultChild as s3.CfnBucket).notificationConfiguration = {
    eventBridgeConfiguration: { eventBridgeEnabled: true },
  };
  props.tagger?.(bucket);
  return bucket;
}

/**
 * Registers an existing dead-letter queue for discovery by
 * {@link sweptDeadLetterQueues}.
 */
export function registerSweptDeadLetterQueue(queue: sqs.IQueue, sweepKey: string): void {
  if (!sweepKey.trim()) {
    throw new Error(`${queue.node.path}: sweepKey must be non-empty`);
  }
  SWEPT_DLQ_KEYS.set(queue, sweepKey);
}

/**
 * Discovers every swept dead-letter queue under `scopes`, keyed by its unique
 * `sweepKey`, so a scheduled daily sweep can inspect every queue without
 * paying for per-queue CloudWatch alarms. Throws on duplicate keys.
 */
export function sweptDeadLetterQueues(scopes: readonly IConstruct[]): ReadonlyMap<string, sqs.IQueue> {
  const queues = new Map<string, sqs.IQueue>();
  for (const node of scopes.flatMap(scope => scope.node.findAll())) {
    const key = SWEPT_DLQ_KEYS.get(node);
    if (key === undefined) continue;
    if (queues.has(key)) {
      throw new Error(`${node.node.path}: duplicate swept dead-letter queue key "${key}"`);
    }
    queues.set(key, node as sqs.IQueue);
  }
  return queues;
}

/**
 * How dead letters and lag on a {@link MonitoredQueue} are observed:
 * - `'alarmed'`: CloudWatch alarms page on the first dead-lettered message and
 *   when the oldest work-queue message exceeds `maxMessageAge`.
 * - `'swept'`: No CloudWatch alarms; the DLQ is registered under `sweepKey` for
 *   discovery by a daily sweep via {@link sweptDeadLetterQueues}.
 * - `'suppressed'`: Queue and DLQ are created without alarms or sweep
 *   registration (for non-paging stages such as release-gate environments).
 */
export type MonitoredQueueMonitoring =
  | {
      readonly mode: 'alarmed';
      readonly maxMessageAge?: cdk.Duration;
      readonly deadLetterAlarmDescription?: string;
    }
  | {
      readonly mode: 'swept';
      readonly sweepKey: string;
    }
  | {
      readonly mode: 'suppressed';
    };

export type MonitoredQueueResourceRole = 'queue' | 'dlq' | 'alarm';

export interface MonitoredQueueProps {
  /** Number of receives before SQS moves a failing message to the dead-letter queue. */
  readonly maxReceiveCount: number;
  /** Alarm or daily-sweep monitoring strategy. */
  readonly monitoring: MonitoredQueueMonitoring;
  /** Additional properties for the work queue (`enforceSSL` is always true; names are generated). */
  readonly queueProps?: Omit<sqs.QueueProps, 'deadLetterQueue' | 'queueName' | 'enforceSSL'>;
  /** Additional properties for the dead-letter queue (defaults to 14-day retention and inherits `fifo`). */
  readonly deadLetterQueueProps?: Omit<sqs.QueueProps, 'queueName' | 'enforceSSL'>;
  /** Construct ID of the work queue child. Defaults to `'Queue'`. */
  readonly queueId?: string;
  /** Construct ID of the dead-letter queue child. Defaults to `'Dlq'`. */
  readonly deadLetterQueueId?: string;
  /** Optional callback to tag created queue, DLQ, and alarm resources. */
  readonly tagger?: (resource: IConstruct, role: MonitoredQueueResourceRole) => void;
}

/**
 * A TLS-only SQS work queue paired with a 14-day TLS-only dead-letter queue
 * and explicit monitoring (CloudWatch alarms, daily sweep registration, or
 * explicitly suppressed for non-paging environments).
 */
export class MonitoredQueue extends Construct {
  readonly queue: sqs.Queue;
  readonly deadLetterQueue: sqs.Queue;
  readonly deadLetterAlarm?: cloudwatch.Alarm;
  readonly queueAgeAlarm?: cloudwatch.Alarm;
  readonly sweepKey?: string;

  constructor(scope: Construct, id: string, props: MonitoredQueueProps) {
    super(scope, id);

    if (!Number.isInteger(props.maxReceiveCount) || props.maxReceiveCount < 1) {
      throw new Error(`${this.node.path}: maxReceiveCount must be a positive integer, got ${props.maxReceiveCount}`);
    }

    const dlqId = props.deadLetterQueueId ?? 'Dlq';
    const queueId = props.queueId ?? 'Queue';

    this.deadLetterQueue = new sqs.Queue(this, dlqId, {
      retentionPeriod: SQS_MAX_RETENTION,
      fifo: props.queueProps?.fifo,
      ...props.deadLetterQueueProps,
      enforceSSL: true,
    });
    props.tagger?.(this.deadLetterQueue, 'dlq');

    this.queue = new sqs.Queue(this, queueId, {
      ...props.queueProps,
      enforceSSL: true,
      deadLetterQueue: {
        queue: this.deadLetterQueue,
        maxReceiveCount: props.maxReceiveCount,
      },
    });
    props.tagger?.(this.queue, 'queue');

    switch (props.monitoring.mode) {
      case 'alarmed': {
        this.deadLetterAlarm = deadLetterAlarm(this, 'DeadLettersAlarm', this.deadLetterQueue, {
          description: props.monitoring.deadLetterAlarmDescription,
        });
        this.queueAgeAlarm = queueAgeAlarm(
          this,
          'DelayedAlarm',
          this.queue,
          props.monitoring.maxMessageAge,
        );
        props.tagger?.(this.deadLetterAlarm, 'alarm');
        props.tagger?.(this.queueAgeAlarm, 'alarm');
        break;
      }
      case 'swept': {
        registerSweptDeadLetterQueue(this.deadLetterQueue, props.monitoring.sweepKey);
        this.sweepKey = props.monitoring.sweepKey;
        break;
      }
      case 'suppressed':
        break;
    }
  }
}
