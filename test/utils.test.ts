import * as assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';
import {
  AUDIT_LOCK_DAYS,
  AUDIT_RETENTION_DAYS,
  auditEventLifecycle,
  environmentSubject,
  githubImmutableSubject,
  githubOidcConditions,
  githubOidcPrincipal,
  isPinnedGitHubSubject,
  mainBranchSubject,
  parsePinnedGitHubSubject,
  type PinnedGitHubRepository,
} from '../src/utils';
import { assertPinnedGitHubOidc, assertSecureS3Buckets, resourcesOfType } from '../src/testing';

const EXAMPLE_REPO: PinnedGitHubRepository = {
  ownerId: 100001,
  repositoryId: 200002,
};

function matchesAwsStringLike(pattern: string, candidate: string): boolean {
  const regex = new RegExp(
    `^${pattern
      .split('*')
      .map(part => part.replace(/[.?+^$()[\]{}|\\/]/g, '\\$&'))
      .join('.*')}$`,
  );
  return regex.test(candidate);
}

describe('GitHub OIDC numeric-ID pinning', () => {
  test('immutable-subject format pins numeric owner and repo IDs across renames and rejects forgeries', () => {
    const main = mainBranchSubject(EXAMPLE_REPO);
    assert.equal(main, 'repo:*@100001/*@200002:ref:refs/heads/main');
    assert.equal(isPinnedGitHubSubject(main), true);

    assert.equal(
      matchesAwsStringLike(main, 'repo:example-org@100001/example-repo@200002:ref:refs/heads/main'),
      true,
    );
    assert.equal(
      matchesAwsStringLike(main, 'repo:renamed-org@100001/renamed-repo@200002:ref:refs/heads/main'),
      true,
    );

    const forged = [
      'repo:example-org@999999/example-repo@200002:ref:refs/heads/main',
      'repo:example-org@100001/example-repo@999999:ref:refs/heads/main',
      'repo:example-org@100001/example-repo@200002:ref:refs/heads/feature',
      'repo:example-org@100001/example-repo@200002:environment:production',
      'repo:example-org@100001/example-repo@200002:pull_request',
      'repo:example-org/example-repo:ref:refs/heads/main',
    ];
    for (const candidate of forged) {
      assert.equal(matchesAwsStringLike(main, candidate), false, `must reject ${candidate}`);
    }
  });

  test('environment and tag subjects isolate exact scopes in both immutable-subject and claim-keys formats', () => {
    const envSub = environmentSubject(EXAMPLE_REPO, 'production');
    assert.equal(envSub, 'repo:*@100001/*@200002:environment:production');
    assert.deepEqual(parsePinnedGitHubSubject(envSub), {
      format: 'immutable-subject',
      ownerId: 100001,
      repositoryId: 200002,
      scope: { mode: 'environment', environment: 'production' },
    });

    const tagSub = githubImmutableSubject(EXAMPLE_REPO, { mode: 'tag', tag: 'v1.2.3' }, 'claim-keys');
    assert.equal(tagSub, 'repository_owner_id:100001:repository_id:200002:ref:refs/tags/v1.2.3');
    assert.deepEqual(parsePinnedGitHubSubject(tagSub), {
      format: 'claim-keys',
      ownerId: 100001,
      repositoryId: 200002,
      scope: { mode: 'tag', tag: 'v1.2.3' },
    });

    const claimKeyConds = githubOidcConditions(
      EXAMPLE_REPO,
      { mode: 'environment', environment: 'staging' },
      { subjectFormat: 'claim-keys' },
    );
    assert.deepEqual(claimKeyConds, {
      StringEquals: {
        'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com',
        'token.actions.githubusercontent.com:sub':
          'repository_owner_id:100001:repository_id:200002:environment:staging',
      },
    });
  });

  test('fails closed on mutable names, invalid IDs, wildcards, and malformed subjects', () => {
    assert.throws(
      () => mainBranchSubject({ ownerId: 0, repositoryId: 200002 }),
      /positive safe integer/,
    );
    assert.throws(
      () => mainBranchSubject({ ownerId: -5, repositoryId: 200002 }),
      /positive safe integer/,
    );
    assert.throws(
      () => mainBranchSubject({ ownerId: 1.5, repositoryId: 200002 }),
      /positive safe integer/,
    );
    assert.throws(
      () =>
        mainBranchSubject({
          ownerId: 'example-org' as unknown as number,
          repositoryId: 200002,
        }),
      /mutable org\/repo names are forbidden/,
    );
    assert.throws(
      () => githubImmutableSubject(EXAMPLE_REPO, { mode: 'branch', branch: '*' }),
      /without wildcards/,
    );
    assert.throws(
      () => githubImmutableSubject(EXAMPLE_REPO, { mode: 'branch', branch: 'release/*' }),
      /without wildcards/,
    );
    assert.throws(
      () => environmentSubject(EXAMPLE_REPO, ''),
      /non-empty literal/,
    );
    assert.throws(
      () => environmentSubject(EXAMPLE_REPO, 'prod:extra'),
      /without wildcards, colons/,
    );
    assert.throws(
      () => githubOidcConditions(EXAMPLE_REPO, { mode: 'branch', branch: 'main' }, { audience: '  ' }),
      /audience must be non-empty/,
    );

    for (const unpinned of [
      'repo:example-org/example-repo:ref:refs/heads/main',
      'repo:example-org/*:ref:refs/heads/main',
      'repo:*@100001/*@200002:ref:refs/heads/*',
      'repo:*@100001/*@200002:environment:*',
      'repo:*@0/*@200002:ref:refs/heads/main',
      'repo:*@100001/*@200002:pull_request',
      'repository_owner_id:100001:repository_id:200002:ref:refs/heads/../main',
    ]) {
      assert.equal(isPinnedGitHubSubject(unpinned), false, `must reject ${unpinned}`);
    }
  });

  test('githubOidcPrincipal synthesizes an IAM role that passes assertPinnedGitHubOidc', () => {
    const app = new cdk.App();
    const stack = new cdk.Stack(app, 'CicdStack', {
      env: { account: '111122223333', region: 'us-east-1' },
    });
    const provider = iam.OpenIdConnectProvider.fromOpenIdConnectProviderArn(
      stack,
      'GitHubOidc',
      'arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com',
    );
    new iam.Role(stack, 'DeployRole', {
      assumedBy: githubOidcPrincipal(provider, EXAMPLE_REPO, {
        mode: 'environment',
        environment: 'production',
      }),
    });

    const template = Template.fromStack(stack);
    assertPinnedGitHubOidc(template, {
      allowedOwnerIds: new Set([100001]),
      allowedRepositoryIds: new Set([200002]),
    });
  });
});

describe('auditEventLifecycle', () => {
  test('emits two separate S3 lifecycle rules compatible with Object Lock buckets', () => {
    const app = new cdk.App();
    const stack = new cdk.Stack(app, 'AuditStack', {
      env: { account: '111122223333', region: 'us-east-1' },
    });
    new s3.Bucket(stack, 'AuditEvents', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      objectLockEnabled: true,
      objectLockDefaultRetention: s3.ObjectLockRetention.compliance(cdk.Duration.days(AUDIT_LOCK_DAYS)),
      removalPolicy: cdk.RemovalPolicy.RETAIN,
      lifecycleRules: auditEventLifecycle({ lockDays: AUDIT_LOCK_DAYS }),
    });

    const template = Template.fromStack(stack);
    assertSecureS3Buckets(template);

    const [[, bucket]] = resourcesOfType(template, 'AWS::S3::Bucket');
    const rules = (
      bucket.Properties?.LifecycleConfiguration as {
        Rules: Array<{
          Id?: string;
          Status?: string;
          ExpirationInDays?: number;
          NoncurrentVersionExpiration?: { NoncurrentDays?: number };
          ExpiredObjectDeleteMarker?: boolean;
        }>;
      }
    ).Rules;

    assert.equal(rules.length, 2);
    assert.deepEqual(rules[0], {
      Id: 'expire-audit-events',
      Status: 'Enabled',
      ExpirationInDays: AUDIT_RETENTION_DAYS,
    });
    assert.deepEqual(rules[1], {
      Id: 'expire-noncurrent-audit-events',
      Status: 'Enabled',
      NoncurrentVersionExpiration: { NoncurrentDays: 1 },
      ExpiredObjectDeleteMarker: true,
    });
    // S3 refuses ExpiredObjectDeleteMarker beside ExpirationInDays in one rule.
    assert.equal('ExpirationInDays' in rules[1], false);
  });

  test('supports custom retention/prefix and fails closed when retention does not exceed lockDays', () => {
    const custom = auditEventLifecycle({
      retentionDays: 730,
      noncurrentExpirationDays: 7,
      lockDays: 365,
      ruleIdPrefix: 'compliance-logs',
    });
    assert.equal(custom[0].id, 'expire-compliance-logs');
    assert.equal(custom[0].expiration?.toDays(), 730);
    assert.equal(custom[1].id, 'expire-noncurrent-compliance-logs');
    assert.equal(custom[1].noncurrentVersionExpiration?.toDays(), 7);
    assert.equal(custom[1].expiredObjectDeleteMarker, true);

    assert.throws(
      () => auditEventLifecycle({ retentionDays: 90, lockDays: 90 }),
      /strictly greater than lockDays/,
    );
    assert.throws(() => auditEventLifecycle({ retentionDays: 0 }), /positive integer/);
    assert.throws(() => auditEventLifecycle({ noncurrentExpirationDays: -1 }), /positive integer/);
    assert.throws(() => auditEventLifecycle({ ruleIdPrefix: '   ' }), /non-empty/);
  });
});
