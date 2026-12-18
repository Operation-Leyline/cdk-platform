// Owns GitHub Actions OIDC trust condition and principal builders pinned by
// immutable numeric `repository_owner_id` and `repository_id` values. Fails
// closed against mutable org/repo name matching, wildcard refs/environments,
// and non-positive or non-integer IDs.

import * as iam from 'aws-cdk-lib/aws-iam';

/** Hostname of GitHub Actions' OIDC token issuer. */
export const GITHUB_OIDC_ISSUER_HOST = 'token.actions.githubusercontent.com';

/** Default STS audience for AWS OIDC role assumption. */
export const DEFAULT_OIDC_AUDIENCE = 'sts.amazonaws.com';

/**
 * Immutable GitHub numeric identifiers for an organization/user and repository
 * (`gh api repos/<owner>/<name> --jq '.owner.id, .id'`).
 *
 * Organization and repository names can be renamed or claimed by another actor
 * after deletion; numeric IDs are immutable.
 */
export interface PinnedGitHubRepository {
  /** Immutable numeric `repository_owner_id`. */
  readonly ownerId: number;
  /** Immutable numeric `repository_id`. */
  readonly repositoryId: number;
}

/** Exact GitHub Actions execution scope permitted to assume the role. */
export type GitHubOidcScope =
  | { readonly mode: 'branch'; readonly branch: string }
  | { readonly mode: 'tag'; readonly tag: string }
  | { readonly mode: 'environment'; readonly environment: string };

/**
 * Subject format emitted by GitHub Actions OIDC customization:
 * - `'immutable-subject'` (default): GitHub's `use_immutable_subject: true`
 *   format (`repo:*@<ownerId>/*@<repoId>:ref:refs/heads/<branch>` or
 *   `:environment:<env>`), matched with `StringLike` so only the mutable login
 *   and repo name before `@<id>` vary.
 * - `'claim-keys'`: Custom OIDC `sub` template including
 *   `repository_owner_id` and `repository_id` claim keys
 *   (`repository_owner_id:<ownerId>:repository_id:<repoId>:ref:refs/heads/<branch>`
 *   or `:environment:<env>`), matched with exact `StringEquals`.
 */
export type GitHubOidcSubjectFormat = 'immutable-subject' | 'claim-keys';

export interface GitHubOidcOptions {
  /** Expected JWT audience claim. Defaults to `'sts.amazonaws.com'`. */
  readonly audience?: string;
  /** GitHub OIDC subject format. Defaults to `'immutable-subject'`. */
  readonly subjectFormat?: GitHubOidcSubjectFormat;
}

export interface ParsedPinnedGitHubSubject {
  readonly format: GitHubOidcSubjectFormat;
  readonly ownerId: number;
  readonly repositoryId: number;
  readonly scope: GitHubOidcScope;
}

const IMMUTABLE_SUBJECT_RE =
  /^repo:\*@([1-9]\d*)\/\*@([1-9]\d*):(ref:refs\/(heads|tags)\/([^\s:*?]+)|environment:([^\s:*?]+))$/;

const CLAIM_KEYS_SUBJECT_RE =
  /^repository_owner_id:([1-9]\d*):repository_id:([1-9]\d*):(ref:refs\/(heads|tags)\/([^\s:*?]+)|environment:([^\s:*?]+))$/;

function assertPositiveSafeInteger(value: unknown, fieldName: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(
      `GitHub OIDC ${fieldName} must be a positive safe integer (mutable org/repo names are forbidden), got ${JSON.stringify(value)}`,
    );
  }
}

function assertPinnedScopeToken(value: string, fieldName: string): void {
  if (
    !value ||
    value.trim() !== value ||
    /[\s:*?]/.test(value) ||
    value.includes('..') ||
    value.startsWith('/') ||
    value.endsWith('/')
  ) {
    throw new Error(
      `GitHub OIDC ${fieldName} must be a non-empty literal without wildcards, colons, whitespace, or path traversal, got ${JSON.stringify(value)}`,
    );
  }
}

function formatScopeSuffix(scope: GitHubOidcScope): string {
  switch (scope.mode) {
    case 'branch':
      assertPinnedScopeToken(scope.branch, 'branch');
      return `ref:refs/heads/${scope.branch}`;
    case 'tag':
      assertPinnedScopeToken(scope.tag, 'tag');
      return `ref:refs/tags/${scope.tag}`;
    case 'environment':
      assertPinnedScopeToken(scope.environment, 'environment');
      return `environment:${scope.environment}`;
  }
}

/**
 * Builds an immutable numeric-ID-pinned GitHub OIDC `sub` claim pattern for
 * `repo` and `scope`. Fails closed on invalid IDs or wildcard/empty scopes.
 */
export function githubImmutableSubject(
  repo: PinnedGitHubRepository,
  scope: GitHubOidcScope,
  format: GitHubOidcSubjectFormat = 'immutable-subject',
): string {
  assertPositiveSafeInteger(repo.ownerId, 'ownerId (repository_owner_id)');
  assertPositiveSafeInteger(repo.repositoryId, 'repositoryId (repository_id)');
  const suffix = formatScopeSuffix(scope);

  if (format === 'claim-keys') {
    return `repository_owner_id:${repo.ownerId}:repository_id:${repo.repositoryId}:${suffix}`;
  }
  return `repo:*@${repo.ownerId}/*@${repo.repositoryId}:${suffix}`;
}

/** Convenience builder for a `main` branch pinned subject. */
export function mainBranchSubject(
  repo: PinnedGitHubRepository,
  format: GitHubOidcSubjectFormat = 'immutable-subject',
): string {
  return githubImmutableSubject(repo, { mode: 'branch', branch: 'main' }, format);
}

/** Convenience builder for a GitHub Environment pinned subject. */
export function environmentSubject(
  repo: PinnedGitHubRepository,
  environment: string,
  format: GitHubOidcSubjectFormat = 'immutable-subject',
): string {
  return githubImmutableSubject(repo, { mode: 'environment', environment }, format);
}

/**
 * Parses and validates a GitHub OIDC `sub` condition string, returning its
 * numeric `ownerId`, numeric `repositoryId`, and exact scope when pinned, or
 * `undefined` if it uses mutable names, wildcards, or an unrecognized shape.
 */
export function parsePinnedGitHubSubject(subject: string): ParsedPinnedGitHubSubject | undefined {
  const immutableMatch = IMMUTABLE_SUBJECT_RE.exec(subject);
  const claimKeysMatch = immutableMatch ? null : CLAIM_KEYS_SUBJECT_RE.exec(subject);
  const match = immutableMatch ?? claimKeysMatch;
  if (!match) return undefined;

  const ownerId = Number(match[1]);
  const repositoryId = Number(match[2]);
  if (!Number.isSafeInteger(ownerId) || !Number.isSafeInteger(repositoryId)) return undefined;

  const refKind = match[4];
  const refValue = match[5];
  const envValue = match[6];

  let scope: GitHubOidcScope;
  if (envValue !== undefined) {
    if (envValue.includes('..') || envValue.startsWith('/') || envValue.endsWith('/')) return undefined;
    scope = { mode: 'environment', environment: envValue };
  } else if (refKind === 'heads' && refValue !== undefined) {
    if (refValue.includes('..') || refValue.startsWith('/') || refValue.endsWith('/')) return undefined;
    scope = { mode: 'branch', branch: refValue };
  } else if (refKind === 'tags' && refValue !== undefined) {
    if (refValue.includes('..') || refValue.startsWith('/') || refValue.endsWith('/')) return undefined;
    scope = { mode: 'tag', tag: refValue };
  } else {
    return undefined;
  }

  return {
    format: immutableMatch ? 'immutable-subject' : 'claim-keys',
    ownerId,
    repositoryId,
    scope,
  };
}

/** Returns true only when `subject` pins immutable numeric owner and repository IDs plus an exact ref or environment. */
export function isPinnedGitHubSubject(subject: string): boolean {
  return parsePinnedGitHubSubject(subject) !== undefined;
}

/**
 * Builds IAM trust policy conditions for GitHub Actions OIDC pinned by
 * immutable numeric owner and repository IDs and restricted to `audience`
 * (`sts.amazonaws.com` by default).
 */
export function githubOidcConditions(
  repo: PinnedGitHubRepository,
  scope: GitHubOidcScope,
  options: GitHubOidcOptions = {},
): iam.Conditions {
  const audience = (options.audience ?? DEFAULT_OIDC_AUDIENCE).trim();
  if (!audience) {
    throw new Error('GitHub OIDC audience must be non-empty');
  }
  const format = options.subjectFormat ?? 'immutable-subject';
  const subject = githubImmutableSubject(repo, scope, format);

  if (format === 'claim-keys') {
    return {
      StringEquals: {
        [`${GITHUB_OIDC_ISSUER_HOST}:aud`]: audience,
        [`${GITHUB_OIDC_ISSUER_HOST}:sub`]: subject,
      },
    };
  }

  return {
    StringEquals: {
      [`${GITHUB_OIDC_ISSUER_HOST}:aud`]: audience,
    },
    StringLike: {
      [`${GITHUB_OIDC_ISSUER_HOST}:sub`]: subject,
    },
  };
}

/**
 * Creates an `iam.OpenIdConnectPrincipal` trusting only the pinned numeric
 * GitHub repository and exact branch, tag, or environment scope.
 */
export function githubOidcPrincipal(
  provider: iam.IOpenIdConnectProvider,
  repo: PinnedGitHubRepository,
  scope: GitHubOidcScope,
  options: GitHubOidcOptions = {},
): iam.OpenIdConnectPrincipal {
  return new iam.OpenIdConnectPrincipal(provider, githubOidcConditions(repo, scope, options));
}
