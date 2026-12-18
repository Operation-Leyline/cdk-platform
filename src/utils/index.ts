// Owns the public exports of the platform security and lifecycle utilities.

import {
  AUDIT_LOCK_DAYS,
  AUDIT_RETENTION_DAYS,
  DEFAULT_NONCURRENT_EXPIRATION_DAYS,
  auditEventLifecycle,
  type AuditEventLifecycleOptions,
} from './audit-lifecycle';
import {
  DEFAULT_OIDC_AUDIENCE,
  GITHUB_OIDC_ISSUER_HOST,
  environmentSubject,
  githubImmutableSubject,
  githubOidcConditions,
  githubOidcPrincipal,
  isPinnedGitHubSubject,
  mainBranchSubject,
  parsePinnedGitHubSubject,
  type GitHubOidcOptions,
  type GitHubOidcScope,
  type GitHubOidcSubjectFormat,
  type ParsedPinnedGitHubSubject,
  type PinnedGitHubRepository,
} from './github-oidc';

export {
  AUDIT_LOCK_DAYS,
  AUDIT_RETENTION_DAYS,
  DEFAULT_NONCURRENT_EXPIRATION_DAYS,
  DEFAULT_OIDC_AUDIENCE,
  GITHUB_OIDC_ISSUER_HOST,
  auditEventLifecycle,
  environmentSubject,
  githubImmutableSubject,
  githubOidcConditions,
  githubOidcPrincipal,
  isPinnedGitHubSubject,
  mainBranchSubject,
  parsePinnedGitHubSubject,
};
export type {
  AuditEventLifecycleOptions,
  GitHubOidcOptions,
  GitHubOidcScope,
  GitHubOidcSubjectFormat,
  ParsedPinnedGitHubSubject,
  PinnedGitHubRepository,
};
