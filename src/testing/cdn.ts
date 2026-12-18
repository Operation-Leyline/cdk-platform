// Owns CloudFront security assertions over synthesized CDK templates:
// minimum viewer TLS version, 403 error-response preservation, optional
// geo-restriction denylist matching, and optional browser security headers.

import {
  assertNoViolations,
  resourcesOfType,
  toTemplateJson,
  type TemplateInput,
} from './template';

export interface CloudFrontSecurityOptions {
  /** Minimum CloudFront viewer TLS protocol. Defaults to `'TLSv1.2_2021'`. */
  readonly expectedMinTls?: string;
  /**
   * Disallow rewriting HTTP 403 into a custom page or response code (which
   * would turn geo-restriction refusals into application pages). Defaults to `true`.
   */
  readonly disallow403Rewrite?: boolean;
  /** When set, asserts every distribution carries a geo-restriction denylist with exactly these codes. */
  readonly expectedDeniedCountries?: readonly string[];
  /**
   * When `true`, asserts every cache behavior attaches a ResponseHeadersPolicy
   * enforcing HSTS (`>= 1 year`, `IncludeSubdomains: false`), `DENY` framing,
   * `nosniff`, and `strict-origin-when-cross-origin`. Defaults to `false`.
   */
  readonly requireBrowserHeaders?: boolean;
}

interface CacheBehavior {
  readonly PathPattern?: string;
  readonly ResponseHeadersPolicyId?: { readonly Ref?: string };
}

interface CustomErrorResponse {
  readonly ErrorCode?: number;
  readonly ResponsePagePath?: string;
  readonly ResponseCode?: number;
}

/**
 * Finds any `AWS::CloudFront::Distribution` violating viewer TLS, 403
 * non-rewrite, geo-restriction, or browser security header invariants.
 */
export function findInsecureCloudFrontDistributions(
  template: TemplateInput,
  options: CloudFrontSecurityOptions = {},
): string[] {
  const violations: string[] = [];
  const json = toTemplateJson(template);
  const expectedMinTls = options.expectedMinTls ?? 'TLSv1.2_2021';
  const disallow403Rewrite = options.disallow403Rewrite ?? true;

  for (const [id, distribution] of resourcesOfType(json, 'AWS::CloudFront::Distribution')) {
    const config = distribution.Properties?.DistributionConfig as Record<string, unknown> | undefined;
    if (!config) {
      violations.push(`${id}: missing DistributionConfig`);
      continue;
    }

    const viewerCert = config.ViewerCertificate as Record<string, unknown> | undefined;
    if (viewerCert?.MinimumProtocolVersion !== expectedMinTls) {
      violations.push(
        `${id}: ViewerCertificate.MinimumProtocolVersion is ${JSON.stringify(viewerCert?.MinimumProtocolVersion)}, expected "${expectedMinTls}"`,
      );
    }

    if (disallow403Rewrite) {
      const errorResponses = (config.CustomErrorResponses as CustomErrorResponse[] | undefined) ?? [];
      for (const response of errorResponses) {
        if (response.ErrorCode === 403 && (response.ResponsePagePath || response.ResponseCode)) {
          violations.push(`${id}: CustomErrorResponses must not rewrite HTTP 403`);
        }
      }
    }

    if (options.expectedDeniedCountries) {
      const restrictions = config.Restrictions as
        | { GeoRestriction?: { RestrictionType?: string; Locations?: string[] } }
        | undefined;
      const geo = restrictions?.GeoRestriction;
      const actual = [...(geo?.Locations ?? [])].sort().join(',');
      const expected = [...options.expectedDeniedCountries].sort().join(',');
      if (geo?.RestrictionType !== 'blacklist' || actual !== expected) {
        violations.push(
          `${id}: GeoRestriction mismatch (type=${JSON.stringify(geo?.RestrictionType)}, locations=${actual || 'none'})`,
        );
      }
    }

    if (options.requireBrowserHeaders) {
      const defaultBehavior = config.DefaultCacheBehavior as CacheBehavior | undefined;
      const extraBehaviors = (config.CacheBehaviors as CacheBehavior[] | undefined) ?? [];
      const behaviors = [
        ...(defaultBehavior ? [defaultBehavior] : []),
        ...extraBehaviors,
      ];
      for (const behavior of behaviors) {
        const label = behavior.PathPattern ?? 'default';
        const policyId = behavior.ResponseHeadersPolicyId?.Ref;
        if (!policyId) {
          violations.push(`${id} (${label}): missing ResponseHeadersPolicyId`);
          continue;
        }
        const policy = json.Resources?.[policyId];
        const policyConfig = policy?.Properties?.ResponseHeadersPolicyConfig as
          | { SecurityHeadersConfig?: Record<string, Record<string, unknown>> }
          | undefined;
        const headers = policyConfig?.SecurityHeadersConfig;
        if (!headers) {
          violations.push(`${id} (${label}): ResponseHeadersPolicy ${policyId} missing SecurityHeadersConfig`);
          continue;
        }
        if (headers.FrameOptions?.FrameOption !== 'DENY') {
          violations.push(`${id} (${label}): FrameOptions must be DENY`);
        }
        const maxAge = headers.StrictTransportSecurity?.AccessControlMaxAgeSec;
        if (typeof maxAge !== 'number' || maxAge < 31536000) {
          violations.push(`${id} (${label}): StrictTransportSecurity max-age must be >= 31536000`);
        }
        if (headers.StrictTransportSecurity?.IncludeSubdomains !== false) {
          violations.push(`${id} (${label}): StrictTransportSecurity.IncludeSubdomains must be false`);
        }
        if (headers.ContentTypeOptions?.Override !== true) {
          violations.push(`${id} (${label}): ContentTypeOptions.Override must be true`);
        }
        if (headers.ReferrerPolicy?.ReferrerPolicy !== 'strict-origin-when-cross-origin') {
          violations.push(`${id} (${label}): ReferrerPolicy must be strict-origin-when-cross-origin`);
        }
      }
    }
  }

  return violations;
}

/** Asserts that every CloudFront distribution in `template` meets the configured security invariants. */
export function assertSecureCloudFrontDistributions(
  template: TemplateInput,
  options: CloudFrontSecurityOptions = {},
  label?: string,
): void {
  assertNoViolations(
    findInsecureCloudFrontDistributions(template, options),
    'insecure CloudFront distributions',
    label,
  );
}
