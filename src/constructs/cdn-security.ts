// Owns CloudFront security baseline constants and S3 origin access helpers:
// modern TLS minimum protocol, browser security response headers, non-indexing
// header, geo-restriction denylist builder, and scoped `s3:ListBucket` grant so
// absent keys answer 404 instead of 403.

import * as cdk from 'aws-cdk-lib';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as iam from 'aws-cdk-lib/aws-iam';
import type * as s3 from 'aws-cdk-lib/aws-s3';

/**
 * Minimum viewer TLS policy for CloudFront distributions: TLS 1.2 with the
 * 2021 cipher list (excluding legacy CBC-SHA1 suites).
 */
export const VIEWER_TLS = cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021;

/**
 * Standard browser security response headers enforced at CloudFront regardless
 * of origin output:
 * - 1-year HSTS on the served host only (`includeSubdomains: false` so apex
 *   policies do not unintentionally lock unrelated subdomains),
 * - `X-Frame-Options: DENY` (clickjacking protection),
 * - `X-Content-Type-Options: nosniff`,
 * - `Referrer-Policy: strict-origin-when-cross-origin`.
 */
export const BROWSER_SECURITY_HEADERS: cloudfront.ResponseSecurityHeadersBehavior = {
  strictTransportSecurity: {
    accessControlMaxAge: cdk.Duration.days(365),
    includeSubdomains: false,
    override: true,
  },
  frameOptions: {
    frameOption: cloudfront.HeadersFrameOption.DENY,
    override: true,
  },
  contentTypeOptions: {
    override: true,
  },
  referrerPolicy: {
    referrerPolicy: cloudfront.HeadersReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
    override: true,
  },
};

/** Response header preventing search engines from indexing non-production or private frontends. */
export const NOT_INDEXED: cloudfront.ResponseCustomHeader = {
  header: 'X-Robots-Tag',
  value: 'noindex, nofollow',
  override: true,
};

/**
 * Default ISO 3166-1 alpha-2 country codes blocked at CloudFront edge:
 * Cuba, Iran, North Korea, Syria, Russia, Belarus.
 */
export const DEFAULT_SANCTIONED_COUNTRIES: readonly string[] = ['CU', 'IR', 'KP', 'SY', 'RU', 'BY'];

const ISO_ALPHA2 = /^[A-Z]{2}$/;

/**
 * Builds a CloudFront geo-restriction denylist. Defaults to
 * {@link DEFAULT_SANCTIONED_COUNTRIES} and validates that every entry is an
 * uppercase ISO 3166-1 alpha-2 country code.
 */
export function geoRestriction(
  countries: readonly string[] = DEFAULT_SANCTIONED_COUNTRIES,
): cloudfront.GeoRestriction {
  if (countries.length === 0) {
    throw new Error('geoRestriction requires at least one ISO 3166-1 alpha-2 country code');
  }
  for (const code of countries) {
    if (!ISO_ALPHA2.test(code)) {
      throw new Error(`Invalid ISO 3166-1 alpha-2 country code: "${code}"`);
    }
  }
  return cloudfront.GeoRestriction.denylist(...countries);
}

/**
 * Grants a specific CloudFront distribution `s3:ListBucket` on `bucket` scoped
 * by `AWS:SourceArn` so S3 returns 404 (Not Found) instead of 403 (Forbidden)
 * for missing object keys under Origin Access Control.
 *
 * This lets SPAs and static sites rewrite only 404 responses without masking
 * geo-restriction 403 blocks.
 */
export function missingKeysAreNotFound(
  bucket: s3.IBucket,
  distribution: cloudfront.IDistribution,
): void {
  bucket.addToResourcePolicy(
    new iam.PolicyStatement({
      actions: ['s3:ListBucket'],
      resources: [bucket.bucketArn],
      principals: [new iam.ServicePrincipal('cloudfront.amazonaws.com')],
      conditions: {
        StringEquals: {
          'AWS:SourceArn': distribution.distributionArn,
        },
      },
    }),
  );
}
