/*
 * Copyright (c) 2026 FFS2 IP SAS. All rights reserved.
 * Proprietary and confidential.
 * Licensed under the FFS2 Commercial License.
 *
 * Use, reproduction, modification, distribution, or disclosure of this
 * source code, in whole or in part, is prohibited except under a valid
 * written commercial agreement with FFS2 IP SAS.
 *
 * See LICENSE.md for the full license terms.
 */

import { describe, expect, it } from 'vitest';
import {
    assertHumanLoginRedirectMatchesHttpConfiguration,
    readHumanHttpConfiguration,
} from './HumanHttpConfiguration';

const valid = {
    IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://iam.example.test',
    IAM_HUMAN_HTTP_SELECTION_PATH: '/select-customer',
    IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/',
};

describe('human HTTP transport configuration', () => {
    it('is absent when nothing is configured and exact when complete', () => {
        expect(readHumanHttpConfiguration({})).toBeUndefined();
        expect(readHumanHttpConfiguration(valid)).toEqual({
            publicOrigin: 'https://iam.example.test',
            selectionPath: '/select-customer',
            signedInPath: '/',
        });
    });

    it.each([
        ['a partial group', { IAM_HUMAN_HTTP_PUBLIC_ORIGIN: valid.IAM_HUMAN_HTTP_PUBLIC_ORIGIN }],
        ['an origin with a path', { ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://iam.example.test/app' }],
        ['a trailing slash origin', { ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://iam.example.test/' }],
        ['credentials in the origin', { ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'https://user:pw@iam.example.test' }],
        ['plain HTTP off loopback', { ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'http://iam.example.test' }],
        ['loopback HTTP in production', { ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'http://localhost:3000', NODE_ENV: 'production' }],
        ['a scheme-relative selection path', { ...valid, IAM_HUMAN_HTTP_SELECTION_PATH: '//evil.example' }],
        ['a path with a query', { ...valid, IAM_HUMAN_HTTP_SELECTION_PATH: '/select?x=1' }],
        ['a path with traversal', { ...valid, IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/a/../b' }],
        ['a backslash path', { ...valid, IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/a\\b' }],
        ['an absolute URL as a path', { ...valid, IAM_HUMAN_HTTP_SIGNED_IN_PATH: 'https://evil.example/' }],
        ['identical redirect paths', { ...valid, IAM_HUMAN_HTTP_SIGNED_IN_PATH: '/select-customer' }],
    ])('fails startup for %s', (_name, environment) => {
        expect(() => readHumanHttpConfiguration(environment as NodeJS.ProcessEnv)).toThrow(
            'The human HTTP transport configuration is invalid.'
        );
    });

    it('accepts loopback HTTP outside production', () => {
        expect(
            readHumanHttpConfiguration({ ...valid, IAM_HUMAN_HTTP_PUBLIC_ORIGIN: 'http://localhost:3000' })?.publicOrigin
        ).toBe('http://localhost:3000');
    });

    it('requires the provider redirect URI to be this origin and the fixed callback path', () => {
        const configuration = readHumanHttpConfiguration(valid)!;

        expect(() =>
            assertHumanLoginRedirectMatchesHttpConfiguration(configuration, 'https://iam.example.test/auth/login/callback')
        ).not.toThrow();

        for (const redirectUri of [
            'https://other.example.test/auth/login/callback',
            'https://iam.example.test/auth/oidc/callback',
            'https://iam.example.test/auth/login/callback?x=1',
            'https://iam.example.test/auth/login/callback#f',
            'not a url',
        ]) {
            expect(() => assertHumanLoginRedirectMatchesHttpConfiguration(configuration, redirectUri)).toThrow();
        }
    });
});
