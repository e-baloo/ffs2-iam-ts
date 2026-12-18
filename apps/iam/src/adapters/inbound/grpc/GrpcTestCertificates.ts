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

import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

/*
 * Throwaway X.509 certificates for tests, built with node:crypto only so the suite needs neither a CLI nor a
 * dependency. Every certificate is a self-signed ECDSA P-256 leaf; nothing here is ever used outside tests.
 */

export type TestCertificate = Readonly<{ certificatePem: string; privateKeyPem: string }>;

export type TestCertificateOptions = Readonly<{
    commonName: string;
    /** DNS names for the subject alternative name extension (a TLS server needs `localhost`). */
    dnsNames?: readonly string[];
    /** Marks the certificate as a CA, which the configuration must refuse to pin. */
    certificateAuthority?: boolean;
    notBefore?: Date;
    notAfter?: Date;
}>;

const length = (size: number): Buffer => {
    if (size < 0x80) {
        return Buffer.from([size]);
    }

    const bytes: number[] = [];

    for (let remaining = size; remaining > 0; remaining = Math.floor(remaining / 256)) {
        bytes.unshift(remaining % 256);
    }

    return Buffer.from([0x80 | bytes.length, ...bytes]);
};

const der = (tag: number, ...parts: Buffer[]): Buffer => {
    const body = Buffer.concat(parts);

    return Buffer.concat([Buffer.from([tag]), length(body.length), body]);
};

const oid = (value: string): Buffer => {
    const arcs = value.split('.').map(Number);
    const bytes: number[] = [arcs[0]! * 40 + arcs[1]!];

    for (const arc of arcs.slice(2)) {
        const chunk = [arc & 0x7f];

        for (let rest = arc >> 7; rest > 0; rest >>= 7) {
            chunk.unshift((rest & 0x7f) | 0x80);
        }

        bytes.push(...chunk);
    }

    return der(0x06, Buffer.from(bytes));
};

const utcTime = (date: Date): Buffer => {
    const pad = (value: number) => String(value).padStart(2, '0');
    const text = `${pad(date.getUTCFullYear() % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(
        date.getUTCHours()
    )}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;

    return der(0x17, Buffer.from(text, 'ascii'));
};

const pem = (label: string, body: Buffer): string =>
    `-----BEGIN ${label}-----\n${body.toString('base64').replace(/.{1,64}/g, line => `${line}\n`)}-----END ${label}-----\n`;

const name = (commonName: string): Buffer =>
    der(0x30, der(0x31, der(0x30, oid('2.5.4.3'), der(0x0c, Buffer.from(commonName, 'utf8')))));

const extension = (identifier: string, value: Buffer, critical = false): Buffer =>
    der(0x30, oid(identifier), ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), der(0x04, value));

export const createSelfSignedTestCertificate = (options: TestCertificateOptions): TestCertificate => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const subject = name(options.commonName);
    const extensions = [
        extension('2.5.29.19', der(0x30, ...(options.certificateAuthority === true ? [der(0x01, Buffer.from([0xff]))] : [])), true),
        ...(options.dnsNames === undefined || options.dnsNames.length === 0
            ? []
            : [
                  extension(
                      '2.5.29.17',
                      der(0x30, ...options.dnsNames.map(dnsName => der(0x82, Buffer.from(dnsName, 'ascii'))))
                  ),
              ]),
    ];
    const signatureAlgorithm = der(0x30, oid('1.2.840.10045.4.3.2'));
    const toBeSigned = der(
        0x30,
        der(0xa0, der(0x02, Buffer.from([0x02]))),
        der(0x02, Buffer.from([0x01, ...Array.from({ length: 7 }, () => Math.floor(Math.random() * 256))])),
        signatureAlgorithm,
        subject,
        der(
            0x30,
            utcTime(options.notBefore ?? new Date(Date.now() - 3_600_000)),
            utcTime(options.notAfter ?? new Date(Date.now() + 86_400_000))
        ),
        subject,
        publicKeyInfo(publicKey),
        der(0xa3, der(0x30, ...extensions))
    );
    const signature = sign('sha256', toBeSigned, privateKey);
    const certificate = der(0x30, toBeSigned, signatureAlgorithm, der(0x03, Buffer.concat([Buffer.from([0x00]), signature])));

    return Object.freeze({
        certificatePem: pem('CERTIFICATE', certificate),
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
};

const publicKeyInfo = (publicKey: KeyObject): Buffer => publicKey.export({ type: 'spki', format: 'der' });
