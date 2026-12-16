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

import { z } from 'zod';

const OpenTelemetryMetricsConfigurationSchema = z
    .strictObject({
        exporter: z.enum(['none', 'otlp']),
        metricsEndpoint: z.string().optional(),
        exportIntervalMillis: z.number().int().safe().positive(),
        exportTimeoutMillis: z.number().int().safe().positive(),
    })
    .readonly();

export type OpenTelemetryMetricsConfiguration = z.infer<typeof OpenTelemetryMetricsConfigurationSchema>;

/** OTLP is opt-in: an absent endpoint never causes a connection to localhost. */
export const readOpenTelemetryMetricsConfiguration = (
    environment: NodeJS.ProcessEnv = process.env
): OpenTelemetryMetricsConfiguration => {
    const protocol =
        environment.OTEL_EXPORTER_OTLP_METRICS_PROTOCOL ?? environment.OTEL_EXPORTER_OTLP_PROTOCOL;
    const metricsEndpoint = readOptionalEndpoint(environment.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT);
    const genericEndpoint = readOptionalEndpoint(environment.OTEL_EXPORTER_OTLP_ENDPOINT);
    const configuredEndpoint = metricsEndpoint ?? genericEndpoint;
    const exporterSetting = environment.OTEL_METRICS_EXPORTER?.trim().toLowerCase();
    const exporter = exporterSetting ?? (configuredEndpoint === undefined ? 'none' : 'otlp');

    if (protocol !== undefined && protocol.trim().toLowerCase() !== 'http/protobuf') {
        throw new Error('This service supports only the OTLP HTTP/protobuf metrics protocol.');
    }

    if (exporter !== 'none' && exporter !== 'otlp') {
        throw new Error('OTEL_METRICS_EXPORTER must be either "none" or "otlp" for this service.');
    }

    if (exporter === 'otlp' && configuredEndpoint === undefined) {
        throw new Error('OTEL_METRICS_EXPORTER=otlp requires an OTLP metrics or generic endpoint.');
    }

    if (exporter === 'none') {
        return parseMetricsConfiguration({
            exporter,
            exportIntervalMillis: readPositiveInteger(environment.OTEL_METRIC_EXPORT_INTERVAL, 60_000),
            exportTimeoutMillis: readPositiveInteger(environment.OTEL_METRIC_EXPORT_TIMEOUT, 30_000),
        });
    }

    return parseMetricsConfiguration({
        exporter,
        ...(metricsEndpoint === undefined ? {} : { metricsEndpoint }),
        exportIntervalMillis: readPositiveInteger(environment.OTEL_METRIC_EXPORT_INTERVAL, 60_000),
        exportTimeoutMillis: readPositiveInteger(environment.OTEL_METRIC_EXPORT_TIMEOUT, 30_000),
    });
};

const parseMetricsConfiguration = (value: unknown): OpenTelemetryMetricsConfiguration => {
    const parsed = OpenTelemetryMetricsConfigurationSchema.safeParse(value);

    if (!parsed.success) {
        throw new Error('OpenTelemetry metrics configuration is invalid.');
    }

    return parsed.data;
};

const readOptionalEndpoint = (value: string | undefined): string | undefined => {
    if (value === undefined) {
        return undefined;
    }

    const endpoint = value.trim();

    if (endpoint.length === 0) {
        throw new Error('OTLP endpoint environment variables must not be empty.');
    }

    let url: URL;

    try {
        url = new URL(endpoint);
    } catch {
        throw new Error('OTLP endpoint must be an absolute HTTP or HTTPS URL.');
    }

    if (
        (url.protocol !== 'http:' && url.protocol !== 'https:') ||
        url.username.length > 0 ||
        url.password.length > 0 ||
        url.hash.length > 0
    ) {
        throw new Error('OTLP endpoint must use HTTP or HTTPS and must not contain credentials or a fragment.');
    }

    return endpoint;
};

const readPositiveInteger = (value: string | undefined, defaultValue: number): number => {
    if (value === undefined) {
        return defaultValue;
    }

    const parsed = Number(value);

    if (!Number.isSafeInteger(parsed) || parsed < 1) {
        throw new Error('OpenTelemetry export interval and timeout must be positive safe integers in milliseconds.');
    }

    return parsed;
};
