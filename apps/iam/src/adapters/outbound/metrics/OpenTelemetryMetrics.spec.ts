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

import { describe, expect, it, vi } from 'vitest';
import { AggregationTemporality, DataPointType, InMemoryMetricExporter } from '@opentelemetry/sdk-metrics';
import type { AuditWriteMetricsPort } from '../../../application/ports/AuditWriteMetricsPort';
import type { ClockPort } from '../../../application/ports/ClockPort';
import type { OutboxDeliveryMetricsSnapshot, OutboxMetricsPort } from '../../../application/ports/OutboxMetricsPort';
import type { UnixTimestampSeconds } from '../../../domain/durations';
import { OpenTelemetryAuditWriteMetricsAdapter } from './OpenTelemetryAuditWriteMetricsAdapter';
import { readOpenTelemetryMetricsConfiguration } from './OpenTelemetryMetricsConfiguration';
import { OpenTelemetryMetricsRuntime } from './OpenTelemetryMetricsRuntime';

describe('OpenTelemetry metrics configuration', () => {
    it('keeps exporting disabled by default and uses the standard periodic defaults', () => {
        expect(readOpenTelemetryMetricsConfiguration({})).toEqual({
            exporter: 'none',
            exportIntervalMillis: 60_000,
            exportTimeoutMillis: 30_000,
        });
    });

    it('enables OTLP when an endpoint is configured and permits an explicit opt-out', () => {
        expect(
            readOpenTelemetryMetricsConfiguration({
                OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: 'https://collector.example/v1/metrics',
            })
        ).toEqual({
            exporter: 'otlp',
            metricsEndpoint: 'https://collector.example/v1/metrics',
            exportIntervalMillis: 60_000,
            exportTimeoutMillis: 30_000,
        });
        expect(
            readOpenTelemetryMetricsConfiguration({
                OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318',
                OTEL_METRIC_EXPORT_INTERVAL: '5000',
                OTEL_METRIC_EXPORT_TIMEOUT: '2000',
            })
        ).toEqual({
            exporter: 'otlp',
            exportIntervalMillis: 5_000,
            exportTimeoutMillis: 2_000,
        });

        expect(
            readOpenTelemetryMetricsConfiguration({
                OTEL_METRICS_EXPORTER: 'none',
                OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318',
            }).exporter
        ).toBe('none');
    });

    it('rejects invalid endpoints, unsupported exporters, and invalid timing values', () => {
        expect(() =>
            readOpenTelemetryMetricsConfiguration({
                OTEL_METRICS_EXPORTER: 'otlp',
            })
        ).toThrow('requires an OTLP metrics or generic endpoint');

        expect(() =>
            readOpenTelemetryMetricsConfiguration({
                OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: 'ftp://collector/v1/metrics',
            })
        ).toThrow('must use HTTP or HTTPS');

        expect(() =>
            readOpenTelemetryMetricsConfiguration({
                OTEL_METRICS_EXPORTER: 'prometheus',
            })
        ).toThrow('must be either "none" or "otlp"');

        expect(() =>
            readOpenTelemetryMetricsConfiguration({
                OTEL_EXPORTER_OTLP_PROTOCOL: 'grpc',
            })
        ).toThrow('supports only the OTLP HTTP/protobuf');

        expect(() =>
            readOpenTelemetryMetricsConfiguration({
                OTEL_METRIC_EXPORT_INTERVAL: '0',
            })
        ).toThrow('must be positive safe integers');
    });
});

describe('OpenTelemetryMetricsRuntime', () => {
    it('exports payload-free audit and outbox measurements through the SDK', async () => {
        const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
        const runtime = new OpenTelemetryMetricsRuntime(
            {
                exporter: 'none',
                exportIntervalMillis: 60_000,
                exportTimeoutMillis: 30_000,
            },
            exporter
        );
        const auditMetrics = new OpenTelemetryAuditWriteMetricsAdapter(runtime.meter);
        const outboxSnapshot: OutboxDeliveryMetricsSnapshot = {
            pendingCount: 2,
            pendingPayloadBytes: 512,
            oldestPendingAgeMs: 1_500,
            retryAttempts: 4,
            quarantinedCount: 1,
            publishedCount: 9,
            averagePublicationLagMs: 250,
        };
        const outboxMetrics: OutboxMetricsPort = {
            readMetrics: vi.fn(() => outboxSnapshot),
        };
        const clock: ClockPort = { now: () => 100 as UnixTimestampSeconds };
        const binding = runtime.bindOperationalMetrics(auditMetrics, outboxMetrics, clock);

        try {
            auditMetrics.recordWrite(5, true);
            auditMetrics.recordWrite(8, false);
            await runtime.forceFlush();

            const metrics = exporter
                .getMetrics()
                .flatMap(resourceMetrics => resourceMetrics.scopeMetrics)
                .flatMap(scopeMetrics => scopeMetrics.metrics);
            const metricByName = new Map(metrics.map(metric => [metric.descriptor.name, metric]));
            const writeCount = metricByName.get('iam.audit.transaction.count');
            const pendingEvents = metricByName.get('iam.outbox.pending.events');
            const consecutiveFailures = metricByName.get('iam.audit.consecutive_failures');

            expect(writeCount?.dataPointType).toBe(DataPointType.SUM);
            expect(
                writeCount?.dataPoints.map(point => ({ attributes: point.attributes, value: point.value }))
            ).toEqual([
                { attributes: { outcome: 'success' }, value: 1 },
                { attributes: { outcome: 'failure' }, value: 1 },
            ]);
            expect(pendingEvents?.dataPointType).toBe(DataPointType.GAUGE);
            expect(pendingEvents?.dataPoints.map(point => point.value)).toEqual([2]);
            expect(consecutiveFailures?.dataPoints.map(point => point.value)).toEqual([1]);
            expect(outboxMetrics.readMetrics).toHaveBeenCalledOnce();
            expect(outboxMetrics.readMetrics).toHaveBeenCalledWith(100_000);

            const allAttributes = metrics.flatMap(metric => metric.dataPoints.flatMap(point => Object.keys(point.attributes)));
            expect(allAttributes).not.toContain('event_id');
            expect(allAttributes).not.toContain('payload');
            expect(allAttributes).not.toContain('customer_id');
        } finally {
            await binding.onApplicationShutdown();
        }
    });

    it('keeps local audit-write snapshots available without an exporter', async () => {
        const runtime = new OpenTelemetryMetricsRuntime({
            exporter: 'none',
            exportIntervalMillis: 60_000,
            exportTimeoutMillis: 30_000,
        });
        const auditMetrics: AuditWriteMetricsPort = new OpenTelemetryAuditWriteMetricsAdapter(runtime.meter);

        try {
            auditMetrics.recordWrite(2, false);

            expect(auditMetrics.snapshot()).toMatchObject({
                writesFailed: 1,
                consecutiveFailures: 1,
                degraded: true,
            });
        } finally {
            await runtime.shutdown();
        }
    });
});
