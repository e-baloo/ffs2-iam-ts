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

import type { BatchObservableResult, Meter, Observable, ObservableGauge } from '@opentelemetry/api';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import {
    MeterProvider,
    PeriodicExportingMetricReader,
    type PushMetricExporter,
} from '@opentelemetry/sdk-metrics';
import type { AuditWriteMetricsPort } from '../../../application/ports/AuditWriteMetricsPort';
import type { ClockPort } from '../../../application/ports/ClockPort';
import type { OutboxMetricsPort } from '../../../application/ports/OutboxMetricsPort';
import type { OpenTelemetryMetricsConfiguration } from './OpenTelemetryMetricsConfiguration';
import { readOpenTelemetryMetricsConfiguration } from './OpenTelemetryMetricsConfiguration';

/** Owns OTLP metric collection and exports only payload-free operational measurements. */
export class OpenTelemetryMetricsRuntime {
    readonly meter: Meter;
    private readonly meterProvider: MeterProvider;

    constructor(
        configuration: OpenTelemetryMetricsConfiguration = readOpenTelemetryMetricsConfiguration(),
        exporterOverride?: PushMetricExporter
    ) {
        const exporter = exporterOverride ?? createExporter(configuration);
        const readers =
            exporter === undefined
                ? []
                : [
                      new PeriodicExportingMetricReader({
                          exporter,
                          exportIntervalMillis: configuration.exportIntervalMillis,
                          exportTimeoutMillis: configuration.exportTimeoutMillis,
                      }),
                  ];

        this.meterProvider = new MeterProvider({
            resource: resourceFromAttributes({ 'service.name': 'ffs2-iam' }),
            readers,
        });
        this.meter = this.meterProvider.getMeter('ffs2.iam');
    }

    bindOperationalMetrics(
        auditMetrics: AuditWriteMetricsPort,
        outboxMetrics: OutboxMetricsPort,
        clock: ClockPort
    ): OpenTelemetryMetricsBinding {
        return new OpenTelemetryMetricsBinding(this, auditMetrics, outboxMetrics, clock);
    }

    async forceFlush(): Promise<void> {
        await this.meterProvider.forceFlush();
    }

    async shutdown(): Promise<void> {
        await this.meterProvider.shutdown();
    }
}

/** Registers read-only SQLite outbox gauges and owns SDK shutdown for Nest. */
export class OpenTelemetryMetricsBinding {
    constructor(
        private readonly runtime: OpenTelemetryMetricsRuntime,
        auditMetrics: AuditWriteMetricsPort,
        outboxMetrics: OutboxMetricsPort,
        clock: ClockPort
    ) {
        const auditFailures = runtime.meter.createObservableGauge('iam.audit.consecutive_failures', {
            description: 'Current consecutive audited-transaction write failures since process start.',
            unit: '{failure}',
        });
        auditFailures.addCallback(result => result.observe(auditMetrics.snapshot().consecutiveFailures));

        const auditDegraded = runtime.meter.createObservableGauge('iam.audit.degraded', {
            description: 'Whether audited transaction writes are currently degraded.',
            unit: '{state}',
        });
        auditDegraded.addCallback(result => result.observe(auditMetrics.snapshot().degraded ? 1 : 0));

        const createOutboxGauge = (name: string, description: string, unit: string): ObservableGauge =>
            runtime.meter.createObservableGauge(name, { description, unit });
        const pendingEvents = createOutboxGauge(
            'iam.outbox.pending.events',
            'Current pending and leased outbox events.',
            'event'
        );
        const pendingPayloadBytes = createOutboxGauge(
            'iam.outbox.pending.payload_size',
            'Current payload bytes for pending and leased events.',
            'By'
        );
        const oldestPendingAge = createOutboxGauge(
            'iam.outbox.pending.oldest_age',
            'Age of the oldest pending or leased outbox event.',
            'ms'
        );
        const retryAttempts = createOutboxGauge(
            'iam.outbox.retry.attempts',
            'Retry attempts for outbox events retained in SQLite.',
            '{attempt}'
        );
        const quarantinedEvents = createOutboxGauge(
            'iam.outbox.quarantined.events',
            'Current quarantined outbox events.',
            'event'
        );
        const publishedEvents = createOutboxGauge(
            'iam.outbox.published.events',
            'Published outbox events retained in SQLite.',
            'event'
        );
        const averagePublicationLag = createOutboxGauge(
            'iam.outbox.publication.lag.average',
            'Average publication lag for published outbox events.',
            'ms'
        );

        const outboxObservables: Observable[] = [
            pendingEvents,
            pendingPayloadBytes,
            oldestPendingAge,
            retryAttempts,
            quarantinedEvents,
            publishedEvents,
            averagePublicationLag,
        ];
        const observeOutbox = (result: BatchObservableResult): void => {
            try {
                const nowMs = clock.now() * 1_000;
                const snapshot = outboxMetrics.readMetrics(nowMs);
                result.observe(pendingEvents, snapshot.pendingCount);
                result.observe(pendingPayloadBytes, snapshot.pendingPayloadBytes);
                result.observe(oldestPendingAge, snapshot.oldestPendingAgeMs);
                result.observe(retryAttempts, snapshot.retryAttempts);
                result.observe(quarantinedEvents, snapshot.quarantinedCount);
                result.observe(publishedEvents, snapshot.publishedCount);
                result.observe(averagePublicationLag, snapshot.averagePublicationLagMs);
            } catch {
                // A failed telemetry read must not affect IAM request or storage behavior.
            }
        };

        runtime.meter.addBatchObservableCallback(observeOutbox, outboxObservables);
    }

    onApplicationShutdown(): Promise<void> {
        return this.runtime.shutdown();
    }
}

const createExporter = (
    configuration: OpenTelemetryMetricsConfiguration
): PushMetricExporter | undefined => {
    if (configuration.exporter === 'none') {
        return undefined;
    }

    return configuration.metricsEndpoint === undefined
        ? new OTLPMetricExporter()
        : new OTLPMetricExporter({ url: configuration.metricsEndpoint });
};
