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

/** Fixed sampling window of the decision and issuance audit (ADR-095). */
export const AUDIT_SAMPLING_WINDOW_MS = 60_000;
/** Upper bound of the keys one process remembers; the oldest key is dropped first when it is reached. */
export const AUDIT_SAMPLING_MAX_KEYS = 4_096;

type SamplerEntry<TLabel> = { startedAtMs: number; suppressed: number; readonly label: TLabel };

/**
 * In-memory, per-process, bounded "first occurrence per window" filter. The first occurrence of a key opens a
 * window and is admitted; every further occurrence inside the window is suppressed and only counted. When a window
 * closes with a non-zero count, `onWindowClosed` receives the label and the count so the suppression is visible in
 * the operational logs. Closing is lazy: it happens on a later `admit` call, or when the capacity bound drops the
 * oldest key. Nothing is persisted, so a restart forgets every window (at worst one extra event per key).
 */
export class AuditEventSampler<TLabel> {
    private readonly entries = new Map<string, SamplerEntry<TLabel>>();

    constructor(
        private readonly onWindowClosed: (label: TLabel, suppressed: number) => void,
        private readonly windowMs: number = AUDIT_SAMPLING_WINDOW_MS,
        private readonly maxKeys: number = AUDIT_SAMPLING_MAX_KEYS
    ) {
        if (!Number.isSafeInteger(windowMs) || windowMs <= 0 || !Number.isSafeInteger(maxKeys) || maxKeys <= 0) {
            throw new RangeError('Audit sampler bounds are invalid.');
        }
    }

    /** Returns `true` when the caller must record the event, `false` when it is a counted repeat. */
    admit(key: string, label: TLabel, nowMs: number): boolean {
        this.closeExpired(nowMs);

        const existing = this.entries.get(key);

        if (existing !== undefined) {
            existing.suppressed += 1;

            return false;
        }

        if (this.entries.size >= this.maxKeys) {
            this.dropOldest();
        }

        this.entries.set(key, { startedAtMs: nowMs, suppressed: 0, label });

        return true;
    }

    /** Forgets a key whose event could not be stored, so the next occurrence is recorded instead of suppressed. */
    release(key: string): void {
        this.entries.delete(key);
    }

    size(): number {
        return this.entries.size;
    }

    // Entries are inserted in time order and never re-ordered, so the expired ones are always a prefix.
    private closeExpired(nowMs: number): void {
        for (const [key, entry] of this.entries) {
            if (nowMs - entry.startedAtMs < this.windowMs && nowMs >= entry.startedAtMs) {
                return;
            }

            this.entries.delete(key);
            this.report(entry);
        }
    }

    private dropOldest(): void {
        const oldest = this.entries.entries().next();

        if (oldest.done !== true) {
            this.entries.delete(oldest.value[0]);
            this.report(oldest.value[1]);
        }
    }

    private report(entry: SamplerEntry<TLabel>): void {
        if (entry.suppressed === 0) {
            return;
        }

        try {
            this.onWindowClosed(entry.label, entry.suppressed);
        } catch {
            // A logging failure must never change a decision or an issuance.
        }
    }
}
