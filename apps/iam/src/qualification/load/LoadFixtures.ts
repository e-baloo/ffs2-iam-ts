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

import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { IAM_SQLITE_MIGRATIONS } from '../../adapters/outbound/sqlite/SqliteMigrations';
import { SqliteMigrationRunner } from '../../adapters/outbound/sqlite/SqliteMigrationRunner';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { summarize, type LoadResult } from './LoadMeasurement';

// The path of the driver is resolved here so that a plain child process loads the very same build.
const DRIVER_PATH = createRequire(import.meta.url).resolve('better-sqlite3');

/**
 * Where the disposable databases live. `IAM_LOAD_DIRECTORY` should name a directory on the disk whose durability you
 * want to qualify: the app opens SQLite with `synchronous = FULL`, so a RAM-backed `/tmp` hides every fsync.
 */
export const loadDirectory = (): string => process.env.IAM_LOAD_DIRECTORY ?? tmpdir();

export const describeStorage = (): string => {
    const directory = loadDirectory();

    try {
        const type = execFileSync('stat', ['-f', '-c', '%T', directory], { encoding: 'utf8' }).trim();

        return `${directory} (${type})`;
    } catch {
        return `${directory} (filesystem unknown)`;
    }
};

export type LoadDatabase = Readonly<{
    filename: string;
    /** The application runtime on the migrated database, exactly as the app builds it. */
    runtime: SqliteApplicationRuntime;
    /** A second connection for seeding and verification with raw SQL, outside the application layer. */
    raw: SqliteUnitOfWorkAdapter<undefined>;
}>;

/** A migrated, disposable database: removed afterwards, never a durable one. */
export const withLoadDatabase = async <T>(run: (database: LoadDatabase) => T | Promise<T>): Promise<T> => {
    const directory = mkdtempSync(join(loadDirectory(), 'ffs2-iam-load-'));
    const filename = join(directory, 'iam.sqlite');
    const raw = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    new SqliteMigrationRunner(raw.connectionForInfrastructure, IAM_SQLITE_MIGRATIONS).migrate();

    const runtime = new SqliteApplicationRuntime(filename, undefined, { log: () => undefined });

    try {
        return await run({ filename, runtime, raw });
    } finally {
        runtime.onApplicationShutdown();
        raw.close();
        rmSync(directory, { recursive: true, force: true });
    }
};

export const count = (database: LoadDatabase, table: string, where = '1 = 1'): number =>
    (database.raw.connectionForInfrastructure.prepare(`SELECT count(*) AS n FROM ${table} WHERE ${where}`).get() as { n: number }).n;

/** Runs `seed` inside one raw transaction: seeding is not what is being measured. */
export const seed = (database: LoadDatabase, run: (connection: SqliteUnitOfWorkAdapter<undefined>['connectionForInfrastructure']) => void): void => {
    const connection = database.raw.connectionForInfrastructure;

    connection.transaction(() => run(connection))();
};

const WRITER_SCRIPT = `
    const Database = require(process.argv[1]);
    const [filename, prefix, countArgument, baseTimeArgument, pauseArgument] = process.argv.slice(2);
    const target = Number(countArgument);
    const pauseMs = Number(pauseArgument);
    const baseTime = Number(baseTimeArgument);
    const db = new Database(filename);
    db.pragma('journal_mode = WAL');
    db.pragma('synchronous = FULL');
    db.pragma('busy_timeout = 5000');
    const insertAudit = db.prepare("INSERT INTO audit_events (event_id, schema_version, occurred_at_ms, action, reason_code, origin) VALUES (?, 1, ?, 'session.customer.created', 'completed', 'internal')");
    const insertOutbox = db.prepare("INSERT INTO outbox_events (event_id, schema_version, payload_json, next_attempt_at_ms, created_at_ms) VALUES (?, 1, '{}', ?, ?)");
    const write = db.transaction(id => { insertAudit.run(id, baseTime); insertOutbox.run(id, baseTime, baseTime); });
    const latencies = [];
    let stopped = false;
    let busy = 0;
    let other = 0;
    process.stdin.on('data', () => undefined);
    process.stdin.on('end', () => { stopped = true; });
    process.stdout.write('ready\\n');
    (async () => {
        const startedAt = process.hrtime.bigint();
        for (let index = 0; (target === 0 ? !stopped : index < target); index += 1) {
            const operationStartedAt = process.hrtime.bigint();
            try {
                write.immediate(prefix + '-' + index);
                latencies.push(Number(process.hrtime.bigint() - operationStartedAt) / 1e6);
            } catch (error) {
                if (error && (error.code === 'SQLITE_BUSY' || error.code === 'SQLITE_BUSY_SNAPSHOT')) { busy += 1; } else { other += 1; }
            }
            await new Promise(resolve => (pauseMs > 0 ? setTimeout(resolve, pauseMs) : index % 10 === 0 ? setImmediate(resolve) : resolve()));
        }
        const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
        process.stdout.write(JSON.stringify({ latencies, busy, other, elapsedMs }) + '\\n');
        db.close();
    })();
`;

export type WriterOutcome = Readonly<{ latencies: readonly number[]; busy: number; other: number; elapsedMs: number }>;

export type RunningWriter = Readonly<{
    /** Asks a writer started with `count = 0` to stop, and returns what it measured. */
    stop: () => Promise<WriterOutcome>;
    finished: Promise<WriterOutcome>;
}>;

/**
 * A separate OS process that commits audit + outbox rows with raw SQL under the app's pragmas (WAL, FULL, 5 s busy
 * timeout), `count` of them or, with `count = 0`, until stopped, optionally pausing `pauseMs` between commits (a steady
 * load instead of a saturating one). It stands for another worker process: the app's
 * own layer cannot run in a plain child, but the writer lock and the fsync it contends for are the same.
 */
export const startRawWriter = async (
    filename: string,
    prefix: string,
    count: number,
    baseTimeMs: number,
    pauseMs = 0
): Promise<RunningWriter> => {
    const child = spawn(process.execPath, ['-e', WRITER_SCRIPT, DRIVER_PATH, filename, prefix, String(count), String(baseTimeMs), String(pauseMs)], {
        stdio: ['pipe', 'pipe', 'inherit'],
    });
    let buffer = '';
    const finished = new Promise<WriterOutcome>((resolve, reject) => {
        child.stdout.on('data', chunk => {
            buffer += String(chunk);

            const line = buffer.split('\n').find(candidate => candidate.startsWith('{'));

            if (line !== undefined) {
                resolve(JSON.parse(line) as WriterOutcome);
            }
        });
        child.once('error', reject);
        child.once('exit', code => reject(new Error(`Raw writer exited early (${code}).`)));
    });

    finished.catch(() => undefined);
    await new Promise<void>((resolve, reject) => {
        child.stdout.once('data', () => resolve());
        child.once('error', reject);
    });

    return { stop: () => (child.stdin.end(), finished), finished };
};

/** Runs several raw writers at once and summarizes their commits as one series. */
export const runRawWriters = async (
    filename: string,
    round: number,
    writers: number,
    perWriter: number,
    baseTimeMs: number
): Promise<LoadResult> => {
    const startedAt = performance.now();
    const running = await Promise.all(Array.from({ length: writers }, (_, index) => startRawWriter(filename, `r${round}w${index}`, perWriter, baseTimeMs)));
    const outcomes = await Promise.all(running.map(writer => writer.finished));
    const elapsedMs = performance.now() - startedAt;
    const busy = outcomes.reduce((total, outcome) => total + outcome.busy, 0);
    const other = outcomes.reduce((total, outcome) => total + outcome.other, 0);

    return summarize(
        `raw audit+outbox commits, ${writers} writer process${writers === 1 ? '' : 'es'}`,
        outcomes.flatMap(outcome => outcome.latencies),
        elapsedMs,
        `busy failures: ${busy}, other failures: ${other}`
    );
};
