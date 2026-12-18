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

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AdminConsole } from '../App';
import type { AdminClient, Member, RoleDetail } from './AdminApi';
import {
    AuditUnavailable,
    MembersTable,
    Pager,
    RemoteBoundary,
    RoleDetailContent,
    RolesTable,
    describeWriteFailure,
    formatInstant,
    toRemote,
} from './AdminViews';

const MEMBERS: readonly Member[] = [
    { userId: '018f47a2-7b3c-7def-8abc-00000000c001', label: 'Alice <b>Martin</b>', status: 'active', createdAtMs: 1_800_000_000_000 },
    { userId: '018f47a2-7b3c-7def-8abc-00000000c002', label: null, status: 'suspended', createdAtMs: 1_800_000_060_000 },
];
const noop = () => undefined;
const NEVER = new Promise<never>(() => undefined);
const client = new Proxy({} as AdminClient, { get: () => () => NEVER });

describe('real administration views', () => {
    it('renders members with their real status, an escaped label and the matching action', () => {
        const html = renderToStaticMarkup(<MembersTable members={MEMBERS} busy={false} onStatus={noop} onLabel={noop} />);

        expect(html).toContain('Alice &lt;b&gt;Martin&lt;/b&gt;');
        expect(html).not.toContain('<b>Martin</b>');
        expect(html).toContain('Sans libellé');
        expect(html).toContain('018f47a2-7b3c-7def-8abc-00000000c001');
        expect(html).toContain('Actif');
        expect(html).toContain('Suspendu');
        expect(html).toContain('Suspendre');
        expect(html).toContain('Réactiver');
        expect(html).toContain('Renommer');
        expect(html).not.toContain('disabled');
        expect(renderToStaticMarkup(<MembersTable members={MEMBERS} busy onStatus={noop} onLabel={noop} />)).toContain('disabled');
    });

    it('maps a read result to what the view shows, without leaking any detail on a failure', () => {
        expect(toRemote({ status: 'ok', value: 1 })).toEqual({ phase: 'ready', value: 1 });
        expect(toRemote({ status: 'forbidden', reason: 'x' })).toEqual({ phase: 'denied' });
        expect(toRemote({ status: 'not-found' })).toEqual({ phase: 'missing' });
        expect(toRemote({ status: 'error' })).toEqual({ phase: 'error' });
        expect(toRemote({ status: 'unauthenticated' })).toEqual({ phase: 'error' });

        const show = (remote: Parameters<typeof RemoteBoundary<number>>[0]['remote']) =>
            renderToStaticMarkup(<RemoteBoundary remote={remote}>{value => <b>valeur {value}</b>}</RemoteBoundary>);

        expect(show({ phase: 'loading' })).toContain('Chargement…');
        expect(show({ phase: 'ready', value: 7 })).toContain('valeur 7');
        expect(show({ phase: 'denied' })).toContain('n’a pas la permission');
        expect(show({ phase: 'missing' })).toContain('introuvable');
        expect(show({ phase: 'error' })).toContain('indisponible');
    });

    it('explains a refused write in one sentence and says nothing about a success', () => {
        expect(describeWriteFailure({ status: 'ok', value: undefined })).toBeUndefined();
        expect(describeWriteFailure({ status: 'forbidden', reason: 'recent-proof-required' })).toContain('moins de 5 minutes');
        expect(describeWriteFailure({ status: 'forbidden' })).toContain('permission manquante');
        expect(describeWriteFailure({ status: 'conflict', reason: 'last-administrator' })).toContain('dernier administrateur');
        expect(describeWriteFailure({ status: 'conflict', reason: 'unknown-code' })).toContain('état actuel');
        expect(describeWriteFailure({ status: 'not-found' })).toContain('introuvable');
        expect(describeWriteFailure({ status: 'error' })).toContain('indisponible');
        // A reason IAM sends is shown only when this app knows it.
        expect(describeWriteFailure({ status: 'forbidden', reason: '<script>' })).not.toContain('<script>');
    });

    it('pages only when there is more than one page and disables the ends', () => {
        const info = { page: 1, pageSize: 25, totalItems: 60, totalPages: 3 };

        expect(renderToStaticMarkup(<Pager info={{ ...info, totalPages: 1 }} onPage={noop} label="x" />)).toBe('');

        const html = renderToStaticMarkup(<Pager info={info} onPage={noop} label="Pagination des membres" />);

        expect(html).toContain('Page 1 / 3');
        expect(html).toContain('aria-label="Pagination des membres"');
        expect(html.match(/disabled/g)).toHaveLength(1);
    });

    it('renders roles with their rule counts and a toggle', () => {
        const roles = [{ id: '018f47a2-7b3c-7def-8abc-00000000d001', name: 'Administrateur', allowCount: 4, denyCount: 1 }];
        const closed = renderToStaticMarkup(<RolesTable roles={roles} selectedId={undefined} onSelect={noop} />);
        const open = renderToStaticMarkup(<RolesTable roles={roles} selectedId={roles[0]?.id} onSelect={noop} />);

        expect(closed).toContain('Administrateur');
        expect(closed).toContain('Voir');
        expect(open).toContain('Masquer');
    });

    it('renders a role’s scope, rules and holders, naming a machine holder as such', () => {
        const detail: RoleDetail = {
            id: '018f47a2-7b3c-7def-8abc-00000000d001',
            name: 'Support',
            scope: { kind: 'tenant', tenantId: 'paris' },
            allowCount: 1,
            denyCount: 1,
            createdAtMs: 1_800_000_000_000,
            updatedAtMs: 1_800_000_060_000,
        };
        const html = renderToStaticMarkup(
            <RoleDetailContent
                detail={detail}
                rules={{
                    phase: 'ready',
                    value: {
                        items: [
                            { permissionId: 'bc-iam:users:read', effect: 'allow' },
                            { permissionId: 'bc-iam:users:delete', effect: 'deny' },
                        ],
                        pagination: { page: 1, pageSize: 25, totalItems: 2, totalPages: 1 },
                    },
                }}
                holders={{
                    phase: 'ready',
                    value: {
                        items: [{ principalKind: 'machine-principal', principalId: 'svc-1', label: null, createdAtMs: 1_800_000_000_000 }],
                        pagination: { page: 1, pageSize: 25, totalItems: 1, totalPages: 1 },
                    },
                }}
                onRulesPage={noop}
                onHoldersPage={noop}
            />
        );

        expect(html).toContain('tenant paris');
        expect(html).toContain('bc-iam:users:read');
        expect(html).toContain('Autorise');
        expect(html).toContain('Refuse');
        expect(html).toContain('Machine');
        expect(html).toContain('svc-1');
        expect(
            renderToStaticMarkup(
                <RoleDetailContent
                    detail={detail}
                    rules={{ phase: 'denied' }}
                    holders={{ phase: 'ready', value: { items: [], pagination: { page: 1, pageSize: 25, totalItems: 0, totalPages: 0 } } }}
                    onRulesPage={noop}
                    onHoldersPage={noop}
                />
            )
        ).toContain('Aucun titulaire.');
    });

    it('formats instants as stable UTC and says the audit log has no read route', () => {
        expect(formatInstant(0)).toBe('1970-01-01 00:00 UTC');
        expect(renderToStaticMarkup(<AuditUnavailable />)).toContain('n’expose aucune route de lecture');
    });

    it('labels a real console honestly: IAM data, the session customer, no sample administrator, no fake audit', () => {
        const render = (activeView: Parameters<typeof AdminConsole>[0]['activeView']) =>
            renderToStaticMarkup(
                <AdminConsole
                    activeView={activeView}
                    onNavigate={noop}
                    onSignOut={noop}
                    realSession={{ customerId: '1000000001', busy: false, onSwitchCustomer: noop, admin: client }}
                />
            );
        const overview = render('overview');
        const audit = render('audit');

        expect(overview).toContain('Les membres et les rôles sont lus depuis IAM');
        expect(overview).toContain('Données IAM');
        expect(overview).toContain('Customer 1000000001');
        expect(overview).toContain('Membres');
        expect(overview).not.toContain('Marie Durand');
        expect(overview).not.toContain('Données fictives');
        expect(overview).not.toContain('Customer Alpha');
        expect(overview).not.toContain('Utilisateurs');
        expect(render('members')).toContain('Membres du customer');
        expect(render('roles')).toContain('Rôles du customer');
        expect(audit).toContain('Pas encore exposé par IAM');
        expect(audit).not.toContain('Connexion administrateur');
    });
});
