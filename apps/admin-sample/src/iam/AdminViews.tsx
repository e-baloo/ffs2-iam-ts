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

import { useCallback, useEffect, useState, type ReactElement, type ReactNode } from 'react';
import { PanelHeading, StatCard, StatusPill } from '../components';
import type {
    AdminClient,
    ApiResult,
    Member,
    Page,
    PageInfo,
    RoleDetail,
    RoleHolder,
    RoleRule,
    RoleSummary,
} from './AdminApi';

/** What a view shows for one IAM read; `missing` is IAM's single answer for an absent or foreign target. */
export type Remote<T> =
    | Readonly<{ phase: 'loading' }>
    | Readonly<{ phase: 'ready'; value: T }>
    | Readonly<{ phase: 'denied' }>
    | Readonly<{ phase: 'missing' }>
    | Readonly<{ phase: 'error' }>;

export const toRemote = <T,>(result: ApiResult<T>): Remote<T> => {
    switch (result.status) {
        case 'ok':
            return { phase: 'ready', value: result.value };
        case 'forbidden':
            return { phase: 'denied' };
        case 'not-found':
            return { phase: 'missing' };
        default:
            return { phase: 'error' };
    }
};

/** Loads on mount and whenever `key` changes; a stale answer is dropped. `reload` re-reads with the same key. */
export const useRemote = <T,>(load: () => Promise<ApiResult<T>>, key: string): readonly [Remote<T>, () => void] => {
    const [remote, setRemote] = useState<Remote<T>>({ phase: 'loading' });
    const [version, setVersion] = useState(0);

    useEffect(() => {
        let current = true;

        setRemote(previous => (previous.phase === 'ready' ? previous : { phase: 'loading' }));
        void load().then(result => {
            if (current) {
                setRemote(toRemote(result));
            }
        });

        return () => {
            current = false;
        };
        // `load` closes over `key`; the key alone decides when a new read is needed.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [key, version]);

    return [remote, useCallback(() => setVersion(value => value + 1), [])];
};

export const RemoteBoundary = <T,>({
    remote,
    children,
}: {
    readonly remote: Remote<T>;
    readonly children: (value: T) => ReactNode;
}): ReactElement => {
    switch (remote.phase) {
        case 'loading':
            return <p className="muted-copy" aria-live="polite">Chargement…</p>;
        case 'denied':
            return <p className="session-message" role="alert">Votre session n’a pas la permission de lire ces données.</p>;
        case 'missing':
            return <p className="session-message" role="alert">Élément introuvable.</p>;
        case 'error':
            return <p className="session-message" role="alert">Le service IAM est indisponible. Réessayez.</p>;
        default:
            return <>{children(remote.value)}</>;
    }
};

export const formatInstant = (ms: number): string => new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

export const Pager = ({
    info,
    busy = false,
    onPage,
    label,
}: {
    readonly info: PageInfo;
    readonly busy?: boolean;
    readonly onPage: (page: number) => void;
    readonly label: string;
}): ReactElement | null =>
    info.totalPages <= 1 ? null : (
        <nav className="selection-pager" aria-label={label}>
            <button className="secondary-button" type="button" disabled={busy || info.page <= 1} onClick={() => onPage(info.page - 1)}>Précédent</button>
            <span>Page {info.page} / {info.totalPages}</span>
            <button className="secondary-button" type="button" disabled={busy || info.page >= info.totalPages} onClick={() => onPage(info.page + 1)}>Suivant</button>
        </nav>
    );

const ACTION_MESSAGES: Record<string, string> = {
    'recent-proof-required': 'Une preuve passkey de moins de 5 minutes est requise : reconnectez-vous puis réessayez.',
    'last-administrator': 'Impossible : ce serait le dernier administrateur actif du customer.',
};

/** The one sentence shown after a refused or failed write. */
export const describeWriteFailure = (result: ApiResult<unknown>): string | undefined => {
    switch (result.status) {
        case 'ok':
            return undefined;
        case 'forbidden':
            return (result.reason !== undefined ? ACTION_MESSAGES[result.reason] : undefined) ?? 'Action refusée : permission manquante.';
        case 'conflict':
            return (result.reason !== undefined ? ACTION_MESSAGES[result.reason] : undefined) ?? 'Action impossible dans l’état actuel.';
        case 'not-found':
            return 'Membre introuvable pour ce customer.';
        default:
            return 'Le service IAM est indisponible. Réessayez.';
    }
};

// ── Members ────────────────────────────────────────────────────────────────

export const MembersTable = ({
    members,
    busy,
    onStatus,
    onLabel,
}: {
    readonly members: readonly Member[];
    readonly busy: boolean;
    readonly onStatus: (member: Member) => void;
    readonly onLabel: (member: Member, label: string | null) => void;
}): ReactElement => (
    <table>
        <thead><tr><th>Membre</th><th>Identifiant</th><th>Statut</th><th>Depuis</th><th>Actions</th></tr></thead>
        <tbody>
            {members.map(member => (
                <MemberRow key={member.userId} member={member} busy={busy} onStatus={onStatus} onLabel={onLabel} />
            ))}
        </tbody>
    </table>
);

const MemberRow = ({
    member,
    busy,
    onStatus,
    onLabel,
}: {
    readonly member: Member;
    readonly busy: boolean;
    readonly onStatus: (member: Member) => void;
    readonly onLabel: (member: Member, label: string | null) => void;
}): ReactElement => {
    const [editing, setEditing] = useState(false);

    return (
        <tr>
            <td>
                {editing ? (
                    <form
                        className="inline-form"
                        onSubmit={event => {
                            event.preventDefault();
                            const value = new FormData(event.currentTarget).get('label');
                            const label = typeof value === 'string' ? value.trim() : '';

                            onLabel(member, label === '' ? null : label);
                            setEditing(false);
                        }}
                    >
                        <label>
                            <span className="visually-hidden">Libellé du membre</span>
                            <input name="label" defaultValue={member.label ?? ''} maxLength={100} autoComplete="off" />
                        </label>
                        <button className="primary-button" type="submit" disabled={busy}>Enregistrer</button>
                        <button className="secondary-button" type="button" onClick={() => setEditing(false)}>Annuler</button>
                    </form>
                ) : (
                    <strong>{member.label ?? 'Sans libellé'}</strong>
                )}
            </td>
            <td className="mono-cell">{member.userId}</td>
            <td><StatusPill status={member.status === 'active' ? 'Actif' : 'Suspendu'} /></td>
            <td className="time-cell">{formatInstant(member.createdAtMs)}</td>
            <td>
                <div className="row-actions">
                    {!editing && <button className="text-button" type="button" disabled={busy} onClick={() => setEditing(true)}>Renommer</button>}
                    <button className="text-button" type="button" disabled={busy} onClick={() => onStatus(member)}>
                        {member.status === 'active' ? 'Suspendre' : 'Réactiver'}
                    </button>
                </div>
            </td>
        </tr>
    );
};

export const MembersView = ({ client }: { readonly client: AdminClient }): ReactElement => {
    const [page, setPage] = useState(1);
    const [draft, setDraft] = useState('');
    const [search, setSearch] = useState('');
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState<string | undefined>(undefined);
    const [remote, reload] = useRemote(
        () => client.listMembers({ page, ...(search === '' ? {} : { search }) }),
        `${page}|${search}`
    );

    const write = async (call: () => Promise<ApiResult<undefined>>): Promise<void> => {
        setBusy(true);
        setNotice(undefined);

        const result = await call();

        setNotice(describeWriteFailure(result));
        setBusy(false);

        if (result.status === 'ok') {
            reload();
        }
    };

    return (
        <section className="panel table-panel">
            <PanelHeading title="Membres du customer" subtitle="Lus depuis IAM pour le customer de la session" />
            <form
                className="inline-form panel-toolbar"
                role="search"
                onSubmit={event => {
                    event.preventDefault();
                    setPage(1);
                    setSearch(draft.trim());
                }}
            >
                <label>
                    <span className="visually-hidden">Rechercher un libellé</span>
                    <input value={draft} onChange={event => setDraft(event.target.value)} placeholder="Rechercher un libellé" maxLength={100} autoComplete="off" />
                </label>
                <button className="secondary-button" type="submit">Rechercher</button>
            </form>
            {notice !== undefined && <p className="session-message" role="alert">{notice}</p>}
            <RemoteBoundary remote={remote}>
                {value => (
                    <>
                        <div className="table-scroll">
                            {value.items.length === 0 ? (
                                <p className="table-note">Aucun membre{search === '' ? '' : ' pour cette recherche'}.</p>
                            ) : (
                                <MembersTable
                                    members={value.items}
                                    busy={busy}
                                    onStatus={member => void write(() => client.setMemberStatus(member.userId, member.status === 'active' ? 'suspended' : 'active'))}
                                    onLabel={(member, label) => void write(() => client.setMemberLabel(member.userId, label))}
                                />
                            )}
                        </div>
                        <Pager info={value.pagination} busy={busy} onPage={setPage} label="Pagination des membres" />
                        <div className="table-note">{value.pagination.totalItems} membre(s). Suspendre ou réactiver demande une preuve passkey de moins de 5 minutes.</div>
                    </>
                )}
            </RemoteBoundary>
        </section>
    );
};

// ── Roles ──────────────────────────────────────────────────────────────────

export const RolesTable = ({
    roles,
    selectedId,
    onSelect,
}: {
    readonly roles: readonly RoleSummary[];
    readonly selectedId: string | undefined;
    readonly onSelect: (roleId: string) => void;
}): ReactElement => (
    <table>
        <thead><tr><th>Rôle</th><th>Autorisations</th><th>Refus</th><th>Détails</th></tr></thead>
        <tbody>
            {roles.map(role => (
                <tr key={role.id}>
                    <td><span className="role-name-mark">◇</span><strong>{role.name}</strong></td>
                    <td>{role.allowCount}</td>
                    <td>{role.denyCount}</td>
                    <td>
                        <button className="text-button" type="button" aria-pressed={selectedId === role.id} onClick={() => onSelect(role.id)}>
                            {selectedId === role.id ? 'Masquer' : 'Voir'}
                        </button>
                    </td>
                </tr>
            ))}
        </tbody>
    </table>
);

export const RolesView = ({ client }: { readonly client: AdminClient }): ReactElement => {
    const [page, setPage] = useState(1);
    const [selected, setSelected] = useState<string | undefined>(undefined);
    const [remote] = useRemote(() => client.listRoles(page), String(page));

    return (
        <>
            <section className="panel table-panel">
                <PanelHeading title="Rôles du customer" subtitle="Rôles définis pour le customer de la session" />
                <RemoteBoundary remote={remote}>
                    {value => (
                        <>
                            <div className="table-scroll">
                                {value.items.length === 0 ? (
                                    <p className="table-note">Aucun rôle défini pour ce customer.</p>
                                ) : (
                                    <RolesTable roles={value.items} selectedId={selected} onSelect={id => setSelected(current => (current === id ? undefined : id))} />
                                )}
                            </div>
                            <Pager info={value.pagination} onPage={setPage} label="Pagination des rôles" />
                            <div className="table-note">{value.pagination.totalItems} rôle(s). Lecture seule : les rôles se gèrent par les routes d’administration.</div>
                        </>
                    )}
                </RemoteBoundary>
            </section>
            {selected !== undefined && <RoleDetailPanel key={selected} client={client} roleId={selected} />}
        </>
    );
};

export const RoleDetailContent = ({
    detail,
    rules,
    holders,
    onRulesPage,
    onHoldersPage,
}: {
    readonly detail: RoleDetail;
    readonly rules: Remote<Page<RoleRule>>;
    readonly holders: Remote<Page<RoleHolder>>;
    readonly onRulesPage: (page: number) => void;
    readonly onHoldersPage: (page: number) => void;
}): ReactElement => (
    <>
        <p className="panel-footnote">
            Portée : {detail.scope.kind === 'customer' ? 'customer entier' : `tenant ${detail.scope.tenantId}`} · créé le {formatInstant(detail.createdAtMs)} · modifié le {formatInstant(detail.updatedAtMs)}
        </p>
        <h3 className="subheading">Règles</h3>
        <RemoteBoundary remote={rules}>
            {value => (
                <>
                    {value.items.length === 0 ? (
                        <p className="table-note">Aucune règle.</p>
                    ) : (
                        <div className="table-scroll">
                            <table>
                                <thead><tr><th>Permission</th><th>Effet</th></tr></thead>
                                <tbody>
                                    {value.items.map(rule => (
                                        <tr key={`${rule.effect}-${rule.permissionId}`}>
                                            <td className="mono-cell">{rule.permissionId}</td>
                                            <td><span className={`result-pill${rule.effect === 'deny' ? ' result-denied' : ''}`}><span />{rule.effect === 'allow' ? 'Autorise' : 'Refuse'}</span></td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                    <Pager info={value.pagination} onPage={onRulesPage} label="Pagination des règles" />
                </>
            )}
        </RemoteBoundary>
        <h3 className="subheading">Titulaires</h3>
        <RemoteBoundary remote={holders}>
            {value => (
                <>
                    {value.items.length === 0 ? (
                        <p className="table-note">Aucun titulaire.</p>
                    ) : (
                        <div className="table-scroll">
                            <table>
                                <thead><tr><th>Titulaire</th><th>Type</th><th>Depuis</th></tr></thead>
                                <tbody>
                                    {value.items.map(holder => (
                                        <tr key={`${holder.principalKind}-${holder.principalId}`}>
                                            <td><strong>{holder.label ?? 'Sans libellé'}</strong><br /><span className="mono-cell">{holder.principalId}</span></td>
                                            <td>{holder.principalKind === 'user' ? 'Utilisateur' : 'Machine'}</td>
                                            <td className="time-cell">{formatInstant(holder.createdAtMs)}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                    <Pager info={value.pagination} onPage={onHoldersPage} label="Pagination des titulaires" />
                </>
            )}
        </RemoteBoundary>
    </>
);

const RoleDetailPanel = ({ client, roleId }: { readonly client: AdminClient; readonly roleId: string }): ReactElement => {
    const [rulesPage, setRulesPage] = useState(1);
    const [holdersPage, setHoldersPage] = useState(1);
    const [detail] = useRemote(() => client.getRole(roleId), roleId);
    const [rules] = useRemote(() => client.listRoleRules(roleId, rulesPage), `${roleId}|${rulesPage}`);
    const [holders] = useRemote(() => client.listRoleHolders(roleId, holdersPage), `${roleId}|${holdersPage}`);

    return (
        <section className="panel table-panel">
            <PanelHeading title="Détail du rôle" subtitle={detail.phase === 'ready' ? detail.value.name : 'Lecture depuis IAM'} />
            <RemoteBoundary remote={detail}>
                {value => <RoleDetailContent detail={value} rules={rules} holders={holders} onRulesPage={setRulesPage} onHoldersPage={setHoldersPage} />}
            </RemoteBoundary>
        </section>
    );
};

// ── Overview and audit ─────────────────────────────────────────────────────

export const RealOverview = ({
    client,
    customerId,
    onNavigate,
}: {
    readonly client: AdminClient;
    readonly customerId: string | undefined;
    readonly onNavigate: (view: 'members' | 'roles') => void;
}): ReactElement => {
    const [members] = useRemote(() => client.listMembers({ page: 1 }), 'members');
    const [roles] = useRemote(() => client.listRoles(1), 'roles');
    const count = <T,>(remote: Remote<Page<T>>): string =>
        remote.phase === 'ready' ? String(remote.value.pagination.totalItems) : remote.phase === 'loading' ? '…' : '—';

    return (
        <>
            <section className="stat-grid" aria-label="Indicateurs du customer">
                <StatCard label="Membres" value={count(members)} detail="membres du customer" icon="♙" tone="blue" />
                <StatCard label="Rôles" value={count(roles)} detail="rôles du customer" icon="◇" tone="green" />
            </section>
            <section className="panel">
                <PanelHeading title="Customer de la session" subtitle={customerId ?? 'Identifiant inconnu'} action="Voir les membres" onAction={() => onNavigate('members')} />
                <p className="panel-footnote">Chaque chiffre vient d’IAM avec votre jeton ; un « — » signale une lecture refusée ou indisponible. <button className="text-button" type="button" onClick={() => onNavigate('roles')}>Voir les rôles →</button></p>
            </section>
        </>
    );
};

export const AuditUnavailable = (): ReactElement => (
    <section className="panel table-panel">
        <PanelHeading title="Journal d’audit" subtitle="Pas encore exposé par IAM" />
        <div className="table-note">IAM écrit son journal d’audit mais n’expose aucune route de lecture : il n’y a donc rien de réel à afficher ici.</div>
    </section>
);
