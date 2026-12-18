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

import { Fragment, useEffect, useState, type ReactElement } from 'react';
import type { RealSessionController, RealSessionMessage, RealSessionState } from './iam/RealSessionController';
import { useRealSession } from './iam/useRealSession';
import type { SelectionPage } from './iam/IamApi';
import { PanelHeading, StatCard, StatusPill } from './components';
import type { AdminClient } from './iam/AdminApi';
import { AuditUnavailable, MembersView, RealOverview, RolesView } from './iam/AdminViews';
import {
    SAMPLE_ACCESS,
    SAMPLE_ADMIN,
    SAMPLE_AUDIT,
    SAMPLE_CUSTOMERS,
    SAMPLE_ROLES,
    SAMPLE_USERS,
    type AdminView,
    type SampleAccess,
    type SampleAuditEntry,
    type SampleRole,
    type SampleUser,
} from './sampleData';

const NAVIGATION: ReadonlyArray<{ readonly id: AdminView; readonly label: string; readonly icon: string }> = [
    { id: 'overview', label: 'Vue d’ensemble', icon: '⌂' },
    { id: 'users', label: 'Utilisateurs', icon: '♙' },
    { id: 'access', label: 'Accès clients', icon: '▦' },
    { id: 'roles', label: 'Rôles & permissions', icon: '◇' },
    { id: 'audit', label: 'Journal d’audit', icon: '≋' },
];

const REAL_NAVIGATION: ReadonlyArray<{ readonly id: AdminView; readonly label: string; readonly icon: string }> = [
    { id: 'overview', label: 'Vue d’ensemble', icon: '⌂' },
    { id: 'members', label: 'Membres', icon: '♙' },
    { id: 'roles', label: 'Rôles & permissions', icon: '◇' },
    { id: 'audit', label: 'Journal d’audit', icon: '≋' },
];

const VIEW_TITLES: Record<AdminView, { readonly title: string; readonly description: string }> = {
    overview: { title: 'Vue d’ensemble', description: 'Un aperçu des identités et des accès IAM.' },
    users: { title: 'Utilisateurs', description: 'Identités provisionnées dans l’échantillon IAM.' },
    members: { title: 'Membres', description: 'Les membres du customer de votre session, lus depuis IAM.' },
    access: { title: 'Accès clients', description: 'Appartenances et rôles par customer.' },
    roles: { title: 'Rôles & permissions', description: 'Rôles d’administration et périmètres associés.' },
    audit: { title: 'Journal d’audit', description: 'Exemples d’événements IAM — données fictives.' },
};

const MESSAGES: Record<RealSessionMessage, string> = {
    'selection-expired': 'La sélection a expiré. Reconnectez-vous.',
    'session-expired': 'Votre session IAM a pris fin. Reconnectez-vous.',
    'customer-refused': 'Ce customer n’est pas disponible pour votre compte.',
    'switch-refused': 'Changement de customer refusé.',
    'switch-unchanged': 'Vous utilisez déjà ce customer.',
    'invalid-customer': 'Identifiant de customer invalide (10 chiffres).',
    unavailable: 'Le service IAM est indisponible. Réessayez.',
};

type AdminSampleAppProps = {
    /** Present only when the page can reach IAM on its own origin; absent, the app is the simulated demo alone. */
    readonly session?: RealSessionController;
    /** IAM administrator reads and writes for the signed-in customer; without it a real session still shows the synthetic views. */
    readonly admin?: AdminClient;
};

export const AdminSampleApp = ({ session, admin }: AdminSampleAppProps = {}): ReactElement => {
    const [isDemoSession, setIsDemoSession] = useState(false);
    const [activeView, setActiveView] = useState<AdminView>('overview');
    const real = useRealSession(session);

    useEffect(() => {
        void session?.start();
    }, [session]);

    // Leaving the signed-in state (logout, expiry, another tab) resets the view; doing it at the click would mount the
    // overview and fire reads with the very token that logout is revoking.
    const signedIn = session !== undefined && real.phase === 'signed-in';

    useEffect(() => {
        if (session !== undefined && !signedIn) {
            setActiveView('overview');
        }
    }, [session, signedIn]);

    if (session !== undefined && real.phase === 'restoring') {
        return <StatusScreen text="Restauration de la session IAM…" />;
    }

    if (session !== undefined && real.phase === 'selecting') {
        return <SelectionScreen state={real} controller={session} />;
    }

    if (session !== undefined && real.phase === 'signed-in') {
        return (
            <AdminConsole
                activeView={activeView}
                onNavigate={setActiveView}
                onSignOut={() => void session.signOut()}
                realSession={{
                    ...(real.customerId === undefined ? {} : { customerId: real.customerId }),
                    busy: real.busy,
                    ...(real.message === undefined ? {} : { message: real.message }),
                    onSwitchCustomer: customerId => void session.switchCustomer(customerId),
                    ...(admin === undefined ? {} : { admin }),
                }}
            />
        );
    }

    if (!isDemoSession) {
        return (
            <LoginScreen
                onEnterDemo={() => setIsDemoSession(true)}
                {...(session === undefined ? {} : { onSignInWithIam: () => session.beginLogin() })}
                {...(real.phase === 'idle' && real.message !== undefined ? { message: MESSAGES[real.message] } : {})}
            />
        );
    }

    return (
        <AdminConsole
            activeView={activeView}
            onNavigate={setActiveView}
            onSignOut={() => {
                setActiveView('overview');
                setIsDemoSession(false);
            }}
        />
    );
};

type LoginScreenProps = {
    readonly onEnterDemo: () => void;
    /** Offered only when a real IAM is reachable on this origin. */
    readonly onSignInWithIam?: () => void;
    readonly message?: string;
};

export const LoginScreen = ({ onEnterDemo, onSignInWithIam, message }: LoginScreenProps): ReactElement => (
    <main className="login-page">
        <div className="login-orbit login-orbit-one" />
        <div className="login-orbit login-orbit-two" />
        <section className="login-card" aria-labelledby="login-title">
            <Brand />
            <div className="login-copy">
                <p className="eyebrow">ESPACE D’ADMINISTRATION</p>
                <h1 id="login-title">Le contrôle des accès,<br />en toute clarté.</h1>
                <p className="muted-copy">Consultez les identités, les appartenances et les rôles IAM.</p>
            </div>

            <div className="demo-notice" role="note">
                <span className="notice-icon" aria-hidden="true">i</span>
                <p>
                    <strong>Échantillon uniquement</strong>
                    <span>La connexion ci-dessous est simulée. Elle ne contacte ni Logto ni le service IAM.</span>
                </p>
            </div>

            <button className="primary-button login-button" type="button" onClick={onEnterDemo}>
                Ouvrir la console d’échantillon
                <span aria-hidden="true">→</span>
            </button>
            <p className="login-footnote">Aucune identité ni aucun jeton réel n’est utilisé.</p>
            {message !== undefined && <p className="session-message" role="alert">{message}</p>}
            {onSignInWithIam !== undefined && (
                <>
                    <div className="login-divider"><span>ou</span></div>
                    <button className="secondary-button login-button" type="button" onClick={onSignInWithIam}>
                        Se connecter via IAM
                        <span aria-hidden="true">→</span>
                    </button>
                    <p className="login-footnote">Connexion réelle (passkey) : nécessite un service IAM sur cette origine. Les données affichées restent fictives.</p>
                </>
            )}
        </section>
        <p className="login-caption">FFS2 IAM <span>·</span> Sample React</p>
    </main>
);

type RealSessionInfo = {
    readonly customerId?: string;
    readonly busy: boolean;
    readonly message?: RealSessionMessage;
    readonly onSwitchCustomer: (customerId: string) => void;
    /** Present when the views read IAM; absent, the synthetic views stay. */
    readonly admin?: AdminClient;
};

type AdminConsoleProps = {
    readonly activeView: AdminView;
    readonly onNavigate: (view: AdminView) => void;
    readonly onSignOut: () => void;
    /** Set for a real IAM session; absent for the simulated demo. */
    readonly realSession?: RealSessionInfo;
};

export const AdminConsole = ({ activeView, onNavigate, onSignOut, realSession }: AdminConsoleProps): ReactElement => {
    const page = VIEW_TITLES[activeView];
    const admin = realSession?.admin;
    const navigation = admin === undefined ? NAVIGATION : REAL_NAVIGATION;

    return (
        <div className="console-layout">
            <aside className="sidebar">
                <Brand />
                <div className="sidebar-divider" />
                <p className="nav-caption">ADMINISTRATION</p>
                <nav aria-label="Navigation principale">
                    {navigation.map((item) => (
                        <button
                            className={`nav-item${activeView === item.id ? ' nav-item-active' : ''}`}
                            key={item.id}
                            type="button"
                            aria-current={activeView === item.id ? 'page' : undefined}
                            onClick={() => onNavigate(item.id)}
                        >
                            <span className="nav-icon" aria-hidden="true">{item.icon}</span>
                            {item.label}
                        </button>
                    ))}
                </nav>
                <div className="sidebar-bottom">
                    <div className="environment-pill"><span /> {admin === undefined ? 'Mode échantillon' : 'Session IAM'}</div>
                    <span className="sidebar-version">Prototype local · v0.1</span>
                </div>
            </aside>

            <div className="console-main">
                <header className="topbar">
                    <div className="breadcrumb"><span>IAM</span><span className="breadcrumb-separator">/</span>{page.title}</div>
                    <div className="topbar-actions">
                        <span className="sample-badge"><span /> {admin === undefined ? 'Données fictives' : 'Données IAM'}</span>
                        <button className="profile-button" type="button" onClick={onSignOut} aria-label={realSession === undefined ? 'Quitter l’échantillon' : 'Se déconnecter d’IAM'}>
                            {admin === undefined ? (
                                <>
                                    <span className="avatar">MD</span>
                                    <span className="profile-name">{SAMPLE_ADMIN.name}<small>{SAMPLE_ADMIN.role}</small></span>
                                </>
                            ) : (
                                <>
                                    <span className="avatar">IA</span>
                                    <span className="profile-name">Session IAM<small>Customer {realSession?.customerId ?? 'inconnu'}</small></span>
                                </>
                            )}
                            <span className="profile-chevron" aria-hidden="true">⌄</span>
                        </button>
                    </div>
                </header>

                <div className="sample-banner" role="status">
                    <span className="sample-banner-icon" aria-hidden="true">!</span>
                    {realSession === undefined ? (
                        <p><strong>Session d’échantillon simulée.</strong> Aucun appel n’est envoyé à Logto ou à IAM; toutes les données affichées sont fictives.</p>
                    ) : admin !== undefined ? (
                        <p><strong>Session IAM réelle.</strong> Les membres et les rôles sont lus depuis IAM avec votre jeton, pour le customer de la session. Le journal d’audit n’a pas encore de route de lecture.</p>
                    ) : (
                        <p><strong>Session IAM réelle.</strong> Seule l’authentification est réelle : IAM n’expose pas encore de routes de lecture d’administration, donc les données affichées restent fictives.</p>
                    )}
                </div>
                {realSession !== undefined && <RealSessionBar session={realSession} />}

                <main className="page-content">
                    <div className="page-heading">
                        <div>
                            <p className="eyebrow">CONSOLE IAM</p>
                            <h1>{page.title}</h1>
                            <p className="page-description">{page.description}</p>
                        </div>
                        {admin === undefined && <div className="heading-meta"><span className="status-dot" /> Environnement de démonstration</div>}
                    </div>
                    {admin === undefined ? (
                        <>
                            {activeView === 'overview' && <OverviewView onNavigate={onNavigate} />}
                            {activeView === 'users' && <UsersView />}
                            {activeView === 'access' && <AccessView />}
                            {activeView === 'roles' && <SampleRolesView />}
                            {activeView === 'audit' && <AuditView />}
                        </>
                    ) : (
                        // A new customer means a new token and new data: remount so nothing of the old customer stays on screen.
                        <Fragment key={realSession?.customerId ?? 'unknown'}>
                            {activeView === 'overview' && (
                                <RealOverview client={admin} customerId={realSession?.customerId} onNavigate={onNavigate} />
                            )}
                            {activeView === 'members' && <MembersView client={admin} />}
                            {activeView === 'roles' && <RolesView client={admin} />}
                            {activeView === 'audit' && <AuditUnavailable />}
                        </Fragment>
                    )}
                    <footer className="content-footer">FFS2 IAM Sample <span>·</span> {admin === undefined ? 'Interface de démonstration uniquement' : 'Console de démonstration branchée sur IAM'}</footer>
                </main>
            </div>
        </div>
    );
};

const RealSessionBar = ({ session }: { readonly session: RealSessionInfo }): ReactElement => (
    <section className="session-bar" aria-label="Session IAM">
        <span className="session-customer">
            Customer actuel <strong>{session.customerId ?? 'inconnu'}</strong>
        </span>
        <form
            className="session-switch"
            onSubmit={event => {
                event.preventDefault();
                const value = new FormData(event.currentTarget).get('customerId');

                session.onSwitchCustomer(typeof value === 'string' ? value.trim() : '');
            }}
        >
            <label>
                <span className="visually-hidden">Identifiant du customer cible</span>
                <input name="customerId" inputMode="numeric" autoComplete="off" placeholder="1000000002" maxLength={10} />
            </label>
            <button className="secondary-button" type="submit" disabled={session.busy}>Changer de customer</button>
        </form>
        {session.message !== undefined && <span className="session-message" role="status">{MESSAGES[session.message]}</span>}
    </section>
);

const StatusScreen = ({ text }: { readonly text: string }): ReactElement => (
    <main className="login-page">
        <section className="login-card" aria-live="polite">
            <Brand />
            <p className="muted-copy">{text}</p>
        </section>
    </main>
);

type SelectionState = Extract<RealSessionState, { phase: 'selecting' }>;

/** Pending customer selection after a real IAM login; choosing confirms it, leaving cancels it. */
export const SelectionScreen = ({
    state,
    controller,
}: {
    readonly state: SelectionState;
    readonly controller: Pick<RealSessionController, 'confirm' | 'cancel' | 'loadSelection'>;
}): ReactElement => {
    const page: SelectionPage | undefined = state.page;

    return (
        <main className="login-page">
            <section className="login-card" aria-labelledby="selection-title">
                <Brand />
                <div className="login-copy">
                    <p className="eyebrow">CONNEXION IAM</p>
                    <h1 id="selection-title">Choisissez un customer</h1>
                    <p className="muted-copy">Votre compte donne accès à plusieurs customers. Le choix crée une session limitée à celui-ci.</p>
                </div>
                {state.message !== undefined && <p className="session-message" role="alert">{MESSAGES[state.message]}</p>}
                {page === undefined ? (
                    <p className="muted-copy" aria-live="polite">Chargement…</p>
                ) : (
                    <ul className="selection-list">
                        {page.items.map(option => (
                            <li key={option.id}>
                                <span><strong>{option.label}</strong><small>{option.id}</small></span>
                                <button className="primary-button" type="button" disabled={state.busy} onClick={() => void controller.confirm(option.id)}>Choisir</button>
                            </li>
                        ))}
                    </ul>
                )}
                {page !== undefined && page.pagination.totalPages > 1 && (
                    <nav className="selection-pager" aria-label="Pagination des customers">
                        <button className="secondary-button" type="button" disabled={state.busy || page.pagination.page <= 1} onClick={() => void controller.loadSelection(page.pagination.page - 1)}>Précédent</button>
                        <span>Page {page.pagination.page} / {page.pagination.totalPages}</span>
                        <button className="secondary-button" type="button" disabled={state.busy || page.pagination.page >= page.pagination.totalPages} onClick={() => void controller.loadSelection(page.pagination.page + 1)}>Suivant</button>
                    </nav>
                )}
                <button className="secondary-button login-button" type="button" disabled={state.busy} onClick={() => void controller.cancel()}>Annuler la connexion</button>
            </section>
        </main>
    );
};

const OverviewView = ({ onNavigate }: { readonly onNavigate: (view: AdminView) => void }): ReactElement => (
    <>
        <section className="stat-grid" aria-label="Indicateurs de démonstration">
            <StatCard label="Utilisateurs" value="04" detail="identités fictives affichées" icon="♙" tone="blue" />
            <StatCard label="Customers" value="02" detail="connexions configurées" icon="▦" tone="violet" />
            <StatCard label="Rôles" value="04" detail="périmètres définis" icon="◇" tone="green" />
            <StatCard label="Événements" value="03" detail="entrées fictives affichées" icon="≋" tone="amber" />
        </section>

        <section className="overview-grid">
            <div className="panel customer-panel">
                <PanelHeading title="Customers" subtitle="Références fictives de l’environnement" action="Voir les accès" onAction={() => onNavigate('access')} />
                <div className="customer-list">
                    {SAMPLE_CUSTOMERS.map((customer, index) => (
                        <div className="customer-row" key={customer.id}>
                            <span className={`customer-mark customer-mark-${index + 1}`}>{index === 0 ? 'A' : 'B'}</span>
                            <div className="customer-info"><strong>{customer.name}</strong><span>{customer.id}</span></div>
                            <span className="customer-users">{customer.users} utilisateurs</span>
                            <span className="table-status status-active">{customer.status}</span>
                        </div>
                    ))}
                </div>
            </div>
            <div className="panel assurance-panel">
                <PanelHeading title="Politique d’accès" subtitle="Résumé de démonstration" />
                <div className="assurance-indicator"><span className="assurance-check">✓</span><div><strong>Authentification forte requise</strong><span>Profil configuré pour les administrateurs</span></div></div>
                <div className="assurance-metrics"><div><span>Méthode</span><strong>Passkey</strong></div><div><span>Fraîcheur step-up</span><strong>&lt; 5 min</strong></div></div>
                <p className="panel-footnote">Valeurs d’exemple, non lues depuis IAM.</p>
            </div>
        </section>

        <section className="panel activity-panel">
            <PanelHeading title="Activité récente" subtitle="Événements fictifs" action="Ouvrir le journal" onAction={() => onNavigate('audit')} />
            <AuditTable entries={SAMPLE_AUDIT.slice(0, 3)} compact />
        </section>
    </>
);

const UsersView = (): ReactElement => (
    <section className="panel table-panel">
        <PanelHeading title="Identités" subtitle={`${SAMPLE_USERS.length} utilisateurs fictifs`} />
        <div className="table-scroll"><UsersTable users={SAMPLE_USERS} /></div>
        <div className="table-note">Exemple de présentation — ces utilisateurs n’existent pas dans le service IAM.</div>
    </section>
);

const AccessView = (): ReactElement => (
    <section className="panel table-panel">
        <PanelHeading title="Appartenances" subtitle="Accès par customer et par rôle" />
        <div className="table-scroll"><AccessTable access={SAMPLE_ACCESS} /></div>
        <div className="table-note">Les memberships et leurs états sont entièrement simulés.</div>
    </section>
);

const SampleRolesView = (): ReactElement => (
    <section className="panel table-panel">
        <PanelHeading title="Rôles enregistrés" subtitle="Périmètres et comptes fictifs" />
        <div className="table-scroll"><RolesTable roles={SAMPLE_ROLES} /></div>
        <div className="table-note">Les permissions ne sont ni calculées ni vérifiées par IAM dans cet échantillon.</div>
    </section>
);

const AuditView = (): ReactElement => (
    <section className="panel table-panel">
        <PanelHeading title="Événements" subtitle="Journal d’audit d’exemple" />
        <div className="table-scroll"><AuditTable entries={SAMPLE_AUDIT} /></div>
        <div className="table-note">Aucun événement réel n’est enregistré ni consulté.</div>
    </section>
);

const UsersTable = ({ users }: { readonly users: readonly SampleUser[] }): ReactElement => (
    <table>
        <thead><tr><th>Utilisateur</th><th>Identifiant</th><th>Statut</th><th>Accès</th></tr></thead>
        <tbody>{users.map((user) => <tr key={user.id}><td><div className="person-cell"><span className="avatar avatar-small">{initials(user.name)}</span><div><strong>{user.name}</strong><span>{user.email}</span></div></div></td><td className="mono-cell">{user.id}</td><td><StatusPill status={user.status} /></td><td>{user.access}</td></tr>)}</tbody>
    </table>
);

const AccessTable = ({ access }: { readonly access: readonly SampleAccess[] }): ReactElement => (
    <table>
        <thead><tr><th>Utilisateur</th><th>Customer</th><th>Rôle</th><th>Statut</th></tr></thead>
        <tbody>{access.map((item) => <tr key={`${item.user}-${item.customer}`}><td><strong>{item.user}</strong></td><td>{item.customer}</td><td><span className="role-tag">{item.role}</span></td><td><StatusPill status={item.status} /></td></tr>)}</tbody>
    </table>
);

const RolesTable = ({ roles }: { readonly roles: readonly SampleRole[] }): ReactElement => (
    <table>
        <thead><tr><th>Rôle</th><th>Portée</th><th>Permissions</th><th>Attributions</th></tr></thead>
        <tbody>{roles.map((role) => <tr key={role.name}><td><span className="role-name-mark">◇</span><strong>{role.name}</strong></td><td>{role.scope}</td><td>{role.permissions}</td><td>{role.assignments}</td></tr>)}</tbody>
    </table>
);

const AuditTable = ({ entries, compact = false }: { readonly entries: readonly SampleAuditEntry[]; readonly compact?: boolean }): ReactElement => (
    <table>
        <thead><tr><th>Événement</th><th>Acteur</th><th>Cible</th>{!compact && <th>Heure</th>}<th>Résultat</th></tr></thead>
        <tbody>{entries.map((entry, index) => <tr key={`${entry.action}-${entry.time}-${index}`}><td><strong>{entry.action}</strong></td><td>{entry.actor}</td><td>{entry.target}</td>{!compact && <td className="time-cell">{entry.time}</td>}<td><span className={`result-pill${entry.result === 'Refusé' ? ' result-denied' : ''}`}><span />{entry.result}</span></td></tr>)}</tbody>
    </table>
);

const Brand = (): ReactElement => (
    <div className="brand"><span className="brand-mark"><span /><span /><span /></span><span className="brand-name">ffs2<span>iam</span></span></div>
);

const initials = (name: string): string => name.split(' ').map((part) => part[0] ?? '').slice(0, 2).join('').toUpperCase();
