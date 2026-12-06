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

import { useState, type ReactElement } from 'react';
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

const VIEW_TITLES: Record<AdminView, { readonly title: string; readonly description: string }> = {
    overview: { title: 'Vue d’ensemble', description: 'Un aperçu des identités et des accès IAM.' },
    users: { title: 'Utilisateurs', description: 'Identités provisionnées dans l’échantillon IAM.' },
    access: { title: 'Accès clients', description: 'Appartenances et rôles par customer.' },
    roles: { title: 'Rôles & permissions', description: 'Rôles d’administration et périmètres associés.' },
    audit: { title: 'Journal d’audit', description: 'Exemples d’événements IAM — données fictives.' },
};

export const AdminSampleApp = (): ReactElement => {
    const [isDemoSession, setIsDemoSession] = useState(false);
    const [activeView, setActiveView] = useState<AdminView>('overview');

    if (!isDemoSession) {
        return <LoginScreen onEnterDemo={() => setIsDemoSession(true)} />;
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

interface LoginScreenProps {
    readonly onEnterDemo: () => void;
}

export const LoginScreen = ({ onEnterDemo }: LoginScreenProps): ReactElement => (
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
        </section>
        <p className="login-caption">FFS2 IAM <span>·</span> Sample React</p>
    </main>
);

interface AdminConsoleProps {
    readonly activeView: AdminView;
    readonly onNavigate: (view: AdminView) => void;
    readonly onSignOut: () => void;
}

export const AdminConsole = ({ activeView, onNavigate, onSignOut }: AdminConsoleProps): ReactElement => {
    const page = VIEW_TITLES[activeView];

    return (
        <div className="console-layout">
            <aside className="sidebar">
                <Brand />
                <div className="sidebar-divider" />
                <p className="nav-caption">ADMINISTRATION</p>
                <nav aria-label="Navigation principale">
                    {NAVIGATION.map((item) => (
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
                    <div className="environment-pill"><span /> Mode échantillon</div>
                    <span className="sidebar-version">Prototype local · v0.1</span>
                </div>
            </aside>

            <div className="console-main">
                <header className="topbar">
                    <div className="breadcrumb"><span>IAM</span><span className="breadcrumb-separator">/</span>{page.title}</div>
                    <div className="topbar-actions">
                        <span className="sample-badge"><span /> Données fictives</span>
                        <button className="profile-button" type="button" onClick={onSignOut} aria-label="Quitter l’échantillon">
                            <span className="avatar">MD</span>
                            <span className="profile-name">{SAMPLE_ADMIN.name}<small>{SAMPLE_ADMIN.role}</small></span>
                            <span className="profile-chevron" aria-hidden="true">⌄</span>
                        </button>
                    </div>
                </header>

                <div className="sample-banner" role="status">
                    <span className="sample-banner-icon" aria-hidden="true">!</span>
                    <p><strong>Session d’échantillon simulée.</strong> Aucun appel n’est envoyé à Logto ou à IAM; toutes les données affichées sont fictives.</p>
                </div>

                <main className="page-content">
                    <div className="page-heading">
                        <div>
                            <p className="eyebrow">CONSOLE IAM</p>
                            <h1>{page.title}</h1>
                            <p className="page-description">{page.description}</p>
                        </div>
                        <div className="heading-meta"><span className="status-dot" /> Environnement de démonstration</div>
                    </div>
                    {activeView === 'overview' && <OverviewView onNavigate={onNavigate} />}
                    {activeView === 'users' && <UsersView />}
                    {activeView === 'access' && <AccessView />}
                    {activeView === 'roles' && <RolesView />}
                    {activeView === 'audit' && <AuditView />}
                    <footer className="content-footer">FFS2 IAM Sample <span>·</span> Interface de démonstration uniquement</footer>
                </main>
            </div>
        </div>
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

const RolesView = (): ReactElement => (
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

const StatCard = ({ label, value, detail, icon, tone }: { readonly label: string; readonly value: string; readonly detail: string; readonly icon: string; readonly tone: string }): ReactElement => (
    <article className="stat-card">
        <div className={`stat-icon stat-icon-${tone}`} aria-hidden="true">{icon}</div>
        <span className="stat-label">{label}</span>
        <strong className="stat-value">{value}</strong>
        <span className="stat-detail">{detail}</span>
    </article>
);

const PanelHeading = ({ title, subtitle, action, onAction }: { readonly title: string; readonly subtitle: string; readonly action?: string; readonly onAction?: () => void }): ReactElement => (
    <div className="panel-heading">
        <div><h2>{title}</h2><p>{subtitle}</p></div>
        {action !== undefined && onAction !== undefined && <button className="text-button" type="button" onClick={onAction}>{action}<span aria-hidden="true"> →</span></button>}
    </div>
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

const StatusPill = ({ status }: { readonly status: string }): ReactElement => (
    <span className={`table-status ${status === 'Actif' ? 'status-active' : status === 'Suspendu' ? 'status-suspended' : 'status-pending'}`}><span />{status}</span>
);

const Brand = (): ReactElement => (
    <div className="brand"><span className="brand-mark"><span /><span /><span /></span><span className="brand-name">ffs2<span>iam</span></span></div>
);

const initials = (name: string): string => name.split(' ').map((part) => part[0] ?? '').slice(0, 2).join('').toUpperCase();
