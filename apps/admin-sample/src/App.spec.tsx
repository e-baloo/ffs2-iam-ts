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
import { AdminConsole, AdminSampleApp, LoginScreen, SelectionScreen } from './App';
import type { RealSessionController } from './iam/RealSessionController';

describe('admin React sample', () => {
    it('starts on an explicit simulated-login screen', () => {
        const html = renderToStaticMarkup(<AdminSampleApp />);

        expect(html).toContain('Échantillon uniquement');
        expect(html).toContain('La connexion ci-dessous est simulée');
        expect(html).toContain('Ouvrir la console d’échantillon');
        expect(html).not.toContain('Customer Alpha');
    });

    it('does not imply the sample login contacted Logto or IAM', () => {
        const html = renderToStaticMarkup(<LoginScreen onEnterDemo={() => undefined} />);

        expect(html).toContain('ne contacte ni Logto ni le service IAM');
        expect(html).toContain('Aucune identité ni aucun jeton réel');
    });

    it('renders only the selected sample view with conspicuous fake-data notice', () => {
        const html = renderToStaticMarkup(
            <AdminConsole activeView="users" onNavigate={() => undefined} onSignOut={() => undefined} />
        );

        expect(html).toContain('Données fictives');
        expect(html).toContain('Session d’échantillon simulée');
        expect(html).toContain('Marie Durand');
        expect(html).toContain('usr_demo_01');
        expect(html).not.toContain('Opérateur support');
    });

    it('renders synthetic access, role and audit views', () => {
        const overview = renderToStaticMarkup(
            <AdminConsole activeView="overview" onNavigate={() => undefined} onSignOut={() => undefined} />
        );
        const access = renderToStaticMarkup(
            <AdminConsole activeView="access" onNavigate={() => undefined} onSignOut={() => undefined} />
        );
        const roles = renderToStaticMarkup(
            <AdminConsole activeView="roles" onNavigate={() => undefined} onSignOut={() => undefined} />
        );
        const audit = renderToStaticMarkup(
            <AdminConsole activeView="audit" onNavigate={() => undefined} onSignOut={() => undefined} />
        );

        expect(overview).toContain('identités fictives affichées');
        expect(overview).toContain('entrées fictives affichées');
        expect(access).toContain('Customer Alpha');
        expect(roles).toContain('Platform operator');
        expect(audit).toContain('Journal d’audit');
        expect(audit).toContain('Aucun événement réel n’est enregistré ni consulté.');
    });

    it('offers the real sign-in only when an IAM session controller is provided', () => {
        const demoOnly = renderToStaticMarkup(<LoginScreen onEnterDemo={() => undefined} />);
        const withIam = renderToStaticMarkup(
            <LoginScreen onEnterDemo={() => undefined} onSignInWithIam={() => undefined} message="Votre session IAM a pris fin. Reconnectez-vous." />
        );

        expect(demoOnly).not.toContain('Se connecter via IAM');
        expect(withIam).toContain('Se connecter via IAM');
        expect(withIam).toContain('Votre session IAM a pris fin');
        expect(withIam).toContain('Ouvrir la console d’échantillon');
        expect(withIam).toContain('Les données affichées restent fictives');
    });

    it('labels a real session honestly and offers the customer switch', () => {
        const html = renderToStaticMarkup(
            <AdminConsole
                activeView="overview"
                onNavigate={() => undefined}
                onSignOut={() => undefined}
                realSession={{ customerId: '1000000001', busy: false, message: 'switch-refused', onSwitchCustomer: () => undefined }}
            />
        );

        expect(html).toContain('Session IAM réelle');
        expect(html).toContain('les données affichées restent fictives');
        expect(html).toContain('1000000001');
        expect(html).toContain('Changer de customer');
        expect(html).toContain('Changement de customer refusé.');
        expect(html).not.toContain('Session d’échantillon simulée');
    });

    it('renders the pending selection with paging, and never a customer it was not given', () => {
        const controller = { confirm: async () => undefined, cancel: async () => undefined, loadSelection: async () => undefined } as unknown as RealSessionController;
        const html = renderToStaticMarkup(
            <SelectionScreen
                controller={controller}
                state={{
                    phase: 'selecting',
                    busy: false,
                    message: 'customer-refused',
                    page: {
                        items: [{ id: '1000000001', label: 'Alpha' }],
                        pagination: { page: 1, page_size: 25, total_items: 40, total_pages: 2 },
                    },
                }}
            />
        );

        expect(html).toContain('Choisissez un customer');
        expect(html).toContain('Alpha');
        expect(html).toContain('1000000001');
        expect(html).toContain('Page 1 / 2');
        expect(html).toContain('Annuler la connexion');
        expect(html).toContain('Ce customer n’est pas disponible');
        expect(html).not.toContain('1000000002');
    });

    it('shows the selection screen while the page is loading', () => {
        const controller = {} as unknown as RealSessionController;
        const html = renderToStaticMarkup(<SelectionScreen controller={controller} state={{ phase: 'selecting', busy: true }} />);

        expect(html).toContain('Chargement…');
        expect(html).toContain('disabled');
    });
});
