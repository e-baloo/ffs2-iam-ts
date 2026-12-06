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
import { AdminConsole, AdminSampleApp, LoginScreen } from './App';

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
});
