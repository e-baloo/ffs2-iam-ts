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

export type AdminView = 'overview' | 'members' | 'users' | 'access' | 'roles' | 'audit';

export type SampleUser = {
    readonly id: string;
    readonly name: string;
    readonly email: string;
    readonly status: 'Actif' | 'Suspendu';
    readonly access: string;
};

export type SampleAccess = {
    readonly user: string;
    readonly customer: string;
    readonly role: string;
    readonly status: 'Actif' | 'En attente';
};

export type SampleRole = {
    readonly name: string;
    readonly scope: string;
    readonly permissions: number;
    readonly assignments: number;
};

export type SampleAuditEntry = {
    readonly action: string;
    readonly actor: string;
    readonly target: string;
    readonly time: string;
    readonly result: 'Réussi' | 'Refusé';
};

export const SAMPLE_ADMIN = Object.freeze({
    name: 'Marie Durand',
    email: 'marie.durand@example.test',
    role: 'Administratrice d’échantillon',
});

export const SAMPLE_USERS: readonly SampleUser[] = Object.freeze([
    { id: 'usr_demo_01', name: 'Marie Durand', email: 'marie.durand@example.test', status: 'Actif', access: '2 customers' },
    { id: 'usr_demo_02', name: 'Alex Martin', email: 'alex.martin@example.test', status: 'Actif', access: '1 customer' },
    { id: 'usr_demo_03', name: 'Samira Benali', email: 'samira.benali@example.test', status: 'Actif', access: '1 customer' },
    { id: 'usr_demo_04', name: 'Noah Petit', email: 'noah.petit@example.test', status: 'Suspendu', access: 'Aucun accès' },
]);

export const SAMPLE_ACCESS: readonly SampleAccess[] = Object.freeze([
    { user: 'Marie Durand', customer: 'Customer Alpha', role: 'Admin IAM', status: 'Actif' },
    { user: 'Marie Durand', customer: 'Customer Beta', role: 'Admin IAM', status: 'Actif' },
    { user: 'Alex Martin', customer: 'Customer Alpha', role: 'Opérateur support', status: 'Actif' },
    { user: 'Samira Benali', customer: 'Customer Beta', role: 'Lecteur IAM', status: 'En attente' },
]);

export const SAMPLE_ROLES: readonly SampleRole[] = Object.freeze([
    { name: 'Platform operator', scope: 'Plateforme', permissions: 18, assignments: 0 },
    { name: 'Admin IAM', scope: 'Customer', permissions: 12, assignments: 2 },
    { name: 'Opérateur support', scope: 'Customer', permissions: 6, assignments: 1 },
    { name: 'Lecteur IAM', scope: 'Customer', permissions: 4, assignments: 1 },
]);

export const SAMPLE_AUDIT: readonly SampleAuditEntry[] = Object.freeze([
    { action: 'Connexion administrateur', actor: 'Marie Durand', target: 'Console IAM', time: 'Aujourd’hui, 09:42', result: 'Réussi' },
    { action: 'Consultation des utilisateurs', actor: 'Marie Durand', target: 'Customer Alpha', time: 'Aujourd’hui, 09:38', result: 'Réussi' },
    { action: 'Modification de rôle', actor: 'Alex Martin', target: 'Admin IAM', time: 'Hier, 16:21', result: 'Refusé' },
]);

export const SAMPLE_CUSTOMERS = Object.freeze([
    { id: '1000000001', name: 'Customer Alpha', users: 2, status: 'Actif' },
    { id: '1000000002', name: 'Customer Beta', users: 2, status: 'Actif' },
]);
