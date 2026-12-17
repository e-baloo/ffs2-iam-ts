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

import { describe, expect, it } from 'vitest';
import {
    CUSTOMER_IAM_ADMIN_PERMISSION_IDS,
    CUSTOMER_IAM_ADMIN_ROLE_NAME,
    IAM_ADMINISTRATIVE_PERMISSIONS,
    isIamAdministrativePermissionId,
} from './IamAdministrativePermissions';
import { isValidPermissionId } from './PermissionSelector';

describe('IAM administrative permissions', () => {
    it('freezes exact, valid, reserved-namespace identifiers', () => {
        expect(IAM_ADMINISTRATIVE_PERMISSIONS).toEqual({
            roleRead: 'bc-iam:role.read',
            membershipRead: 'bc-iam:membership.read',
            assignmentRead: 'bc-iam:assignment.read',
            membershipWrite: 'bc-iam:membership.write',
            assignmentWrite: 'bc-iam:assignment.write',
        });

        for (const permissionId of Object.values(IAM_ADMINISTRATIVE_PERMISSIONS)) {
            expect(isValidPermissionId(permissionId)).toBe(true);
            expect(isIamAdministrativePermissionId(permissionId)).toBe(true);
        }
    });

    it('recognizes nothing else in the reserved namespace, with no wildcard or prefix', () => {
        for (const value of ['bc-iam:role.write', 'bc-iam:*', 'bc-iam:role', 'bc-iam', 'bc-iam:role.read ', 'BC-IAM:role.read', 'bc-other:role.read', 5, undefined]) {
            expect(isIamAdministrativePermissionId(value)).toBe(false);
        }
    });

    it('gives the Customer IAM Admin role exactly the frozen permission set under one reserved name', () => {
        expect(CUSTOMER_IAM_ADMIN_ROLE_NAME).toBe('customer-iam-admin');
        expect([...CUSTOMER_IAM_ADMIN_PERMISSION_IDS].sort()).toEqual(Object.values(IAM_ADMINISTRATIVE_PERMISSIONS).sort());
        expect(Object.isFrozen(CUSTOMER_IAM_ADMIN_PERMISSION_IDS)).toBe(true);
    });
});
