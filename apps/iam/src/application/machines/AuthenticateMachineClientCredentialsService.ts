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

import type { MachinePrincipalResolution, ResolveMachinePrincipalService } from './ResolveMachinePrincipalService';
import type {
    MachineClientCredentials,
    MachineClientCredentialsAuthenticatorPort,
} from '../ports/MachineClientCredentialsAuthenticatorPort';
import { isValidMachineClientCredentials } from './MachineClientCredentialsValidation';

export interface AuthenticateMachineClientCredentialsCommand {
    readonly credentials: MachineClientCredentials;
}

/**
 * Authenticates machine credentials upstream, then resolves the exact provider identity
 * against current IAM binding/principal/customer state. This internal service does not
 * authorize business operations, issue IAM tokens, or define public error mapping.
 */
export class AuthenticateMachineClientCredentialsService {
    constructor(
        private readonly authenticator: MachineClientCredentialsAuthenticatorPort,
        private readonly machinePrincipalResolver: Pick<ResolveMachinePrincipalService, 'execute'>
    ) {}

    async execute(command: AuthenticateMachineClientCredentialsCommand): Promise<MachinePrincipalResolution> {
        if (!isValidMachineClientCredentials(command?.credentials)) {
            throw new TypeError('Machine client credentials command is invalid.');
        }

        const verifiedClientIdentity = await this.authenticator.authenticate(command.credentials);

        return this.machinePrincipalResolver.execute({ verifiedClientIdentity });
    }
}
