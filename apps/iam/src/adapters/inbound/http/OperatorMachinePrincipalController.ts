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

import { Controller, Delete, Get, Inject, Param, Post, Req, Res, UseGuards } from '@nestjs/common';
import type { AddMachineClientBindingService } from '../../../application/machines/AddMachineClientBindingService';
import type { CreateMachinePrincipalService } from '../../../application/machines/CreateMachinePrincipalService';
import type { ReadMachinePrincipalsService } from '../../../application/machines/ReadMachinePrincipalsService';
import type { RetireMachineClientBindingService } from '../../../application/machines/RetireMachineClientBindingService';
import type { RetireMachinePrincipalService } from '../../../application/machines/RetireMachinePrincipalService';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { ClientIdentityBodySchema, machinePrincipalContracts } from '../../../contracts/http/MachinePrincipalHttpContract';
import { CustomerIdSchema, MachineClientBindingIdSchema, ServicePrincipalIdSchema } from '../../../domain/identifiers';
import {
    AuthorizedPlatformOperator,
    PlatformOperatorGuard,
    RequirePlatformOperator,
    type AuthorizedPlatformOperatorPrincipal,
} from './PlatformOperatorGuard';
import {
    NOT_FOUND_BODY,
    UNAVAILABLE_BODY,
    hasJsonContentType,
    readNumberedPageQuery,
    sendJson,
    type HttpReply,
    type HttpRequest,
} from './HumanHttpSupport';

type Operator = AuthorizedPlatformOperatorPrincipal | undefined;
type DeniedResult = Readonly<{ status: 'denied'; reasonCode: string }>;
type ClientIdentity = Readonly<{ issuer: string; clientIdentifier: string }>;

/**
 * Platform-operator management of machine principals and their exact client bindings (ADR-078, retirement ADR-096). Writes need an
 * active operator with strictly fresh (`PT5M`) proof; reads need only an active operator and write no audit event.
 * The target always comes from the path (the operator token carries no customer). The use cases re-derive
 * authority inside their transaction and write the audit evidence, so this controller validates shapes and maps
 * outcomes: `404` for an absent or malformed target, `403` for lost authority, `400` for a rejected identity,
 * `409` with the use case's reason code for any other refusal, `503` without detail on failure or when a use case
 * is not configured. The body carries the OAuth client identity only, never a secret: nothing here validates the
 * client against the provider, and registering an identity grants no token (there is no machine endpoint yet).
 */
@Controller('operator')
@UseGuards(PlatformOperatorGuard)
export class OperatorMachinePrincipalController {
    constructor(
        @Inject(IAM_DI_TOKENS.MACHINE_PRINCIPAL_CREATOR)
        private readonly creator: CreateMachinePrincipalService | null,
        @Inject(IAM_DI_TOKENS.MACHINE_BINDING_ADDER)
        private readonly adder: AddMachineClientBindingService | null,
        @Inject(IAM_DI_TOKENS.MACHINE_BINDING_RETIRER)
        private readonly retirer: RetireMachineClientBindingService | null,
        @Inject(IAM_DI_TOKENS.MACHINE_PRINCIPAL_RETIRER)
        private readonly principalRetirer: RetireMachinePrincipalService | null,
        @Inject(IAM_DI_TOKENS.MACHINE_PRINCIPAL_READER)
        private readonly reader: ReadMachinePrincipalsService
    ) {}

    /** Creates a customer-bound principal with its first binding; body exactly `{issuer, clientIdentifier}`. `201`. */
    @Post('customers/:customerId/machine-principals')
    @ApiContract(machinePrincipalContracts.create)
    @RequirePlatformOperator({ requireRecentProof: true })
    createPrincipal(
        @Param('customerId') customerId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.write(
            request,
            reply,
            operator,
            this.creator,
            CustomerIdSchema.safeParse(customerId).success,
            (service, identity, authenticatedOperator) => {
                const result = service.execute({ customerId, ...identity, authenticatedOperator, origin: 'http' });

                return result.status === 'completed'
                    ? {
                          status: 'created',
                          body: { servicePrincipalId: result.value.servicePrincipalId, bindingId: result.value.bindingId },
                      }
                    : result;
            }
        );
    }

    /** Adds the second (overlap) binding of a principal; same body as the creation. `201 {bindingId}`. */
    @Post('machine-principals/:servicePrincipalId/bindings')
    @ApiContract(machinePrincipalContracts.addBinding)
    @RequirePlatformOperator({ requireRecentProof: true })
    addBinding(
        @Param('servicePrincipalId') servicePrincipalId: string,
        @Req() request: HttpRequest,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.write(
            request,
            reply,
            operator,
            this.adder,
            ServicePrincipalIdSchema.safeParse(servicePrincipalId).success,
            (service, identity, authenticatedOperator) => {
                const result = service.execute({ servicePrincipalId, ...identity, authenticatedOperator, origin: 'http' });

                return result.status === 'completed'
                    ? { status: 'created', body: { bindingId: result.value.bindingId } }
                    : result;
            }
        );
    }

    /** Retires one binding terminally: `204`, and the same `204` when it was already retired (no new audit event). */
    @Delete('machine-principals/:servicePrincipalId/bindings/:bindingId')
    @ApiContract(machinePrincipalContracts.retireBinding)
    @RequirePlatformOperator({ requireRecentProof: true })
    retireBinding(
        @Param('servicePrincipalId') servicePrincipalId: string,
        @Param('bindingId') bindingId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.retirer === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (
            !ServicePrincipalIdSchema.safeParse(servicePrincipalId).success ||
            !MachineClientBindingIdSchema.safeParse(bindingId).success
        ) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.retirer.execute({
                servicePrincipalId,
                bindingId,
                authenticatedOperator: operator,
                origin: 'http',
            });

            return result.status === 'completed' ? reply.code(204).send() : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /**
     * Retires a principal terminally with its active bindings (ADR-096): `204`, and the same `204` when it was
     * already retired (no new audit event). Nothing reactivates it; a new principal must be created instead.
     */
    @Delete('machine-principals/:servicePrincipalId')
    @ApiContract(machinePrincipalContracts.retirePrincipal)
    @RequirePlatformOperator({ requireRecentProof: true })
    retirePrincipal(
        @Param('servicePrincipalId') servicePrincipalId: string,
        @AuthorizedPlatformOperator() operator: Operator,
        @Res() reply: HttpReply
    ): HttpReply {
        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (this.principalRetirer === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!ServicePrincipalIdSchema.safeParse(servicePrincipalId).success) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = this.principalRetirer.execute({
                servicePrincipalId,
                authenticatedOperator: operator,
                origin: 'http',
            });

            return result.status === 'completed' ? reply.code(204).send() : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /** Principals of one customer ordered by creation. An unknown customer has an empty list. */
    @Get('customers/:customerId/machine-principals')
    @ApiContract(machinePrincipalContracts.listPrincipals)
    @RequirePlatformOperator({ requireRecentProof: false })
    listPrincipals(@Param('customerId') customerId: string, @Req() request: HttpRequest, @Res() reply: HttpReply): HttpReply {
        return this.read(
            request,
            reply,
            page => this.reader.listCustomerPrincipals(customerId, page),
            CustomerIdSchema.safeParse(customerId).success
        );
    }

    @Get('machine-principals/:servicePrincipalId')
    @ApiContract(machinePrincipalContracts.getPrincipal)
    @RequirePlatformOperator({ requireRecentProof: false })
    getPrincipal(@Param('servicePrincipalId') servicePrincipalId: string, @Res() reply: HttpReply): HttpReply {
        return this.one(reply, ServicePrincipalIdSchema.safeParse(servicePrincipalId).success, () =>
            this.reader.getPrincipal(servicePrincipalId)
        );
    }

    /** Every binding of a principal, retired ones included, ordered by creation. */
    @Get('machine-principals/:servicePrincipalId/bindings')
    @ApiContract(machinePrincipalContracts.listBindings)
    @RequirePlatformOperator({ requireRecentProof: false })
    listBindings(
        @Param('servicePrincipalId') servicePrincipalId: string,
        @Req() request: HttpRequest,
        @Res() reply: HttpReply
    ): HttpReply {
        return this.read(
            request,
            reply,
            page => this.reader.listBindings(servicePrincipalId, page),
            ServicePrincipalIdSchema.safeParse(servicePrincipalId).success
        );
    }

    /**
     * Shared body of the two creating routes: content type and exact body shape first (`415`/`400`), then an
     * authorized operator (`403`), a configured use case (`503`) and a well-formed path id (`404`).
     */
    private write<TService>(
        request: HttpRequest,
        reply: HttpReply,
        operator: Operator,
        service: TService | null,
        validPath: boolean,
        invoke: (
            service: TService,
            identity: ClientIdentity,
            authenticatedOperator: AuthorizedPlatformOperatorPrincipal
        ) => DeniedResult | Readonly<{ status: 'created'; body: Readonly<Record<string, string>> }>
    ): HttpReply {
        if (!hasJsonContentType(request)) {
            return sendJson(reply, 415, { error: 'unsupported-media-type' });
        }

        const identity = readClientIdentity(request.body);

        if (identity === undefined) {
            return sendJson(reply, 400, { error: 'invalid-request' });
        }

        if (operator === undefined) {
            return sendJson(reply, 403, { error: 'forbidden' });
        }

        if (service === null) {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }

        if (!validPath) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = invoke(service, identity, operator);

            return result.status === 'created' ? sendJson(reply, 201, result.body) : sendDenied(reply, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }

    /** A page read: an invalid query is `400` first, then a malformed path or an absent target is `404`. */
    private read(
        request: HttpRequest,
        reply: HttpReply,
        read: (page: NonNullable<ReturnType<typeof readNumberedPageQuery>>) => unknown,
        validPath: boolean
    ): HttpReply {
        const page = readNumberedPageQuery(request.query);

        return page === undefined
            ? sendJson(reply, 400, { error: 'invalid-request' })
            : this.one(reply, validPath, () => read(page));
    }

    private one(reply: HttpReply, validPath: boolean, read: () => unknown): HttpReply {
        if (!validPath) {
            return sendJson(reply, 404, NOT_FOUND_BODY);
        }

        try {
            const result = read();

            return result === undefined ? sendJson(reply, 404, NOT_FOUND_BODY) : sendJson(reply, 200, result);
        } catch {
            return sendJson(reply, 503, UNAVAILABLE_BODY);
        }
    }
}

const NOT_FOUND_REASONS: ReadonlySet<string> = new Set([
    'customer-unavailable',
    'machine-principal-unavailable',
    'binding-not-found',
    'principal-not-found',
]);

const sendDenied = (reply: HttpReply, result: DeniedResult): HttpReply => {
    if (result.reasonCode === 'actor-not-authorized') {
        return sendJson(reply, 403, { error: 'forbidden' });
    }

    if (result.reasonCode === 'invalid-command') {
        return sendJson(reply, 400, { error: 'invalid-request' });
    }

    return NOT_FOUND_REASONS.has(result.reasonCode)
        ? sendJson(reply, 404, NOT_FOUND_BODY)
        : sendJson(reply, 409, { error: result.reasonCode });
};

/** Exactly `{issuer, clientIdentifier}` as strings (the contract schema); blank or NUL values are the use case's call. */
const readClientIdentity = (body: unknown): ClientIdentity | undefined => {
    const parsed = ClientIdentityBodySchema.safeParse(body);

    return parsed.success ? { issuer: parsed.data.issuer, clientIdentifier: parsed.data.clientIdentifier } : undefined;
};
