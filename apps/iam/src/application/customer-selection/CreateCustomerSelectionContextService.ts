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

import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import type { CompletedKeycloakHumanLogin } from '../authentication/CompleteKeycloakHumanLoginCallbackService';
import { IamCommandDenied, executeAuditedCommand } from '../commands/executeAuditedCommand';
import type {
    CustomerSelectionAuditContext,
    CustomerSelectionAuditEventFactoryPort,
    CustomerSelectionContextCreationDenialReason,
} from '../ports/CustomerSelectionAuditEventFactoryPort';
import {
    CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS,
    CUSTOMER_SELECTION_CONTEXT_MIN_TTL_MS,
} from '../ports/CustomerSelectionRepositoryPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { SelectionCredentialPort } from '../ports/SelectionCredentialPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import { parseUuidV7 } from '../../types/UuidV7';

export interface CreateCustomerSelectionContextCommand {
    /** Output of the server-validated ordinary Keycloak callback; never browser input. */
    readonly login: CompletedKeycloakHumanLogin;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
}

export type CreateCustomerSelectionContextDenialReason =
    | CustomerSelectionContextCreationDenialReason
    | 'no-eligible-customer';

export type CreateCustomerSelectionContextResult =
    | Readonly<{
          status: 'created';
          /** Opaque bearer credential; only the trusted HTTP boundary may set it as a cookie. */
          ticket: string;
          /** Independent browser-binding credential; only the trusted HTTP boundary may set it as a cookie. */
          browserBindingToken: string;
          expiresAtMs: number;
      }>
    | Readonly<{
          status: 'denied';
          reasonCode: CreateCustomerSelectionContextDenialReason;
          auditPersisted: boolean;
      }>;

/** Creates the first browser-bound selection context after an ordinary verified OIDC callback. */
export class CreateCustomerSelectionContextService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly credentials: SelectionCredentialPort,
        private readonly uuidV7: UuidV7Port,
        private readonly clock: ClockPort,
        private readonly auditEvents: CustomerSelectionAuditEventFactoryPort,
        private readonly ticketLifetimeMs: number,
        private readonly clockUncertaintyMs: number
    ) {
        if (
            !Number.isSafeInteger(ticketLifetimeMs) ||
            ticketLifetimeMs < CUSTOMER_SELECTION_CONTEXT_MIN_TTL_MS ||
            ticketLifetimeMs > CUSTOMER_SELECTION_CONTEXT_MAX_TTL_MS
        ) {
            throw new RangeError('Customer-selection ticket lifetime is invalid.');
        }

        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    execute(command: CreateCustomerSelectionContextCommand): CreateCustomerSelectionContextResult {
        const login = parseCompletedLogin(command.login);
        const resolvedUserId = parseSafeUserId(command.login?.userId);

        const result = executeAuditedCommand(this.unitOfWork, transaction => {
            const occurredAtMs = this.readNowMs();

            if (login === undefined) {
                throw this.denied('invalid-command', command.auditContext, resolvedUserId, occurredAtMs);
            }

            const mappedUserId = transaction.identities.findUserIdByExternalIdentity(
                login.issuer,
                login.subject
            );

            if (
                mappedUserId !== login.userId ||
                transaction.identities.findUserStatus(login.userId) !== 'active'
            ) {
                throw this.denied('user-unavailable', command.auditContext, login.userId, occurredAtMs);
            }

            const currentSecurityEpoch = transaction.identities.findUserSecurityEpoch(login.userId);

            if (!Number.isSafeInteger(currentSecurityEpoch) || (currentSecurityEpoch as number) < 0) {
                throw this.denied('user-unavailable', command.auditContext, login.userId, occurredAtMs);
            }

            if (currentSecurityEpoch !== login.userSecurityEpoch) {
                throw this.denied('security-epoch-changed', command.auditContext, login.userId, occurredAtMs);
            }

            // The public paging contract requires at least ten; total_items is filtered before paging.
            const eligibleCustomers = transaction.customerSelection.listEligibleCustomers({
                userId: login.userId,
                issuer: login.issuer,
                subject: login.subject,
                connectionId: login.connectionId,
                assuranceProfile: 'webauthn_uv_v1',
                page: 1,
                pageSize: 10,
            });

            if (eligibleCustomers.pagination.total_items === 0) {
                throw new IamCommandDenied(
                    'no-eligible-customer',
                    this.auditEvents.loginDenied({
                        occurredAtMs,
                        context: command.auditContext,
                        userId: login.userId,
                        reasonCode: 'no-eligible-customer',
                    })
                );
            }

            const ticket = this.credentials.issue();
            const browserBinding = this.credentials.issue();
            const contextId = parseUuidV7(this.uuidV7.generate());
            const contextCreatedAtMs = this.readNowMs();

            if (
                !isAuthenticationProofFreshAt(login.proof, contextCreatedAtMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: login.timestampPrecisionMs,
                })
            ) {
                throw this.denied(
                    'authentication-proof-stale',
                    command.auditContext,
                    login.userId,
                    contextCreatedAtMs
                );
            }

            const expiresAtMs = contextCreatedAtMs + this.ticketLifetimeMs;

            if (!Number.isSafeInteger(expiresAtMs)) {
                throw this.denied('invalid-command', command.auditContext, login.userId, contextCreatedAtMs);
            }

            const created = transaction.customerSelection.createPendingContext({
                contextId,
                ticketDigest: ticket.digest,
                browserBindingDigest: browserBinding.digest,
                userId: login.userId,
                issuer: login.issuer,
                subject: login.subject,
                connectionId: login.connectionId,
                userSecurityEpoch: login.userSecurityEpoch,
                authenticationEvidence: {
                    proof: login.proof,
                    timestampPrecisionMs: login.timestampPrecisionMs,
                },
                createdAtMs: contextCreatedAtMs,
                expiresAtMs,
            });

            if (!created) {
                const latestEpoch = transaction.identities.findUserSecurityEpoch(login.userId);
                const reasonCode =
                    latestEpoch !== login.userSecurityEpoch ? 'security-epoch-changed' : 'user-unavailable';
                throw this.denied(reasonCode, command.auditContext, login.userId, contextCreatedAtMs);
            }

            return {
                value: Object.freeze({
                    ticket: ticket.value,
                    browserBindingToken: browserBinding.value,
                    expiresAtMs,
                }),
                auditEvent: this.auditEvents.contextCreated({
                    occurredAtMs: contextCreatedAtMs,
                    context: command.auditContext,
                    userId: login.userId,
                    contextId,
                }),
            };
        });

        return result.status === 'completed'
            ? Object.freeze({ status: 'created' as const, ...result.value })
            : Object.freeze({
                  status: 'denied' as const,
                  reasonCode: result.reasonCode as CreateCustomerSelectionContextDenialReason,
                  auditPersisted: result.auditPersisted,
              });
    }

    private denied(
        reasonCode: CustomerSelectionContextCreationDenialReason,
        auditContext: CustomerSelectionAuditContext,
        userId: string | undefined,
        occurredAtMs: number
    ): IamCommandDenied {
        return new IamCommandDenied(
            reasonCode,
            this.auditEvents.contextCreationDenied({
                occurredAtMs,
                context: auditContext,
                ...(userId === undefined ? {} : { userId }),
                reasonCode,
            })
        );
    }

    private readNowMs(): number {
        const nowMs = this.clock.now() * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new TypeError('Customer-selection clock value is invalid.');
        }

        return nowMs;
    }
}

const parseCompletedLogin = (value: CompletedKeycloakHumanLogin | undefined): ParsedCompletedLogin | undefined => {
    if (value === undefined || value === null || typeof value !== 'object') {
        return undefined;
    }

    const evidence = value.verifiedAuthenticationEvidence;
    const proof = AuthenticationProofV1Schema.safeParse(evidence?.proof);
    const userId = parseSafeUserId(value.userId);

    if (
        userId === undefined ||
        typeof value.connectionId !== 'string' ||
        value.connectionId.length === 0 ||
        value.connectionId.length > 128 ||
        value.connectionId !== value.connectionId.trim() ||
        evidence === undefined ||
        evidence === null ||
        typeof evidence.issuer !== 'string' ||
        evidence.issuer.length === 0 ||
        typeof evidence.subject !== 'string' ||
        evidence.subject.length === 0 ||
        !Number.isSafeInteger(value.userSecurityEpoch) ||
        value.userSecurityEpoch < 0 ||
        !proof.success ||
        !Number.isSafeInteger(evidence.timestampPrecisionMs) ||
        evidence.timestampPrecisionMs < 1
    ) {
        return undefined;
    }

    return Object.freeze({
        connectionId: value.connectionId,
        userId,
        userSecurityEpoch: value.userSecurityEpoch,
        issuer: evidence.issuer,
        subject: evidence.subject,
        proof: Object.freeze(proof.data),
        timestampPrecisionMs: evidence.timestampPrecisionMs,
    });
};

const parseSafeUserId = (value: unknown): string | undefined =>
    typeof value === 'string' && value.length > 0 && value.length <= 128 && value === value.trim()
        ? value
        : undefined;

interface ParsedCompletedLogin {
    readonly connectionId: string;
    readonly userId: string;
    readonly userSecurityEpoch: number;
    readonly issuer: string;
    readonly subject: string;
    readonly proof: ReturnType<typeof AuthenticationProofV1Schema.parse>;
    readonly timestampPrecisionMs: number;
}
