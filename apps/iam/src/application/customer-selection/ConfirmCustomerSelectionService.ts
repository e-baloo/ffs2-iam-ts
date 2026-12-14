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

import { parseCustomerId, type CustomerId } from '../../domain/identifiers';
import { createSessionDeadlinePlan, type SessionDurationProfile, type UnixTimestampSeconds } from '../../domain/durations';
import { AuthenticationProofV1Schema, isAuthenticationProofFreshAt } from '../authentication/AuthenticationProof';
import { resolveCustomerSessionDurationProfile } from '../configuration/DurationConfiguration';
import { IamCommandDenied, executeAuditedCommand } from '../commands/executeAuditedCommand';
import type { CustomerSelectionAuditContext, CustomerSelectionAuditEventFactoryPort } from '../ports/CustomerSelectionAuditEventFactoryPort';
import type { CustomerSelectionContext } from '../ports/CustomerSelectionRepositoryPort';
import type { CustomerSessionAuditEventFactoryPort } from '../ports/CustomerSessionAuditEventFactoryPort';
import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { CustomerAccessTokenPort } from '../ports/CustomerAccessTokenPort';
import type { ClockPort } from '../ports/ClockPort';
import type { DurationParserPort } from '../ports/DurationParserPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { RefreshCredentialPort } from '../ports/RefreshCredentialPort';
import type { SelectionCredentialPort } from '../ports/SelectionCredentialPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import type { CustomerSelectionOption } from '../ports/CustomerSelectionRepositoryPort';
import type { NumberedPage } from '../ports/OrganizationDirectoryPort';
import { parseUuidV7 } from '../../types/UuidV7';

const SELECTION_ASSURANCE_PROFILE = 'webauthn_uv_v1' as const;
const AUTO_SELECTION_PAGE_SIZE = 25;

export interface ConfirmCustomerSelectionCommand {
    /** Opaque ticket cookie value; never included in an error or audit event. */
    readonly ticket: string;
    /** Independent browser-binding cookie value; never included in an error or audit event. */
    readonly browserBindingToken: string;
    /** Omit only for automatic confirmation when the current eligible set contains exactly one customer. */
    readonly customerId?: string;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
}

export type ConfirmCustomerSelectionResult =
    | Readonly<{
          status: 'confirmed';
          value: Readonly<{
              accessToken: string;
              accessTokenExpiresAtMs: number;
              sessionId: string;
              refreshCredential: string;
              refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{ status: 'selection-required'; options: NumberedPage<CustomerSelectionOption> }>
    | Readonly<{ status: 'denied'; reasonCode: string; auditPersisted: boolean }>;

type PreflightResult =
    | Readonly<{ kind: 'ready'; customerId: CustomerId; context: CustomerSelectionContext }>
    | Readonly<{ kind: 'selection-required'; options: NumberedPage<CustomerSelectionOption> }>;

type ConfirmationCompletion =
    | Readonly<{
          kind: 'confirmed';
          value: Readonly<{
              accessToken: string;
              accessTokenExpiresAtMs: number;
              sessionId: string;
              refreshCredential: string;
              refreshCredentialExpiresAtMs: number;
          }>;
      }>
    | Readonly<{ kind: 'selection-required'; options: NumberedPage<CustomerSelectionOption> }>;

/**
 * Internally confirms a current customer choice, signs its IAM access token,
 * and creates its session and initial refresh family atomically with both
 * success audit events. Automatic confirmation rechecks that exactly one
 * customer remains eligible before consuming the context. This does not verify
 * OIDC provider evidence, authenticate its caller, or expose an HTTP endpoint.
 */
export class ConfirmCustomerSelectionService {
    constructor(
        private readonly unitOfWork: IamUnitOfWorkPort,
        private readonly credentials: SelectionCredentialPort,
        private readonly refreshCredentials: RefreshCredentialPort,
        private readonly config: CustomerConfigPort,
        private readonly durationParser: DurationParserPort,
        private readonly accessTokens: CustomerAccessTokenPort,
        private readonly clock: ClockPort,
        private readonly uuidV7: UuidV7Port,
        private readonly selectionAuditEvents: CustomerSelectionAuditEventFactoryPort,
        private readonly sessionAuditEvents: CustomerSessionAuditEventFactoryPort,
        private readonly clockUncertaintyMs: number
    ) {
        if (!Number.isSafeInteger(clockUncertaintyMs) || clockUncertaintyMs < 0) {
            throw new RangeError('Provider clock uncertainty must be a non-negative safe integer.');
        }
    }

    async execute(command: ConfirmCustomerSelectionCommand): Promise<ConfirmCustomerSelectionResult> {
        let ticketDigest;
        let browserBindingDigest;

        try {
            ticketDigest = this.credentials.digest(command.ticket);
            browserBindingDigest = this.credentials.digest(command.browserBindingToken);
        } catch (error) {
            if (!(error instanceof TypeError)) {
                throw error;
            }

            return this.recordUnavailable(command.auditContext);
        }

        const preflight = executeAuditedCommand<IamTransactionPort, PreflightResult>(this.unitOfWork, transaction => {
            const { nowMs } = this.readNow();
            const context = transaction.customerSelection.findPendingContext({
                ticketDigest,
                browserBindingDigest,
                nowMs,
            });

            if (context === undefined) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.selectionAuditEvents.confirmationDenied({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            if (
                !isAuthenticationProofFreshAt(context.authenticationEvidence.proof, nowMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: context.authenticationEvidence.timestampPrecisionMs,
                })
            ) {
                throw this.confirmationDenied(context, command.auditContext, nowMs, 'selection-context-unavailable');
            }

            if (command.customerId === undefined) {
                const options = transaction.customerSelection.listEligibleCustomers({
                    userId: context.userId,
                    issuer: context.issuer,
                    subject: context.subject,
                    connectionId: context.connectionId,
                    assuranceProfile: SELECTION_ASSURANCE_PROFILE,
                    page: 1,
                    pageSize: AUTO_SELECTION_PAGE_SIZE,
                });

                if (options.pagination.total_items > 1) {
                    return { value: Object.freeze({ kind: 'selection-required' as const, options }) };
                }

                const onlyOption = options.items[0];

                if (options.pagination.total_items === 0 || options.items.length !== 1 || onlyOption === undefined) {
                    throw this.confirmationDenied(context, command.auditContext, nowMs, 'customer-not-eligible');
                }

                const customerId = onlyOption.id;

                if (!this.isEligibleCustomer(transaction, context, customerId)) {
                    throw this.confirmationDenied(context, command.auditContext, nowMs, 'customer-not-eligible');
                }

                return { value: Object.freeze({ kind: 'ready' as const, customerId, context }) };
            }

            const customerId = safeParseCustomerId(command.customerId);

            if (customerId === undefined) {
                throw this.confirmationDenied(context, command.auditContext, nowMs, 'invalid-command');
            }

            if (!this.isEligibleCustomer(transaction, context, customerId)) {
                throw this.confirmationDenied(context, command.auditContext, nowMs, 'customer-not-eligible');
            }

            return { value: Object.freeze({ kind: 'ready' as const, customerId, context }) };
        });

        if (preflight.status === 'denied') {
            return Object.freeze({
                status: 'denied',
                reasonCode: preflight.reasonCode,
                auditPersisted: preflight.auditPersisted,
            });
        }

        if (preflight.value.kind === 'selection-required') {
            return Object.freeze({ status: 'selection-required', options: preflight.value.options });
        }

        const { customerId, context: preflightContext } = preflight.value;
        const durationReference = this.readNow().nowSeconds;
        const durationProfile = await resolveCustomerSessionDurationProfile(
            this.config,
            this.durationParser,
            customerId,
            durationReference
        );
        const sessionId = parseUuidV7(this.uuidV7.generate());
        const tokenIssuedAtSeconds = this.readNow().nowSeconds;
        const tokenDeadlines = createSessionDeadlinePlan(tokenIssuedAtSeconds, durationProfile);
        const accessTokenExpiresAtMs = tokenDeadlines.jwtExpiresAt * 1_000;

        if (!Number.isSafeInteger(accessTokenExpiresAtMs)) {
            throw new RangeError('Resolved customer access-token deadline is invalid.');
        }

        const accessToken = await this.accessTokens.issueCustomerAccessToken({
            userId: preflightContext.userId,
            sessionId,
            customerId,
            userSecurityEpoch: preflightContext.userSecurityEpoch,
            issuedAtSeconds: tokenIssuedAtSeconds,
            notBeforeSeconds: tokenIssuedAtSeconds,
            expiresAtSeconds: tokenDeadlines.jwtExpiresAt,
        });

        if (typeof accessToken !== 'string' || accessToken.length === 0 || accessToken.length > 16_384) {
            throw new TypeError('IAM access-token signer returned an invalid token.');
        }

        const familyId = parseUuidV7(this.uuidV7.generate());
        const initialRefreshCredential = this.refreshCredentials.issue();

        const completion = executeAuditedCommand<IamTransactionPort, ConfirmationCompletion>(this.unitOfWork, transaction => {
            const { nowSeconds, nowMs } = this.readNow();
            const context = transaction.customerSelection.findPendingContext({
                ticketDigest,
                browserBindingDigest,
                nowMs,
            });

            if (context === undefined || context.contextId !== preflightContext.contextId) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.selectionAuditEvents.confirmationDenied({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            if (
                !isAuthenticationProofFreshAt(context.authenticationEvidence.proof, nowMs, {
                    clockUncertaintyMs: this.clockUncertaintyMs,
                    timestampPrecisionMs: context.authenticationEvidence.timestampPrecisionMs,
                })
            ) {
                throw this.confirmationDenied(context, command.auditContext, nowMs, 'selection-context-unavailable');
            }

            if (command.customerId === undefined) {
                const currentOptions = transaction.customerSelection.listEligibleCustomers({
                    userId: context.userId,
                    issuer: context.issuer,
                    subject: context.subject,
                    connectionId: context.connectionId,
                    assuranceProfile: SELECTION_ASSURANCE_PROFILE,
                    page: 1,
                    pageSize: AUTO_SELECTION_PAGE_SIZE,
                });

                if (currentOptions.pagination.total_items > 1) {
                    return {
                        value: Object.freeze({
                            kind: 'selection-required' as const,
                            options: currentOptions,
                        }),
                    };
                }

                if (
                    currentOptions.pagination.total_items !== 1 ||
                    currentOptions.items.length !== 1 ||
                    currentOptions.items[0]?.id !== customerId
                ) {
                    throw this.confirmationDenied(context, command.auditContext, nowMs, 'customer-not-eligible');
                }
            }

            if (!this.isEligibleCustomer(transaction, context, customerId)) {
                throw this.confirmationDenied(context, command.auditContext, nowMs, 'customer-not-eligible');
            }

            const confirmedContext = transaction.customerSelection.finishPendingContext({
                ticketDigest,
                browserBindingDigest,
                nowMs,
                outcome: 'confirmed',
            });

            if (confirmedContext === undefined || confirmedContext.contextId !== preflightContext.contextId) {
                throw new IamCommandDenied(
                    'selection-context-unavailable',
                    this.selectionAuditEvents.confirmationDenied({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        reasonCode: 'selection-context-unavailable',
                    })
                );
            }

            const deadlines = createSessionDeadlinePlan(nowSeconds, durationProfile);
            const finalJwtExpiresAtMs = deadlines.jwtExpiresAt * 1_000;
            const absoluteExpiresAtMs = deadlines.absoluteExpiresAt * 1_000;
            const idleTimeoutMs = (deadlines.idleExpiresAt - nowSeconds) * 1_000;
            const refreshLifetimeMs = (deadlines.refreshExpiresAt - nowSeconds) * 1_000;

            const sessionAuditContext = Object.freeze({
                ...command.auditContext,
                actor: Object.freeze({ kind: 'user' as const, id: context.userId }),
            });

            if (
                !Number.isSafeInteger(finalJwtExpiresAtMs) ||
                !Number.isSafeInteger(absoluteExpiresAtMs) ||
                !Number.isSafeInteger(idleTimeoutMs) ||
                idleTimeoutMs < 1 ||
                !Number.isSafeInteger(refreshLifetimeMs) ||
                refreshLifetimeMs < 1
            ) {
                throw new RangeError('Resolved customer session deadlines are invalid.');
            }

            if (
                tokenIssuedAtSeconds > nowSeconds ||
                accessTokenExpiresAtMs <= nowMs ||
                accessTokenExpiresAtMs > finalJwtExpiresAtMs
            ) {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.sessionAuditEvents.customerSessionCreationDenied({
                        userId: context.userId,
                        customerId,
                        occurredAtMs: nowMs,
                        context: sessionAuditContext,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            const createdSession = transaction.sessions.createCustomerSession({
                sessionId,
                userId: context.userId,
                customerId,
                createdAtMs: nowMs,
                idleTimeoutMs,
                absoluteExpiresAtMs,
                authenticationEvidence: {
                    proof: AuthenticationProofV1Schema.parse(context.authenticationEvidence.proof),
                    timestampPrecisionMs: context.authenticationEvidence.timestampPrecisionMs,
                },
            });

            if (!createdSession) {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.sessionAuditEvents.customerSessionCreationDenied({
                        userId: context.userId,
                        customerId,
                        occurredAtMs: nowMs,
                        context: sessionAuditContext,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            const refreshFamily = transaction.sessions.createCustomerRefreshFamily({
                familyId,
                sessionId,
                initialCredentialDigest: initialRefreshCredential.digest,
                nowMs,
                credentialLifetimeMs: refreshLifetimeMs,
            });

            if (refreshFamily.status !== 'created') {
                throw new IamCommandDenied(
                    'customer-session-creation-unavailable',
                    this.sessionAuditEvents.customerSessionCreationDenied({
                        userId: context.userId,
                        customerId,
                        occurredAtMs: nowMs,
                        context: sessionAuditContext,
                        reasonCode: 'customer-session-creation-unavailable',
                    })
                );
            }

            return {
                value: Object.freeze({
                    kind: 'confirmed' as const,
                    value: Object.freeze({
                        accessToken,
                        accessTokenExpiresAtMs,
                        sessionId,
                        refreshCredential: initialRefreshCredential.value,
                        refreshCredentialExpiresAtMs: refreshFamily.credentialExpiresAtMs,
                    }),
                }),
                auditEvents: [
                    this.selectionAuditEvents.confirmed({
                        occurredAtMs: nowMs,
                        context: command.auditContext,
                        userId: context.userId,
                        contextId: context.contextId,
                        customerId,
                    }),
                    this.sessionAuditEvents.customerSessionCreated({
                        userId: context.userId,
                        customerId,
                        occurredAtMs: nowMs,
                        context: sessionAuditContext,
                    }),
                ],
            };
        });

        if (completion.status === 'denied') {
            return Object.freeze({
                status: 'denied' as const,
                reasonCode: completion.reasonCode,
                auditPersisted: completion.auditPersisted,
            });
        }

        return completion.value.kind === 'selection-required'
            ? Object.freeze({ status: 'selection-required' as const, options: completion.value.options })
            : Object.freeze({ status: 'confirmed' as const, value: completion.value.value });
    }

    private isEligibleCustomer(
        transaction: IamTransactionPort,
        context: CustomerSelectionContext,
        customerId: CustomerId
    ): boolean {
        return transaction.customerSelection.isEligibleCustomer({
            userId: context.userId,
            issuer: context.issuer,
            subject: context.subject,
            connectionId: context.connectionId,
            assuranceProfile: SELECTION_ASSURANCE_PROFILE,
            customerId,
        });
    }

    private confirmationDenied(
        context: CustomerSelectionContext,
        auditContext: CustomerSelectionAuditContext,
        occurredAtMs: number,
        reasonCode: 'selection-context-unavailable' | 'customer-not-eligible' | 'invalid-command'
    ): IamCommandDenied {
        return new IamCommandDenied(
            reasonCode,
            this.selectionAuditEvents.confirmationDenied({
                occurredAtMs,
                context: auditContext,
                userId: context.userId,
                contextId: context.contextId,
                reasonCode,
            })
        );
    }

    private recordUnavailable(auditContext: CustomerSelectionAuditContext): ConfirmCustomerSelectionResult {
        const result = executeAuditedCommand(this.unitOfWork, () => {
            const { nowMs } = this.readNow();

            throw new IamCommandDenied(
                'selection-context-unavailable',
                this.selectionAuditEvents.confirmationDenied({
                    occurredAtMs: nowMs,
                    context: auditContext,
                    reasonCode: 'selection-context-unavailable',
                })
            );
        });

        if (result.status !== 'denied') {
            throw new Error('Selection-context denial unexpectedly completed.');
        }

        return Object.freeze({
            status: 'denied',
            reasonCode: result.reasonCode,
            auditPersisted: result.auditPersisted,
        });
    }

    private readNow(): Readonly<{ nowSeconds: UnixTimestampSeconds; nowMs: number }> {
        const nowSeconds = this.clock.now();
        const nowMs = nowSeconds * 1_000;

        if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
            throw new RangeError('Customer-selection clock value is invalid.');
        }

        return Object.freeze({ nowSeconds, nowMs });
    }
}

const safeParseCustomerId = (value: string): CustomerId | undefined => {
    try {
        return parseCustomerId(value);
    } catch {
        return undefined;
    }
};
