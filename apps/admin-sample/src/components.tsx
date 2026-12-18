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

import type { ReactElement } from 'react';

export const StatCard = ({ label, value, detail, icon, tone }: { readonly label: string; readonly value: string; readonly detail: string; readonly icon: string; readonly tone: string }): ReactElement => (
    <article className="stat-card">
        <div className={`stat-icon stat-icon-${tone}`} aria-hidden="true">{icon}</div>
        <span className="stat-label">{label}</span>
        <strong className="stat-value">{value}</strong>
        <span className="stat-detail">{detail}</span>
    </article>
);

export const PanelHeading = ({ title, subtitle, action, onAction }: { readonly title: string; readonly subtitle: string; readonly action?: string; readonly onAction?: () => void }): ReactElement => (
    <div className="panel-heading">
        <div><h2>{title}</h2><p>{subtitle}</p></div>
        {action !== undefined && onAction !== undefined && <button className="text-button" type="button" onClick={onAction}>{action}<span aria-hidden="true"> →</span></button>}
    </div>
);

export const StatusPill = ({ status }: { readonly status: string }): ReactElement => (
    <span className={`table-status ${status === 'Actif' ? 'status-active' : status === 'Suspendu' ? 'status-suspended' : 'status-pending'}`}><span />{status}</span>
);
