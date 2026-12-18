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

import React from 'react';
import { createRoot } from 'react-dom/client';
import { createBrowserSessionCoordinator } from '@ffs2/iam-browser-client';
import { AdminSampleApp } from './App';
import { createAdminApi, createAdminClient } from './iam/AdminApi';
import { createIamApi } from './iam/IamApi';
import { RealSessionController } from './iam/RealSessionController';
import './styles.css';

const rootElement = document.getElementById('root');

if (rootElement === null) {
    throw new Error('The sample application root element is missing.');
}

/**
 * The real session needs Web Locks and BroadcastChannel (mandatory cross-tab refresh coordination). Without them
 * the page stays the simulated demo instead of refreshing uncoordinated, which would revoke the session.
 */
const createRealSession = (): RealSessionController | undefined => {
    try {
        return new RealSessionController({
            coordinator: createBrowserSessionCoordinator(),
            api: createIamApi(globalThis.fetch.bind(globalThis)),
            storage: window.localStorage,
            pathname: window.location.pathname,
            // Must match IAM_HUMAN_HTTP_SELECTION_PATH and IAM_HUMAN_HTTP_SIGNED_IN_PATH.
            selectionPath: import.meta.env.VITE_IAM_SELECTION_PATH ?? '/select-customer',
            signedInPath: import.meta.env.VITE_IAM_SIGNED_IN_PATH ?? '/',
            navigate: url => window.location.assign(url),
            replacePath: path => window.history.replaceState(null, '', path),
        });
    } catch {
        return undefined;
    }
};

const session = createRealSession();
const admin =
    session === undefined
        ? undefined
        : createAdminClient(createAdminApi(globalThis.fetch.bind(globalThis)), session.request);

createRoot(rootElement).render(
    <React.StrictMode>
        <AdminSampleApp {...(session === undefined ? {} : { session })} {...(admin === undefined ? {} : { admin })} />
    </React.StrictMode>
);
