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
import { AdminSampleApp } from './App';
import './styles.css';

const rootElement = document.getElementById('root');

if (rootElement === null) {
    throw new Error('The sample application root element is missing.');
}

createRoot(rootElement).render(
    <React.StrictMode>
        <AdminSampleApp />
    </React.StrictMode>
);
