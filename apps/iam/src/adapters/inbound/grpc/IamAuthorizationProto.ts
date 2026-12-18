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

import { loadPackageDefinition, type GrpcObject, type ServiceClientConstructor, type ServiceDefinition } from '@grpc/grpc-js';
import { fromJSON } from '@grpc/proto-loader';
import protobuf from 'protobufjs';
import authorizationProto from '../../../contracts/grpc/iam/v1/authorization.proto?raw';

/**
 * A client constructor for `ffs2.iam.v1.IamAuthorization`, parsed from the versioned Protobuf contract that ships
 * inside the bundle (no file is read at runtime). Fields are camelCase, enums are their names and absent fields
 * are defaulted, so handlers never see `undefined` scalars. `.service` is the server-side definition; a business
 * BC's client is `new (loadIamAuthorizationClient())(address, credentials)`.
 */
export const loadIamAuthorizationClient = (): ServiceClientConstructor => {
    const { root } = protobuf.parse(authorizationProto, { keepCase: false });
    const definition = fromJSON(root.toJSON(), {
        keepCase: false,
        enums: String,
        defaults: true,
        oneofs: true,
        longs: String,
    });
    const iam = (loadPackageDefinition(definition) as GrpcObject).ffs2 as GrpcObject;

    return ((iam.iam as GrpcObject).v1 as GrpcObject).IamAuthorization as ServiceClientConstructor;
};

export const loadIamAuthorizationServiceDefinition = (): ServiceDefinition => loadIamAuthorizationClient().service;
