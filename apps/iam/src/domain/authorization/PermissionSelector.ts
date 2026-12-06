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

interface ParsedPermissionPath {
    readonly segments: readonly string[];
    readonly separators: readonly (':' | '.')[];
}

/**
 * Matches a role selector against one concrete catalog permission. The BC
 * owns the selector grammar; IAM preserves its `:`/`.` path shape and treats
 * every segment as opaque. Wildcards are accepted only in selector segments,
 * never in the BC namespace.
 */
export const permissionSelectorMatches = (selector: string, permissionId: string): boolean => {
    const parsedSelector = parsePermissionPath(selector);
    const parsedPermission = parsePermissionPath(permissionId);

    if (
        parsedSelector === undefined ||
        parsedPermission === undefined ||
        parsedSelector.segments.length !== parsedPermission.segments.length ||
        parsedSelector.separators.some((separator, index) => separator !== parsedPermission.separators[index])
    ) {
        return false;
    }

    const selectorNamespace = parsedSelector.segments[0];
    const permissionNamespace = parsedPermission.segments[0];

    if (
        selectorNamespace === undefined ||
        permissionNamespace === undefined ||
        selectorNamespace.includes('*') ||
        selectorNamespace !== permissionNamespace ||
        parsedPermission.segments.some(segment => segment.includes('*'))
    ) {
        return false;
    }

    for (let index = 1; index < parsedSelector.segments.length; index += 1) {
        const selectorSegment = parsedSelector.segments[index];
        const permissionSegment = parsedPermission.segments[index];

        if (selectorSegment === undefined || permissionSegment === undefined || !matchesSegment(selectorSegment, permissionSegment)) {
            return false;
        }
    }

    return true;
};

const matchesSegment = (selector: string, value: string): boolean => {
    if (selector === '*') {
        return value.length > 0;
    }

    if (!selector.includes('*')) {
        return selector === value;
    }

    if (!selector.endsWith('-*') || selector.indexOf('*') !== selector.length - 1) {
        return false;
    }

    const prefix = selector.slice(0, -1);

    return prefix.length > 1 && value.startsWith(prefix);
};

const parsePermissionPath = (value: string): ParsedPermissionPath | undefined => {
    if (value.length === 0) {
        return undefined;
    }

    const segments: string[] = [];
    const separators: (':' | '.')[] = [];
    let segmentStart = 0;

    for (let index = 0; index < value.length; index += 1) {
        const character = value[index];

        if (character !== ':' && character !== '.') {
            continue;
        }

        if (index === segmentStart) {
            return undefined;
        }

        segments.push(value.slice(segmentStart, index));
        separators.push(character);
        segmentStart = index + 1;
    }

    if (segmentStart === value.length) {
        return undefined;
    }

    segments.push(value.slice(segmentStart));

    return { segments, separators };
};
