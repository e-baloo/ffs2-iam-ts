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

import "reflect-metadata";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { MODULE_METADATA } from "@nestjs/common/constants";
import { describe, expect, it } from "vitest";
import { AppModule } from "../../../app.module";
import { buildIamOpenApiDocument } from "./IamOpenApiDocument";

const DOCUMENT_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../../../docs/openapi/iam.openapi.json",
);
const HTTP_METHODS = ["get", "post", "put", "patch", "delete"] as const;

const generate = (): string => `${JSON.stringify(buildIamOpenApiDocument(), null, 2)}\n`;

type Operation = {
  operationId: string;
  "x-iam-contract": string;
  "x-iam-authentication"?: string;
  security?: unknown;
};
type Document = { paths: Record<string, Record<string, Operation>> };

describe("generated IAM OpenAPI document (docs/openapi/iam.openapi.json)", () => {
  it("is up to date with the controllers and contracts (run with UPDATE_OPENAPI=1 to regenerate it)", () => {
    const generated = generate();

    if (process.env.UPDATE_OPENAPI === "1") {
      mkdirSync(dirname(DOCUMENT_PATH), { recursive: true });
      writeFileSync(DOCUMENT_PATH, generated);
    }

    expect(
      existsSync(DOCUMENT_PATH),
      "run the tests once with UPDATE_OPENAPI=1",
    ).toBe(true);
    expect(readFileSync(DOCUMENT_PATH, "utf8")).toBe(generated);
  });

  it("lists every registered route exactly once, each with a unique operation id", () => {
    const document = JSON.parse(generate()) as Document;
    const operations = Object.entries(document.paths).flatMap(
      ([path, methods]) =>
        Object.entries(methods).map(([method, operation]) => ({
          path,
          method,
          operation,
        })),
    );
    const routeCount = (
      Reflect.getMetadata(MODULE_METADATA.CONTROLLERS, AppModule) as readonly {
        prototype: object;
      }[]
    ).reduce(
      (count, controller) =>
        count +
        Object.getOwnPropertyNames(controller.prototype).filter((name) => {
          const handler = (controller.prototype as Record<string, unknown>)[
            name
          ];

          return (
            typeof handler === "function" &&
            Reflect.getMetadata("method", handler) !== undefined
          );
        }).length,
      0,
    );

    expect(operations).toHaveLength(routeCount);
    expect(
      new Set(operations.map((item) => item.operation.operationId)).size,
    ).toBe(operations.length);
    expect(
      operations.every((item) =>
        (HTTP_METHODS as readonly string[]).includes(item.method),
      ),
    ).toBe(true);
    expect(
      operations.every(
        (item) => item.path.startsWith("/") && !item.path.includes(":"),
      ),
    ).toBe(true);
  });

  it("names every path parameter, query parameter and JSON property in camelCase (ADR-085)", () => {
    // Names an external protocol fixes (for example OAuth's grant_type) would be listed here with their RFC.
    const PROTOCOL_FIXED_NAMES: readonly string[] = [
      // RFC 6749 §4.4.2 / §5.1 and RFC 8707 fix the token endpoint's names (ADR-091).
      "grant_type",
      "access_token",
      "token_type",
      "expires_in",
    ];
    const CAMEL_CASE = /^[a-z][a-zA-Z0-9]*$/;
    const names = new Set<string>();
    const collect = (value: unknown): void => {
      if (Array.isArray(value)) {
        value.forEach(collect);
      } else if (typeof value === "object" && value !== null) {
        const record = value as Record<string, unknown>;

        if (
          typeof record.properties === "object" &&
          record.properties !== null
        ) {
          Object.keys(record.properties).forEach((name) => names.add(name));
        }

        if (
          typeof record.name === "string" &&
          (record.in === "query" || record.in === "path")
        ) {
          names.add(record.name);
        }

        Object.values(record).forEach(collect);
      }
    };
    const document = JSON.parse(generate()) as Document;

    collect(document);
    Object.keys(document.paths).forEach((path) =>
      [...path.matchAll(/\{([^}]+)\}/g)].forEach((match) =>
        names.add(match[1] ?? ""),
      ),
    );

    expect(names.size).toBeGreaterThan(30);
    expect(
      [...names].filter(
        (name) =>
          !CAMEL_CASE.test(name) && !PROTOCOL_FIXED_NAMES.includes(name),
      ),
    ).toEqual([]);
  });

  it("documents patterns Swagger UI can sample, never the end-of-string lookahead", () => {
    const text = generate();

    expect(text).toContain('"pattern": "^[0-9a-f]{64}$"');
    expect(text).not.toContain("(?![\\\\s\\\\S])");
  });

  it("gives every documented pattern a short example that its own pattern accepts", () => {
    const patterned: { pattern: string; example?: unknown }[] = [];
    const collect = (value: unknown): void => {
      if (Array.isArray(value)) {
        value.forEach(collect);
      } else if (typeof value === "object" && value !== null) {
        const record = value as { pattern?: unknown; example?: unknown };

        if (typeof record.pattern === "string") {
          patterned.push({ pattern: record.pattern, example: record.example });
        }

        Object.values(record).forEach(collect);
      }
    };

    collect(JSON.parse(generate()));

    expect(patterned.length).toBeGreaterThan(50);

    for (const { pattern, example } of patterned) {
      expect(typeof example, pattern).toBe("string");
      expect((example as string).length, pattern).toBeLessThanOrEqual(64);
      expect(new RegExp(pattern).test(example as string), pattern).toBe(true);
    }
  });

  it("describes every operation from a runtime schema and states how each one authenticates", () => {
    const document = JSON.parse(generate()) as Document;
    const operations = Object.values(document.paths).flatMap((methods) =>
      Object.values(methods),
    );
    const described = operations.filter(
      (operation) => operation["x-iam-contract"] === "described",
    );
    const describedControllers = new Set(
      described.map((operation) => operation.operationId.split("_")[0]),
    );

    expect([...describedControllers].sort()).toEqual([
      "AdminMemberships",
      "AdminRoles",
      "CustomerSelection",
      "CustomerSession",
      "Health",
      "HumanLogin",
      "Jwks",
      "KeycloakBootstrap",
      "MachineToken",
      "Operator",
      "OperatorAuth",
      "OperatorAuthenticationConfiguration",
      "OperatorMachinePrincipal",
      "OperatorProvisioning",
      "OperatorRead",
      "OperatorRole",
    ]);
    expect(described).toHaveLength(operations.length);
    expect(operations).toHaveLength(71);
    // No route may be left with an authentication nobody wrote down.
    expect(
      operations.filter(
        (operation) =>
          operation["x-iam-authentication"] === undefined &&
          operation.security === undefined,
      ),
    ).toEqual([]);
    expect(
      operations.filter(
        (operation) =>
          operation["x-iam-authentication"] === "handled-in-controller" &&
          operation.security === undefined,
      ),
    ).toEqual([]);
  });

  it("never documents a secret field, a credential or a provider claim in any schema", () => {
    const text = generate();

    expect(text).not.toMatch(
      /client_secret|password|refresh_token|private_key/i,
    );
  });
});
