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
import { buildOpenApiDocument } from "./OpenApiDocumentBuilder";

const DOCUMENT_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../../../docs/openapi/iam.openapi.json",
);
const HTTP_METHODS = ["get", "post", "put", "patch", "delete"] as const;

const generate = (): string => {
  const controllers = Reflect.getMetadata(
    MODULE_METADATA.CONTROLLERS,
    AppModule,
  ) as Parameters<typeof buildOpenApiDocument>[0];

  return `${JSON.stringify(
    buildOpenApiDocument(controllers, {
      title: "IAM HTTP API",
      version: "0.0.0-draft",
      description:
        "Generated from the Nest controllers and the Zod contracts attached with @ApiContract; do not edit by hand. " +
        "Operations marked x-iam-contract: metadata-only list the route and its authentication but no body or answer, " +
        "because no runtime schema backs one yet. Not served by IAM: the public /openapi.json route and Swagger UI are not frozen.",
    }),
    null,
    2,
  )}\n`;
};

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
      "KeycloakBootstrap",
      "Operator",
      "OperatorAuth",
      "OperatorMachinePrincipal",
      "OperatorRead",
      "OperatorRole",
    ]);
    expect(described).toHaveLength(operations.length);
    expect(operations).toHaveLength(61);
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
