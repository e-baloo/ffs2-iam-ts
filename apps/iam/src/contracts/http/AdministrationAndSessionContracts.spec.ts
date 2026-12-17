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

import { describe, expect, it } from "vitest";
import { parseMembershipDisplayLabel } from "../../domain/memberships";
import {
  EmptyObjectBodySchema,
  ROLE_ID_PATTERN,
  USER_ID_PATTERN,
} from "./CommonHttpContract";
import {
  MembershipLabelBodySchema,
  MembershipListQuerySchema,
} from "./CustomerAdministrationHttpContract";
import {
  ConfirmCustomerSelectionBodySchema,
  SwitchCustomerBodySchema,
} from "./SessionHttpContract";

describe("customer administration and session body contracts", () => {
  it("accepts exactly the label bodies the route accepts as a shape, leaving the length and text rules to the label parser", () => {
    for (const body of [
      { label: null },
      { label: "Alice" },
      { label: "Équipe — Paris" },
    ]) {
      expect(
        MembershipLabelBodySchema.safeParse(body).success,
        JSON.stringify(body),
      ).toBe(true);
    }

    for (const body of [
      {},
      { label: 1 },
      { label: undefined },
      { label: "a", extra: 1 },
      null,
      [],
      "label",
    ]) {
      expect(
        MembershipLabelBodySchema.safeParse(body).success,
        JSON.stringify(body),
      ).toBe(false);
    }

    // The schema documents 1 to 100 code points but does not enforce them: Zod counts UTF-16 units, the parser code points.
    const hundredEmoji = "😀".repeat(100);

    expect(parseMembershipDisplayLabel(hundredEmoji)).toBe(hundredEmoji);
    expect(
      MembershipLabelBodySchema.safeParse({ label: hundredEmoji }).success,
    ).toBe(true);
    expect(() => parseMembershipDisplayLabel("")).toThrow();
  });

  it("takes empty-object bodies, a switch target and an optional selection target strictly", () => {
    expect(EmptyObjectBodySchema.safeParse({}).success).toBe(true);

    for (const body of [{ a: 1 }, [], null, "x"]) {
      expect(
        EmptyObjectBodySchema.safeParse(body).success,
        JSON.stringify(body),
      ).toBe(false);
    }

    expect(
      SwitchCustomerBodySchema.safeParse({ customerId: "1000000001" }).success,
    ).toBe(true);
    expect(
      SwitchCustomerBodySchema.safeParse({ customerId: "x".repeat(64) })
        .success,
    ).toBe(true);

    for (const body of [
      {},
      { customerId: "" },
      { customerId: "x".repeat(65) },
      { customerId: 1 },
      { customerId: "a", b: 1 },
    ]) {
      expect(
        SwitchCustomerBodySchema.safeParse(body).success,
        JSON.stringify(body),
      ).toBe(false);
    }

    expect(ConfirmCustomerSelectionBodySchema.safeParse({}).success).toBe(true);
    expect(
      ConfirmCustomerSelectionBodySchema.safeParse({ customerId: "1000000001" })
        .success,
    ).toBe(true);

    for (const body of [
      { customerId: "" },
      { customerId: 1 },
      { customerId: "a", b: 1 },
      null,
      [],
    ]) {
      expect(
        ConfirmCustomerSelectionBodySchema.safeParse(body).success,
        JSON.stringify(body),
      ).toBe(false);
    }
  });

  it("documents the label search with its code-point bounds and keeps the paging parameters", () => {
    expect(
      MembershipListQuerySchema.safeParse({ q: "al", page: "2" }).success,
    ).toBe(true);
    expect(MembershipListQuerySchema.safeParse({ q: "a" }).success).toBe(false);
    expect(MembershipListQuerySchema.safeParse({ other: "x" }).success).toBe(
      false,
    );
  });

  it("keeps the role id of an administrative path identical to the User id shape", () => {
    expect(ROLE_ID_PATTERN.source).toBe(USER_ID_PATTERN.source);
  });
});
