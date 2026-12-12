import { describe, expect, test } from "bun:test";
import { accessIncludesAllowed, planAccessPolicyReconcile } from "./lib/cloudflare-access.js";
import { emailPrincipals } from "./lib/cloudflare-local.js";

describe("accessIncludesAllowed", () => {
  test("policy with email_domain fails verify", () => {
    const policies = [
      {
        decision: "allow",
        include: [
          { email_domain: { domain: "example.com" } },
          { email: { email: "alice@example.com" } },
        ],
      },
    ];
    expect(accessIncludesAllowed(policies, ["alice@example.com"])).toBe(false);
  });

  test("allowlist emails-only policy passes", () => {
    const policies = [
      {
        decision: "allow",
        include: [
          { email: { email: "alice@example.com" } },
          { email: { email: "bob@example.com" } },
        ],
      },
    ];
    expect(accessIncludesAllowed(policies, ["alice@example.com", "bob@example.com"])).toBe(true);
  });

  test("everyone include fails", () => {
    const policies = [{ decision: "allow", include: [{ everyone: {} }] }];
    expect(accessIncludesAllowed(policies, ["alice@example.com"])).toBe(false);
  });

  test("extra email not in configured list fails", () => {
    const policies = [
      {
        decision: "allow",
        include: [{ email: { email: "eve@example.com" } }],
      },
    ];
    expect(accessIncludesAllowed(policies, ["alice@example.com"])).toBe(false);
  });
});

describe("planAccessPolicyReconcile", () => {
  test("updates primary allow and deletes surplus allow policies", () => {
    const plan = planAccessPolicyReconcile(
      [
        { id: "p1", name: "allow-company", decision: "allow", precedence: 1, include: [{ email_domain: { domain: "example.com" } }] },
        { id: "p2", name: "legacy-everyone", decision: "allow", precedence: 2, include: [{ everyone: {} }] },
        { id: "p3", name: "deny-bots", decision: "deny", precedence: 3, include: [{ everyone: {} }] },
      ],
      ["alice@example.com"],
      "",
    );
    expect(plan.primaryId).toBe("p1");
    expect(plan.deleteIds).toEqual(["p2"]);
    expect(plan.body.include).toEqual([{ email: { email: "alice@example.com" } }]);
  });
});

describe("emailPrincipals multi-company namespace", () => {
  test("principals include company prefix", () => {
    const lines = emailPrincipals(["alice@example.com", "bob@example.com"], { companySlug: "acme" });
    expect(lines).toContain("acme:alice");
    expect(lines).toContain("acme:bob");
    expect(lines).toContain("alice@example.com");
    expect(lines).toContain("bob@example.com");
    expect(lines).not.toContain("alice");
    expect(lines).not.toContain("bob");
  });

  test("two companies same local-part do not produce identical principal lines", () => {
    const a = emailPrincipals(["alice@example.com"], { companySlug: "acme" });
    const b = emailPrincipals(["alice@example.org"], { companySlug: "otherco" });
    expect(a).toContain("acme:alice");
    expect(b).toContain("otherco:alice");
    expect(a).toContain("alice@example.com");
    expect(b).toContain("alice@example.org");
    expect(new Set([...a, ...b]).size).toBe(a.length + b.length);
  });

  test("refuses missing companySlug", () => {
    expect(() => emailPrincipals(["alice@example.com"], {})).toThrow(/companySlug/i);
  });
});
