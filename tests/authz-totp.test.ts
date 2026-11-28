import { describe, expect, it } from "vitest";
import { otpauthQrDataUrl } from "../src/authz/qr.js";
import { fromBase32, generateTotpSecret, otpauthUrl, totpCode, verifyTotp } from "../src/authz/totp.js";

describe("totp", () => {
  it("generates 6-digit codes and verifies with ±1 window", () => {
    const { raw, base32 } = generateTotpSecret();
    expect(base32.length).toBeGreaterThan(10);
    const at = Date.UTC(2026, 0, 1, 0, 0, 0);
    const code = totpCode(raw, at);
    expect(code).toMatch(/^\d{6}$/);
    expect(verifyTotp(raw, code, { atMs: at })).toBe(true);
    expect(verifyTotp(raw, code, { atMs: at + 30_000 })).toBe(true);
    expect(verifyTotp(raw, code, { atMs: at + 90_000 })).toBe(false);
    expect(verifyTotp(fromBase32(base32), code, { atMs: at })).toBe(true);
    expect(verifyTotp(raw, "000000", { atMs: at })).toBe(false);
    expect(verifyTotp(raw, "12", { atMs: at })).toBe(false);
  });

  it("renders otpauth URI as an offline SVG data URL with light quiet zone", async () => {
    const { base32 } = generateTotpSecret();
    const uri = otpauthUrl({ issuer: "mcp-flow", account: "chen@example.com", base32 });
    const dataUrl = await otpauthQrDataUrl(uri);
    expect(dataUrl.startsWith("data:image/svg+xml;base64,")).toBe(true);
    const svg = Buffer.from(dataUrl.slice("data:image/svg+xml;base64,".length), "base64").toString("utf8");
    expect(svg).toContain("<svg");
    expect(svg).toContain("</svg>");
    expect(svg).toContain("#ffffff");
    expect(svg).toContain("#080b12");
    await expect(otpauthQrDataUrl("   ")).rejects.toThrow(/otpauth uri required/);
  });
});
