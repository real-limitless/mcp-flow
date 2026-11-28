import QRCode from "qrcode";

/**
 * Render an otpauth:// URI as an offline SVG data URL suitable for `<img src>`
 * under `img-src 'self' data:`. Uses a high-contrast light quiet zone so dark
 * UI themes stay reliably scannable on phone cameras.
 */
export async function otpauthQrDataUrl(uri: string): Promise<string> {
  const value = String(uri ?? "").trim();
  if (!value) throw new Error("otpauth uri required");
  const svg = await QRCode.toString(value, {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 220,
    color: {
      dark: "#080b12",
      light: "#ffffff",
    },
  });
  return `data:image/svg+xml;base64,${Buffer.from(svg, "utf8").toString("base64")}`;
}
