import { describe, expect, it } from "vitest";

import { b64urlToBuffer, bufferToB64url, toCreationOptions, toRequestOptions } from "./webauthn";

describe("base64url", () => {
  it("round-trips bytes including padding cases", () => {
    for (const len of [0, 1, 2, 3, 31, 32]) {
      const bytes = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 251) % 256);
      const enc = bufferToB64url(bytes);
      expect(enc).not.toMatch(/[+/=]/);
      expect(new Uint8Array(b64urlToBuffer(enc))).toEqual(bytes);
    }
  });
});

describe("option conversion", () => {
  it("decodes challenge, user id and credential ids", () => {
    const opts = toCreationOptions({
      challenge: "AQID",
      rp: { id: "example.com", name: "ScriptRepo" },
      user: { id: "BAUG", name: "a@example.com", displayName: "A" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ id: "BwgJ", type: "public-key", transports: ["usb"] }],
    });
    expect(new Uint8Array(opts.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(opts.user.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]));
    const ex = opts.excludeCredentials![0];
    expect(new Uint8Array(ex.id as ArrayBuffer)).toEqual(new Uint8Array([7, 8, 9]));
    expect(ex.transports).toEqual(["usb"]);
  });

  it("handles request options without allowCredentials", () => {
    const opts = toRequestOptions({ challenge: "AQID", rpId: "example.com" });
    expect(opts.allowCredentials).toBeUndefined();
    expect(opts.rpId).toBe("example.com");
  });
});
