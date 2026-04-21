import { describe, expect, it } from "vitest";

import {
  BundleMalformedError,
  loadBundledReleaseRoot,
  parseReleaseRoot,
} from "../src/index.js";

describe("releaseRoot", () => {
  it("parses a hex key with comments", () => {
    const text = "# comment\n# another\n" + "00".repeat(32) + "\n";
    const key = parseReleaseRoot(text);
    expect(key.asymmetricKeyType).toBe("ed25519");
  });

  it("rejects non-hex content", () => {
    expect(() => parseReleaseRoot("not hex at all")).toThrow(
      BundleMalformedError,
    );
  });

  it("rejects wrong length", () => {
    expect(() => parseReleaseRoot("ab".repeat(16))).toThrow(
      BundleMalformedError,
    );
  });

  it("loads the bundled placeholder", () => {
    const key = loadBundledReleaseRoot();
    expect(key.asymmetricKeyType).toBe("ed25519");
  });
});
