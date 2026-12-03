import { describe, expect, it } from "vitest";
import { findingAssetHost } from "./findingAsset";

describe("findingAssetHost", () => {
  it("strips a technology/breach/IP label back to the host", () => {
    expect(findingAssetHost("app.example.com (nginx)")).toBe("app.example.com");
    expect(findingAssetHost("app.example.com (jQuery 1.12.4)")).toBe("app.example.com");
    expect(findingAssetHost("app.example.com (2001:db8::10)")).toBe("app.example.com");
  });

  it("leaves a bare hostname and other asset shapes unchanged", () => {
    expect(findingAssetHost("app.example.com")).toBe("app.example.com");
    expect(findingAssetHost("app.example.com:9200")).toBe("app.example.com:9200");
    expect(findingAssetHost("app.example.com: sid")).toBe("app.example.com: sid");
  });
});
