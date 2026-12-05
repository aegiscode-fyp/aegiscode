import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { InvalidInputError } from "../errors.js";
import { loadPathKey } from "./PathKey.js";

describe("loadPathKey", () => {
  it("uses AEGISCODE_PATH_KEY when it is set", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegiscode-key-"));
    expect(await loadPathKey(dir, "shared-team-secret-123")).toEqual({
      key: "shared-team-secret-123",
      from: "env",
      created: false,
    });
    await expect(loadPathKey(dir, "short")).rejects.toThrow(InvalidInputError);
  });

  it("otherwise creates a random key in .aegiscode once and reuses it", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegiscode-key-"));
    const first = await loadPathKey(dir);
    const second = await loadPathKey(dir);

    expect(first).toMatchObject({ from: "file", created: true, key: expect.stringMatching(/^[0-9a-f]{64}$/) });
    expect(second).toEqual({ ...first, created: false });
    const file = join(dir, ".aegiscode", "path-key");
    expect((await readFile(file, "utf8")).trim()).toBe(first.key);
    expect((await stat(file)).mode & 0o077).toBe(0);
  });
});
