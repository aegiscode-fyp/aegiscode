import { randomBytes } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { InvalidInputError } from "../errors.js";

export interface PathKey {
  key: string;
  /** "env": AEGISCODE_PATH_KEY; "file": <project>/.aegiscode/path-key. */
  from: "env" | "file";
  /** True when the key file was just created. */
  created: boolean;
}

const MIN_LENGTH = 16;

/**
 * The secret for strict mode (--redact-paths) HMACs. Everyone who uploads to the same project
 * (developers and CI) must use the same key, or the same file gets a different hash: share it
 * as AEGISCODE_PATH_KEY (a CI secret). Without it, a random key is created in .aegiscode/,
 * which only gives stable hashes from this computer. The key is never sent.
 */
export async function loadPathKey(projectDir: string, envKey?: string): Promise<PathKey> {
  const fromEnv = envKey?.trim();
  if (fromEnv) {
    if (fromEnv.length < MIN_LENGTH) {
      throw new InvalidInputError(`AEGISCODE_PATH_KEY must be at least ${MIN_LENGTH} characters long.`);
    }
    return { key: fromEnv, from: "env", created: false };
  }
  const file = join(projectDir, ".aegiscode", "path-key");
  try {
    const key = (await readFile(file, "utf8")).trim();
    if (key.length >= MIN_LENGTH) return { key, from: "file", created: false };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const key = randomBytes(32).toString("hex");
  await mkdir(join(projectDir, ".aegiscode"), { recursive: true });
  await writeFile(file, `${key}\n`, { encoding: "utf8", mode: 0o600 });
  return { key, from: "file", created: true };
}
