import { readFile, stat } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";

const MAX_FILE_BYTES = 2 * 1024 * 1024;

/**
 * Lines of the project's source files that have findings, read locally so a finding's
 * fingerprint can hash the code it points at. The text itself never leaves this object:
 * only digests are handed out.
 */
export class SourceLines {
  static readonly none = new SourceLines(new Map());

  private constructor(private readonly files: ReadonlyMap<string, readonly string[]>) {}

  /** Reads the given project-relative files under projectDir; unreadable files are skipped. */
  static async load(projectDir: string, files: readonly string[]): Promise<SourceLines> {
    const root = resolve(projectDir);
    const loaded = new Map<string, string[]>();
    for (const file of new Set(files)) {
      const absolute = resolve(root, file);
      const inside = relative(root, absolute);
      if (inside === "" || inside.startsWith("..") || inside.startsWith(sep)) continue;
      try {
        if ((await stat(absolute)).size > MAX_FILE_BYTES) continue;
        loaded.set(file, (await readFile(absolute, "utf8")).split(/\r?\n/));
      } catch {
        // Deleted or unreadable since the scan: the fingerprint falls back to the line number.
      }
    }
    return new SourceLines(loaded);
  }

  /** For tests and callers that already hold the text. */
  static fromText(files: Record<string, string>): SourceLines {
    return new SourceLines(new Map(Object.entries(files).map(([file, text]) => [file, text.split(/\r?\n/)])));
  }

  /**
   * The code on a line with all whitespace removed, and how many earlier lines of the same
   * file have exactly the same code (so two identical lines get different identities).
   * undefined when the file or line is not available.
   */
  codeAt(file: string, line: number): { code: string; occurrence: number } | undefined {
    const lines = this.files.get(file);
    const text = lines?.[line - 1];
    if (lines === undefined || text === undefined) return undefined;
    const code = normalize(text);
    if (code === "") return undefined;
    let occurrence = 0;
    for (let i = 0; i < line - 1; i++) if (normalize(lines[i]!) === code) occurrence++;
    return { code, occurrence };
  }
}

function normalize(text: string): string {
  return text.replace(/\s+/g, "");
}
