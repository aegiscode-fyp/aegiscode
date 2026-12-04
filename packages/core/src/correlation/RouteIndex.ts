import { readFile, stat } from "node:fs/promises";
import { dirname, relative, resolve, sep } from "node:path";

/** The lines of one route handler in the project's source. */
export interface RouteHandler {
  /** Route path as written in the code, e.g. "/users/:id". */
  path: string;
  /** Project-relative file, the same form SAST findings use. */
  file: string;
  startLine: number;
  /** Last line before the next route in the same file, or the end of the file. */
  endLine: number;
  /** Identifiers used in the handler, to check that it reads the attacked parameter. */
  words: ReadonlySet<string>;
}

/** Route path literal: starts with "/", no spaces, quotes or template parts. */
const PATH = String.raw`(\/[\w\-.~:*/]*)`;

/**
 * Three common ways JavaScript servers declare a route, matched per line:
 *   app.get("/products", ...)   router.post('/users/:id', ...)   fastify.route("/x")
 *   "/products": (req, res) => ...           (object of handlers keyed by path)
 *   if (pathname === "/products")   case "/products":
 * Deterministic text rules only (NFR-22); no code is executed.
 */
const ROUTE_PATTERNS = [
  new RegExp(String.raw`\.(?:get|post|put|patch|delete|head|options|all|route)\s*\(\s*(['"\x60])${PATH}\1`),
  new RegExp(String.raw`^\s*(['"])${PATH}\1\s*:`),
  new RegExp(String.raw`(?:===?|\bcase)\s*(['"])${PATH}\1`),
];

const MAX_FILE_BYTES = 2 * 1024 * 1024;

/**
 * Maps a URL path to the route handlers that serve it, so a DAST finding on a URL can be
 * matched with SAST findings inside the handler's code. Only built from files that already
 * have SAST findings, and only kept in memory.
 */
export class RouteIndex {
  static readonly empty = new RouteIndex([]);

  constructor(readonly handlers: readonly RouteHandler[]) {}

  /** Reads the given project-relative files under root (a folder, or the scanned file itself). */
  static async build(root: string, files: readonly string[]): Promise<RouteIndex> {
    let base = resolve(root);
    try {
      if ((await stat(base)).isFile()) base = dirname(base);
    } catch {
      return RouteIndex.empty;
    }
    const handlers: RouteHandler[] = [];
    for (const file of new Set(files)) {
      const absolute = resolve(base, file);
      const inside = relative(base, absolute);
      if (inside.startsWith("..") || inside.startsWith(sep)) continue;
      try {
        if ((await stat(absolute)).size > MAX_FILE_BYTES) continue;
        handlers.push(...RouteIndex.handlersInSource(file, await readFile(absolute, "utf8")));
      } catch {
        // A file that changed or disappeared since the scan just gives no routes.
      }
    }
    return new RouteIndex(handlers);
  }

  /** The route handlers declared in one file. */
  static handlersInSource(file: string, source: string): RouteHandler[] {
    const lines = source.split(/\r?\n/);
    const starts: { path: string; line: number }[] = [];
    lines.forEach((text, index) => {
      const trimmed = text.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) return;
      for (const pattern of ROUTE_PATTERNS) {
        const match = pattern.exec(text);
        if (match) {
          starts.push({ path: match[2]!, line: index + 1 });
          return;
        }
      }
    });
    return starts.map((start, i) => {
      const endLine = i + 1 < starts.length ? starts[i + 1]!.line - 1 : lines.length;
      const body = lines.slice(start.line - 1, endLine).join("\n");
      return { path: start.path, file, startLine: start.line, endLine, words: new Set(body.match(/[\w$]+/g)) };
    });
  }

  /**
   * Handlers for a URL path. An exact match wins over a suffix match; a suffix match lets a
   * router mounted under a prefix (app.use("/api", router) + router.get("/products")) match
   * "/api/products". A suffix match needs at least one fixed segment, so "/:id" alone
   * never matches everything.
   */
  handlersFor(urlPath: string): RouteHandler[] {
    const url = segments(urlPath);
    let best: RouteHandler[] = [];
    let bestRank = 0;
    for (const handler of this.handlers) {
      const rank = matchRank(segments(handler.path), url);
      if (rank > bestRank) {
        best = [handler];
        bestRank = rank;
      } else if (rank > 0 && rank === bestRank) {
        best.push(handler);
      }
    }
    return best;
  }
}

function segments(path: string): string[] {
  return path.split("/").filter(Boolean).map((segment) => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment;
    }
  });
}

/** 2 = exact, 1 = suffix (mounted router), 0 = no match. */
function matchRank(route: readonly string[], url: readonly string[]): number {
  if (route.length > url.length) return 0;
  const tail = url.slice(url.length - route.length);
  const same = route.every((segment, i) => segment.startsWith(":") || segment === "*" || segment === tail[i]);
  if (!same) return 0;
  if (route.length === url.length) return 2;
  return route.some((segment) => !segment.startsWith(":") && segment !== "*") ? 1 : 0;
}
