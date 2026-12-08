import { readdir, readFile, stat } from "node:fs/promises";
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
  /** HTTP method when the route says it (app.get → "get"), otherwise undefined. */
  method?: string;
  /** Query-string parameters the handler reads (req.query.name, { name } = req.query). */
  queryParams?: readonly string[];
}

/** At most this many seed paths come from the code (ScanPipeline accepts 50). */
const MAX_CODE_SEEDS = 50;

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

/** Source files that can declare routes, and folders that never hold the project's own routes. */
const SOURCE_FILE = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/;
const SKIPPED_DIRS = new Set(["node_modules", "dist", "build", "out", "coverage", "vendor", "bower_components"]);
const MAX_PROJECT_FILES = 5000;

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

  /**
   * Every route of the project's own JavaScript/TypeScript files (not node_modules, build
   * output or hidden folders), so a DAST finding can be tied to its handler even when SAST
   * reported nothing in that file. At most 5000 files.
   */
  static async buildForProject(projectDir: string): Promise<RouteIndex> {
    const root = resolve(projectDir);
    const files: string[] = [];
    const walk = async (dir: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (files.length >= MAX_PROJECT_FILES) return;
        if (entry.name.startsWith(".")) continue;
        const absolute = resolve(dir, entry.name);
        if (entry.isDirectory()) {
          if (!SKIPPED_DIRS.has(entry.name)) await walk(absolute);
        } else if (entry.isFile() && SOURCE_FILE.test(entry.name)) {
          files.push(relative(root, absolute).split(sep).join("/"));
        }
      }
    };
    await walk(root);
    return RouteIndex.build(root, files);
  }

  /** The route handler whose lines contain this code location, if any. */
  handlerAt(file: string, line: number): RouteHandler | undefined {
    return this.handlers.find((h) => h.file === file && line >= h.startLine && line <= h.endLine);
  }

  /**
   * The one route (file + route path) that serves this URL and reads this parameter, or
   * undefined when there is none or it is not clear which file it is. Uses the same rule as
   * the correlation engine's route-handler match.
   */
  routeOf(urlPath: string, param: string): { file: string; path: string } | undefined {
    const handlers = this.handlersFor(urlPath).filter((handler) => handler.words.has(param));
    if (new Set(handlers.map((handler) => handler.file)).size !== 1) return undefined;
    const [first] = [...handlers].sort((a, b) => a.path.localeCompare(b.path));
    return { file: first!.file, path: first!.path };
  }

  /** The route handlers declared in one file. */
  static handlersInSource(file: string, source: string): RouteHandler[] {
    const lines = source.split(/\r?\n/);
    const starts: { path: string; line: number; method?: string }[] = [];
    lines.forEach((text, index) => {
      const trimmed = text.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) return;
      for (const pattern of ROUTE_PATTERNS) {
        const match = pattern.exec(text);
        if (match) {
          const method = /\.(get|post|put|patch|delete|head|options|all)\s*\(/.exec(text)?.[1];
          starts.push({ path: match[2]!, line: index + 1, ...(method ? { method } : {}) });
          return;
        }
      }
    });
    return starts.map((start, i) => {
      const endLine = i + 1 < starts.length ? starts[i + 1]!.line - 1 : lines.length;
      const body = lines.slice(start.line - 1, endLine).join("\n");
      return {
        path: start.path,
        file,
        startLine: start.line,
        endLine,
        words: new Set(body.match(/[\w$]+/g)),
        ...(start.method ? { method: start.method } : {}),
        queryParams: queryParamsIn(body),
      };
    });
  }

  /**
   * Example request paths for a DAST scan, from the routes in the code: GET (or method-less)
   * routes, with ":param" segments filled with "1" and each query parameter the handler reads
   * set to "1", e.g. app.get("/products/:id", ... req.query.sort ...) → "/products/1?sort=1".
   * Routers mounted under a prefix give paths without that prefix; ZAP's crawl covers the rest.
   */
  seedPaths(limit = MAX_CODE_SEEDS): string[] {
    const seeds = new Set<string>();
    for (const handler of this.handlers) {
      if (handler.method && handler.method !== "get" && handler.method !== "all") continue;
      if (handler.path.includes("*")) continue;
      const path = handler.path.replace(/:[A-Za-z_]\w*\??/g, "1");
      const query = (handler.queryParams ?? []).map((name) => `${encodeURIComponent(name)}=1`).join("&");
      seeds.add(query ? `${path}?${query}` : path);
      if (seeds.size >= limit) break;
    }
    return [...seeds];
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

/** Names read from a request's query string in a handler body. */
function queryParamsIn(body: string): string[] {
  const names = new Set<string>();
  for (const match of body.matchAll(/\bquery\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['"]([^'"]+)['"]\s*\])/g)) {
    names.add((match[1] ?? match[2])!);
  }
  for (const match of body.matchAll(/\{([^{}]*)\}\s*=\s*[\w$.]*\bquery\b/g)) {
    for (const part of match[1]!.split(",")) {
      const name = /^\s*([A-Za-z_$][\w$]*)/.exec(part)?.[1];
      if (name) names.add(name);
    }
  }
  return [...names].slice(0, 10);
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
