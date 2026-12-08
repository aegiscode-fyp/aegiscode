import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { RouteIndex } from "./RouteIndex.js";

const EXPRESS = `import express from "express";
const router = express.Router();

// GET "/ignored" in a comment is not a route
router.get("/products", (req, res) => {
  const search = req.query.search;
  db.query("SELECT * FROM p WHERE name = '" + search + "'");
});

router.post('/users/:id', (req, res) => {
  res.send(req.params.id);
});
export default router;
`;

const NODE_HTTP = `const routes = {
  "/": (q, res) => page(res),
  "/greet": (q, res) => {
    const name = q.get("name");
  },
};
if (url.pathname === "/health") ok();
`;

describe("RouteIndex.handlersInSource", () => {
  it("finds Express routes and the lines of their handlers", () => {
    const handlers = RouteIndex.handlersInSource("src/routes.js", EXPRESS);

    expect(handlers.map(({ path, startLine, endLine }) => ({ path, startLine, endLine }))).toEqual([
      { path: "/products", startLine: 5, endLine: 9 },
      { path: "/users/:id", startLine: 10, endLine: 14 },
    ]);
    expect(handlers[0]!.words.has("search")).toBe(true);
    expect(handlers[1]!.words.has("search")).toBe(false);
  });

  it("finds routes keyed by path and compared with ===", () => {
    const paths = RouteIndex.handlersInSource("app.mjs", NODE_HTTP).map((handler) => handler.path);
    expect(paths).toEqual(["/", "/greet", "/health"]);
  });
});

describe("RouteIndex.handlersFor", () => {
  const index = new RouteIndex([
    ...RouteIndex.handlersInSource("src/routes.js", EXPRESS),
    ...RouteIndex.handlersInSource("app.mjs", NODE_HTTP),
  ]);

  it("matches a path exactly", () => {
    expect(index.handlersFor("/products").map((h) => h.file)).toEqual(["src/routes.js"]);
  });

  it("matches a router mounted under a prefix", () => {
    expect(index.handlersFor("/api/products").map((h) => h.path)).toEqual(["/products"]);
  });

  it("matches route parameters", () => {
    expect(index.handlersFor("/users/42").map((h) => h.path)).toEqual(["/users/:id"]);
  });

  it("does not let the root route match every URL", () => {
    expect(index.handlersFor("/unknown")).toEqual([]);
    expect(index.handlersFor("/").map((h) => h.path)).toEqual(["/"]);
  });
});

describe("RouteIndex.build", () => {
  it("reads only the given files inside the project", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegiscode-routes-"));
    await mkdir(join(dir, "src"));
    await writeFile(join(dir, "src", "routes.js"), EXPRESS);

    const index = await RouteIndex.build(dir, ["src/routes.js", "missing.js", "../outside.js"]);

    expect(index.handlers.map((h) => `${h.file} ${h.path}`)).toEqual([
      "src/routes.js /products",
      "src/routes.js /users/:id",
    ]);
  });
});

describe("RouteIndex project-wide lookups", () => {
  it("indexes the project's own source files, not dependencies, build output or hidden folders", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegiscode-routes-"));
    for (const folder of ["src", "node_modules/lib", "dist", ".cache"]) await mkdir(join(dir, folder), { recursive: true });
    await writeFile(join(dir, "src", "routes.ts"), EXPRESS);
    for (const skipped of ["node_modules/lib/index.js", "dist/app.js", ".cache/x.js"]) {
      await writeFile(join(dir, skipped), 'app.get("/skipped", () => {});\n');
    }
    await writeFile(join(dir, "src", "notes.md"), 'app.get("/not-code", () => {});\n');

    const index = await RouteIndex.buildForProject(dir);

    expect(index.handlers.map((h) => `${h.file} ${h.path}`)).toEqual(["src/routes.ts /products", "src/routes.ts /users/:id"]);
  });

  it("finds the handler of a code line and the route of a URL parameter", () => {
    const index = new RouteIndex(RouteIndex.handlersInSource("src/routes.js", EXPRESS));
    expect(index.handlerAt("src/routes.js", 7)?.path).toBe("/products");
    expect(index.handlerAt("src/routes.js", 2)).toBeUndefined();
    expect(index.routeOf("/api/products", "search")).toEqual({ file: "src/routes.js", path: "/products" });
    expect(index.routeOf("/products", "page")).toBeUndefined();
  });
});

describe("RouteIndex.seedPaths", () => {
  it("turns GET routes into example paths with route and query parameters filled in", () => {
    const source = `
app.get("/products/:id", (req, res) => {
  const sort = req.query.sort;
  res.send(req.query["page-size"]);
});
app.post("/orders", (req, res) => res.end());
app.get("/search", (req, res) => {
  const { q, limit } = req.query;
  res.send(q + limit);
});
app.get("/files/*", (req, res) => res.end());
`;
    const index = new RouteIndex(RouteIndex.handlersInSource("app.js", source));
    expect(index.seedPaths()).toEqual(["/products/1?sort=1&page-size=1", "/search?q=1&limit=1"]);
  });

  it("stops at the limit", () => {
    const source = Array.from({ length: 5 }, (_, i) => `app.get("/r${i}", (req, res) => res.end());`).join("\n");
    expect(new RouteIndex(RouteIndex.handlersInSource("app.js", source)).seedPaths(3)).toHaveLength(3);
  });
});

