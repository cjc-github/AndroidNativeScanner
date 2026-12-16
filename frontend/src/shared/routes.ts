import type { ViewName } from "./types";

export type ConsoleRoute =
  | { kind: "view"; view: ViewName }
  | { kind: "project"; id: number }
  | { kind: "task"; id: number }
  | { kind: "run"; id: number }
  | { kind: "runResult"; id: number };

function parseId(value: string | undefined): number | null {
  if (!value || !/^\d+$/.test(value)) return null;
  const id = Number(value);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

export function parseRoute(pathname: string): ConsoleRoute {
  const path = pathname.replace(/\/+$/, "") || "/";
  const segments = path.split("/").filter(Boolean);
  if (!segments.length) return { kind: "view", view: "overview" };

  const [head, second, third, ...rest] = segments;
  if (segments.length === 1) {
    if (head === "overview") return { kind: "view", view: "overview" };
    if (head === "project" || head === "projects") return { kind: "view", view: "config" };
    if (head === "history") return { kind: "view", view: "history" };
    if (head === "presets") return { kind: "view", view: "presets" };
    if (head === "results") return { kind: "view", view: "results" };
    if (head === "settings") return { kind: "view", view: "settings" };
  }

  if (segments.length === 2) {
    const id = parseId(second);
    if (id !== null) {
      if (head === "project") return { kind: "project", id };
      if (head === "task") return { kind: "task", id };
      if (head === "run") return { kind: "run", id };
    }
  }

  if (segments.length === 3 && head === "run" && third === "result" && rest.length === 0) {
    const id = parseId(second);
    if (id !== null) return { kind: "runResult", id };
  }

  return { kind: "view", view: "overview" };
}

export function viewPath(view: ViewName): string {
  switch (view) {
    case "overview":
      return "/";
    case "config":
    case "project":
      return "/project";
    case "history":
      return "/history";
    case "presets":
      return "/presets";
    case "results":
      return "/results";
    case "settings":
      return "/settings";
  }
}

export function routePath(route: ConsoleRoute): string {
  switch (route.kind) {
    case "view":
      return viewPath(route.view);
    case "project":
      return "/project/" + route.id;
    case "task":
      return "/task/" + route.id;
    case "run":
      return "/run/" + route.id;
    case "runResult":
      return "/run/" + route.id + "/result";
  }
}
