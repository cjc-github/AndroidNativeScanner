export const API_TIMEOUT_MS = 20000;

export interface ApiOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: BodyInit | null;
  signal?: AbortSignal;
  timeout?: number;
  cache?: RequestCache;
}

export class ApiError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApiError";
  }
}

export function apiFetch(url: string, options: ApiOptions = {}): Promise<Response> {
  const controller = new AbortController();
  const timeoutMs = options.timeout || API_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let externalAbort = false;
  if (options.signal) {
    if (options.signal.aborted) {
      externalAbort = true;
      controller.abort();
    } else {
      options.signal.addEventListener("abort", () => {
        externalAbort = true;
        controller.abort();
      });
    }
  }
  const init: RequestInit = {
    method: options.method || "GET",
    headers: options.headers || {},
    signal: controller.signal,
  };
  if (options.body !== undefined && options.body !== null) init.body = options.body;
  if (options.cache) init.cache = options.cache;
  return fetch(url, init).then(
    (resp) => {
      clearTimeout(timer);
      return resp;
    },
    (err: unknown) => {
      clearTimeout(timer);
      if (err && (err as Error).name === "AbortError") {
        if (externalAbort) throw new ApiError("已取消本次请求");
        throw new ApiError(
          "请求超时（" + Math.round(timeoutMs / 1000) + " 秒），请检查本地服务是否仍在运行"
        );
      }
      throw err;
    }
  );
}

export function readJson<T = unknown>(resp: Response): Promise<T> {
  return resp.json().catch(() => {
    throw new ApiError("服务返回无法解析的响应（HTTP " + resp.status + "）");
  }) as Promise<T>;
}

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null) return;
    search.set(key, String(value));
  });
  return search.toString();
}
