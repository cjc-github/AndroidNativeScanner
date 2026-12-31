/** Small localStorage helpers for UI state that should survive reloads. */

export function readStoredRecord(key: string): Record<string, boolean> {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const result: Record<string, boolean> = {};
    Object.keys(parsed as Record<string, unknown>).forEach((k) => {
      const value = (parsed as Record<string, unknown>)[k];
      if (typeof value === "boolean") result[k] = value;
    });
    return result;
  } catch {
    return {};
  }
}

export function writeStoredRecord(
  key: string,
  value: Record<string, boolean>
): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* ignore quota / private mode */
  }
}

export function readStoredBool(key: string, fallback: boolean): boolean {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === "1") return true;
    if (raw === "0") return false;
  } catch {
    /* ignore */
  }
  return fallback;
}

export function writeStoredBool(key: string, value: boolean): void {
  try {
    window.localStorage.setItem(key, value ? "1" : "0");
  } catch {
    /* ignore */
  }
}
