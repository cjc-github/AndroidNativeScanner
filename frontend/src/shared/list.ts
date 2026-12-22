/** 列表页共用的小工具：列排序状态 + 通用排序。 */

export type SortDir = "asc" | "desc";

export interface SortState {
  key: string;
  dir: SortDir;
}

/** 点击表头：同一个键切换升/降序，换个键默认升序。 */
export function nextSort(cur: SortState | null, key: string): SortState {
  if (cur && cur.key === key) {
    return { key, dir: cur.dir === "asc" ? "desc" : "asc" };
  }
  return { key, dir: "asc" };
}

type Accessor<T> = (row: T) => string | number | null | undefined;

/**
 * 按当前排序列对行排序，返回新数组。
 * 字符串走本地化比较（中文按拼音），数字直接相减，空值固定排最后。
 */
export function sortRows<T>(
  rows: T[],
  sort: SortState | null,
  accessors: Record<string, Accessor<T>>
): T[] {
  if (!sort) return rows;
  const get = accessors[sort.key];
  if (!get) return rows;
  const sign = sort.dir === "asc" ? 1 : -1;
  return rows.slice().sort((a, b) => {
    const va = get(a);
    const vb = get(b);
    const ea = va === null || va === undefined || va === "";
    const eb = vb === null || vb === undefined || vb === "";
    if (ea && eb) return 0;
    if (ea) return 1;
    if (eb) return -1;
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * sign;
    return String(va).localeCompare(String(vb), "zh-CN", { numeric: true }) * sign;
  });
}