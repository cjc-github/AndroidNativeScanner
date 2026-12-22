/** 界面风格的展示顺序与名称。
 *
 *  同款深浅成对相邻：指挥中心（a↔e）、SaaS（b↔f）、开发者终端（c↔g）、霓虹薄荷（d↔h）。
 *  快捷键 1-8 按这个顺序对应；默认风格是 b「清爽 SaaS」。
 */
export const STYLE_ORDER = ["a", "e", "b", "f", "c", "g", "d", "h"] as const;

export type StyleName = (typeof STYLE_ORDER)[number];

export const STYLE_LABELS: Record<StyleName, string> = {
  a: "暗黑指挥中心",
  e: "明亮指挥中心",
  b: "清爽 SaaS",
  f: "暗黑 SaaS",
  c: "极简开发者终端",
  g: "浅色开发者终端",
  d: "霓虹薄荷",
  h: "浅色霓虹薄荷",
};

/** 校验 localStorage / 外部传入的风格代号是否合法。 */
export function isStyleName(value: unknown): value is StyleName {
  return typeof value === "string" && (STYLE_ORDER as readonly string[]).includes(value);
}