import { useEffect, useState } from "react";
import { useConsole } from "../state";
import { Pager } from "../components/common";
import { clampPage, fmtEpoch } from "../shared/format";

const PAGE_SIZE = 10;

export function PresetsView() {
  const s = useConsole();
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [s.presets]);
  const cur = clampPage(page, s.presets.length, PAGE_SIZE);
  const rows = s.presets.slice((cur - 1) * PAGE_SIZE, cur * PAGE_SIZE);

  return (
    <section className="view active" data-view="presets">
      <div className="panel">
        <div className="list-head">
          <div className="lh-main">
            <h2>分析脚本管理</h2>
            <div className="lh-sub">
              预置分析脚本 = 一组分析项组合。创建任务时选中即可一键套用；这里可以新增、编辑、删除。
            </div>
          </div>
          <div className="lh-actions">
            <button className="primary" type="button" onClick={() => s.openPresetModal(null)}>
              ＋ 新建脚本
            </button>
          </div>
        </div>

        {!s.presets.length ? (
          <div className="empty-block">
            <div className="eb-title">还没有分析脚本</div>
            <div className="eb-hint">
              把常用的分析项组合保存成脚本，创建任务时选中即可一键套用。
            </div>
          </div>
        ) : (
          <>
            {rows.map((p) => {
              const caps =
                p.mode === "scan"
                  ? "全量分析：basic + advanced + security 全部已实现分析器"
                  : "自定义分析项 " +
                    (p.capabilities || []).length +
                    " 项：" +
                    ((p.capabilities || []).join("、") || "（无）");
              return (
                <div className="preset-admin-row" data-preset-id={p.id} key={p.id}>
                  <div className="pa-main">
                    <div className="pa-name">{p.name}</div>
                    <div className="pa-meta">
                      {caps}
                      {p.updated_at ? " · 更新于 " + fmtEpoch(p.updated_at) : ""}
                    </div>
                  </div>
                  <div className="pa-acts">
                    <button type="button" className="small" onClick={() => s.openPresetModal(p)}>
                      编辑
                    </button>
                    <button
                      type="button"
                      className="small danger-btn"
                      onClick={() => s.requestDeletePreset(p)}
                    >
                      删除
                    </button>
                  </div>
                </div>
              );
            })}
            <Pager
              page={cur}
              total={s.presets.length}
              label="个脚本"
              pageSize={PAGE_SIZE}
              onPage={setPage}
            />
          </>
        )}
      </div>
    </section>
  );
}
