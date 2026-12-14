import { useEffect, useMemo, useState } from "react";
import { Modal } from "./common";
import { CapabilityGroupTitle } from "./CapabilityGroupTitle";
import { useConsole } from "../state";
import { CAP_GROUPS, groupOf } from "../shared/meta";
import type { CapPreset } from "./CapabilityTree";

export function PresetModal() {
  const s = useConsole();
  const state = s.presetModal;
  const taskMode = state?.mode === "task";
  const editing = state?.mode === "edit" ? state.preset : undefined;

  const [name, setName] = useState("");
  const [mode, setMode] = useState("multi");
  const [selected, setSelected] = useState<string[]>([]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!state) return;
    setName(taskMode ? state.task?.name || "" : editing?.name || "");
    setMode(taskMode ? (state.task?.mode === "scan" ? "scan" : "multi") : editing?.mode === "scan" ? "scan" : "multi");
    setSelected(
      taskMode
        ? state.task?.capabilities || []
        : editing
        ? editing.capabilities || []
        : []
    );
    setExpanded({});
  }, [state, taskMode, editing]);

  const { buckets, groups } = useMemo(() => {
    const map: Record<string, CapPreset[]> = {};
    s.capPresets.forEach((p) => {
      const key = groupOf(p.id);
      (map[key] = map[key] || []).push(p);
    });
    const list = CAP_GROUPS.slice();
    Object.keys(map).forEach((key) => {
      if (!list.some((g) => g.key === key)) list.push({ key, name: key, open: false });
    });
    return { buckets: map, groups: list };
  }, [s.capPresets]);

  if (!state) return null;

  const toggle = (id: string) => {
    setSelected((prev) => (prev.indexOf(id) >= 0 ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleGroup = (key: string) => {
    const items = buckets[key] || [];
    if (!items.length) return;
    const all = items.every((p) => selected.indexOf(p.id) >= 0);
    setSelected((prev) => {
      const next = prev.slice();
      items.forEach((p) => {
        const index = next.indexOf(p.id);
        if (all && index >= 0) next.splice(index, 1);
        else if (!all && index < 0) next.push(p.id);
      });
      return next;
    });
  };

  const save = () => {
    if (taskMode && state.task) {
      void s.saveTaskCaps(state.task.id, mode, selected);
    } else {
      void s.savePreset({
        editingId: editing ? editing.id : null,
        name,
        mode,
        capabilities: selected,
      });
    }
  };

  const title = taskMode
    ? "修改分析项 — " + (state.task?.name || "")
    : editing
    ? "编辑脚本"
    : "新建脚本";

  return (
    <Modal
      id="preset-modal"
      open={!!state}
      title={title}
      titleId="preset-modal-title"
      boxClass="modal-preset"
      onClose={s.closePresetModal}
      trap={!s.confirm}
    >
      <div className="modal-body">
        <label className="form-label" htmlFor="preset-modal-name" hidden={taskMode}>
          脚本名称 <span className="req">*</span>
        </label>
        <input
          id="preset-modal-name"
          placeholder="例如：常规安全审计"
          spellCheck={false}
          hidden={taskMode}
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") save();
          }}
        />
        <label className="form-label" htmlFor="preset-modal-mode" style={{ marginTop: 14 }}>
          分析模式
        </label>
        <select
          id="preset-modal-mode"
          value={mode === "scan" ? "scan" : "multi"}
          onChange={(e) => setMode(e.target.value)}
        >
          <option value="multi">自选分析项</option>
          <option value="scan">组合扫描（basic + advanced + security 全量）</option>
        </select>
        <div id="preset-modal-caps-wrap" style={{ marginTop: 14 }} hidden={mode === "scan"}>
          <label className="form-label">分析项（至少勾选一项）</label>
          <div id="preset-modal-caps" className="preset-caps-grid">
            {groups.map((group) => {
              const items = buckets[group.key] || [];
              if (!items.length) return null;
              const selectedCount = items.filter((p) => selected.indexOf(p.id) >= 0).length;
              const open = !!expanded[group.key];
              const all = selectedCount === items.length && items.length > 0;
              return (
                <section
                  className={"cap-group" + (open ? " open" : "")}
                  data-pm-group={group.key}
                  key={group.key}
                >
                  <CapabilityGroupTitle
                    name={group.name}
                    count={selectedCount + "/" + items.length}
                    open={open}
                    onToggle={() => setExpanded((prev) => ({ ...prev, [group.key]: !prev[group.key] }))}
                    allLabel={all ? "取消" : "全选"}
                    onAll={() => toggleGroup(group.key)}
                  />
                  <div className="children preset-caps-grid">
                    {items.map((cap) => {
                      const on = selected.indexOf(cap.id) >= 0;
                      return (
                        <label title={cap.desc || ""} key={cap.id}>
                          <input
                            type="checkbox"
                            value={cap.id}
                            checked={on}
                            onChange={() => toggle(cap.id)}
                          />
                          <span className="pm-name">{cap.name || cap.id}</span>
                          <span className="pm-brief">{cap.brief || ""}</span>
                          <span className="pm-id">{cap.id}</span>
                        </label>
                      );
                    })}
                  </div>
                </section>
              );
            })}
          </div>
        </div>
      </div>
      <div className="modal-foot">
        <button type="button" className="small" onClick={s.closePresetModal}>
          取消
        </button>
        <button type="button" className="primary" onClick={save}>
          {taskMode ? "保存分析项" : "保存"}
        </button>
      </div>
    </Modal>
  );
}
