import { useState } from "react";
import { CAP_GROUPS, CAP_META, SCAN_PRESET, groupOf } from "../shared/meta";
import { ChevronSvg } from "./common";

export interface CapPreset {
  id: string;
  name: string;
  brief: string;
  desc: string;
  unknown: boolean;
}

interface CapabilityTreeProps {
  presets: CapPreset[];
  mode: string;
  capabilities: string[];
  onToggle: (id: string) => void;
  onToggleScan: () => void;
  onToggleGroup: (key: string) => void;
}

export function capabilityGroups(presets: CapPreset[]) {
  const buckets: Record<string, CapPreset[]> = {};
  presets.forEach((p) => {
    const key = groupOf(p.id);
    (buckets[key] = buckets[key] || []).push(p);
  });
  const groups = CAP_GROUPS.slice();
  Object.keys(buckets).forEach((key) => {
    if (!groups.some((g) => g.key === key)) {
      groups.push({ key, name: key, open: false });
    }
  });
  return { buckets, groups };
}

export function CapabilityTree({
  presets,
  mode,
  capabilities,
  onToggle,
  onToggleScan,
  onToggleGroup,
}: CapabilityTreeProps) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const { buckets, groups } = capabilityGroups(presets);
  const scanMode = mode === "scan";
  const toggle = (key: string) => setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <div className="cap-tree" role="tree">
      {groups.map((group) => {
        const items = buckets[group.key] || [];
        if (!items.length) return null;
        const selected = items.filter((p) => capabilities.indexOf(p.id) >= 0).length;
        const open = !!expanded[group.key];
        const all = selected === items.length && items.length > 0;
        return (
          <section
            key={group.key}
            className={"cap-group" + (open ? " open" : "")}
            data-group={group.key}
            role="treeitem"
            aria-expanded={open}
          >
            <div
              className="domain-head"
              role="group"
              onClick={(e) => {
                if ((e.target as HTMLElement).closest(".g-all")) return;
                toggle(group.key);
              }}
            >
              <button className="tw" type="button" aria-expanded={open} aria-label={"展开或收起 " + group.name}>
                <ChevronSvg />
              </button>
              <span className="g-name">{group.name}</span>
              <span className="g-count">
                {selected}/{items.length}
              </span>
              <button
                type="button"
                className="g-all"
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  onToggleGroup(group.key);
                }}
              >
                {all ? "取消" : "全选"}
              </button>
            </div>
            <div className="children" role="group">
              {items.map((preset) => {
                const isSelected = capabilities.indexOf(preset.id) >= 0;
                return (
                  <div
                    key={preset.id}
                    className={
                      "cap-card" +
                      (isSelected ? " selected" : "") +
                      (!isSelected && scanMode ? " dim" : "")
                    }
                    role="treeitem"
                    tabIndex={0}
                    aria-selected={isSelected}
                    title={preset.desc || undefined}
                    onClick={() => onToggle(preset.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onToggle(preset.id);
                      }
                    }}
                  >
                    <span className="check" aria-hidden="true">
                      ✓
                    </span>
                    <span className="cmd">{preset.id}</span>
                    <span className="cn">
                      {preset.name}
                      {preset.brief ? " · " + preset.brief : ""}
                    </span>
                  </div>
                );
              })}
            </div>
          </section>
        );
      })}

      <section
        className={"cap-group" + (expanded["__scan"] ? " open" : "")}
        data-group="__scan"
        role="treeitem"
        aria-expanded={!!expanded["__scan"]}
      >
        <div
          className="domain-head"
          role="group"
          onClick={() => setExpanded((prev) => ({ ...prev, __scan: !prev.__scan }))}
        >
          <button
            className="tw"
            type="button"
            aria-expanded={!!expanded["__scan"]}
            aria-label="展开或收起全量分析"
          >
            <ChevronSvg />
          </button>
          <span className="g-name">{SCAN_PRESET.name}</span>
          <span className="g-count">scan --module-available</span>
        </div>
        <div className="children" role="group">
          <div
            className={"cap-card" + (scanMode ? " selected" : "")}
            role="treeitem"
            tabIndex={0}
            aria-selected={scanMode}
            onClick={onToggleScan}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onToggleScan();
              }
            }}
          >
            <span className="check" aria-hidden="true">
              ✓
            </span>
            <span className="cmd">scan</span>
            <span className="cn">
              {SCAN_PRESET.name} · {SCAN_PRESET.brief}
            </span>
          </div>
        </div>
      </section>
    </div>
  );
}

/* ---------- read-only task capabilities tree ---------- */

export function TaskCapsSummary({ task }: { task: { mode?: string; capabilities?: string[] } }) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  if (task.mode === "scan") {
    return <span className="tc-scan-note">全量分析：basic + advanced + security 全部已实现分析器</span>;
  }
  const chosen = task.capabilities || [];
  if (!chosen.length) return <>—</>;
  const buckets: Record<string, string[]> = {};
  chosen.forEach((id) => {
    const key = groupOf(id);
    (buckets[key] = buckets[key] || []).push(id);
  });
  const groups = CAP_GROUPS.filter((g) => (buckets[g.key] || []).length);
  const extras = Object.keys(buckets).filter((key) => !CAP_GROUPS.some((g) => g.key === key));

  return (
    <div className="tc-tree">
      {groups.map((group) => {
        const items = buckets[group.key];
        const open = !!expanded[group.key];
        return (
          <section
            key={group.key}
            className={"cap-group" + (open ? " open" : "")}
            data-tc-group={group.key}
            aria-expanded={open}
          >
            <div
              className="domain-head"
              onClick={() => setExpanded((prev) => ({ ...prev, [group.key]: !prev[group.key] }))}
            >
              <button type="button" className="tw" aria-label={"展开或收起 " + group.name}>
                <ChevronSvg />
              </button>
              <span className="g-name">{group.name}</span>
              <span className="g-count">{items.length} 项</span>
            </div>
            <div className="children tc-children">
              {items.map((id) => {
                const local = CAP_META[id];
                return (
                  <div className="tc-leaf" key={id} title={local?.desc || ""}>
                    <span className="tc-n">{local?.name || id}</span>
                    <span className="tc-b">{local?.brief || ""}</span>
                    <span className="tc-id">{id}</span>
                  </div>
                );
              })}
            </div>
          </section>
        );
      })}
      {extras.length > 0 && (
        <section
          className={"cap-group" + (expanded.other ? " open" : "")}
          data-tc-group="other"
          aria-expanded={!!expanded.other}
        >
          <div
            className="domain-head"
            onClick={() => setExpanded((prev) => ({ ...prev, other: !prev.other }))}
          >
            <button type="button" className="tw" aria-label="展开或收起其他">
              <ChevronSvg />
            </button>
            <span className="g-name">其他</span>
            <span className="g-count">{extras.length} 项</span>
          </div>
          <div className="children tc-children">
            {extras.map((key) =>
              buckets[key].map((id) => (
                <div className="tc-leaf" key={id}>
                  <span className="tc-n">{id}</span>
                </div>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
}
