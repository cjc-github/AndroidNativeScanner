import { useRef, useState } from "react";
import { Modal } from "./common";
import { CapabilityTree } from "./CapabilityTree";
import { useConsole } from "../state";
import { fmtBytes } from "../shared/format";

export function TaskWizardModal() {
  const s = useConsole();
  const fileRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [sampleIndex, setSampleIndex] = useState("");
  const [presetName, setPresetName] = useState("");

  const hasProject = !!s.currentProjectId;
  const hasCaps = s.capabilities.length > 0;
  const ready =
    hasProject &&
    !!s.target &&
    !!s.health &&
    !s.running &&
    (s.mode === "scan" || hasCaps);
  let runStatus = "";
  if (s.running) runStatus = "分析中…";
  else if (!hasProject) runStatus = "请先在项目详情里创建任务";
  else if (!s.target) runStatus = "请选择目标文件";
  else if (!s.health) runStatus = "本地服务未连接，无法运行";
  else if (s.mode !== "scan" && !hasCaps) runStatus = "请至少勾选一项分析能力";
  else if (s.mode === "scan") runStatus = "就绪：全量分析（basic + advanced + security）";
  else
    runStatus =
      "就绪：" + s.capabilities.join(" + ") + "（" + s.capabilities.length + " 项）";

  const capCount = !s.health
    ? "未连接服务，下面是页面内置清单，连接后会改为以服务端返回为准。"
    : "当前服务端注册 " +
      s.capPresets.length +
      " 个 Analyzer，全部可选" +
      (s.capPresets.filter((p) => p.unknown).length
        ? "（其中 " + s.capPresets.filter((p) => p.unknown).length + " 个页面缺少中文说明，显示原名）"
        : "") +
      "。";

  const targetLabel =
    s.target?.kind === "upload"
      ? "上传文件"
      : s.target?.kind === "sample"
      ? "验证样本"
      : "服务器路径";

  return (
    <Modal
      id="task-modal"
      open={s.wizardOpen}
      title="创建任务"
      titleId="task-modal-title"
      boxClass="modal-wizard"
      onClose={s.closeTaskModal}
      trap={!s.confirm}
    >
      <div className="wizard-body">
        <aside className="wizard-nav">
          <div className={"w-step" + (s.wizardStep === 1 ? " active" : "")}>
            <span className="num">1</span>
            <div className="labels">
              <b>选择目标</b>
              <small>拖拽上传 / 已有数据</small>
            </div>
          </div>
          <div className={"w-step" + (s.wizardStep === 2 ? " active" : "")}>
            <span className="num">2</span>
            <div className="labels">
              <b>分析能力</b>
              <small>全量分析 / 自定义分析项</small>
            </div>
          </div>
          <div className="w-task-name">
            <label className="form-label" htmlFor="task-name">
              任务名称
            </label>
            <input
              id="task-name"
              placeholder="可选，默认自动生成"
              spellCheck={false}
              value={s.taskName}
              onChange={(e) => s.setTaskName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                if (s.wizardStep === 1) {
                  if (!s.target) s.showError("请先选择目标文件");
                  else s.setWizardStep(2);
                } else if (ready) {
                  void s.runAnalysis();
                }
              }}
            />
            <label className="form-label" htmlFor="task-description" style={{ marginTop: 10 }}>
              任务描述
            </label>
            <textarea
              id="task-description"
              rows={2}
              placeholder="选填，记录本次分析目的"
              spellCheck={false}
              value={s.taskDescription}
              onChange={(e) => s.setTaskDescription(e.target.value)}
            />
          </div>
        </aside>

        <div className="wizard-main">
          <div className={"w-panel" + (s.wizardStep === 1 ? " active" : "")}>
            <h3>选择目标</h3>
            <div
              id="dropzone"
              className={dragging ? "drag" : undefined}
              title="点击选择 .so 文件"
              onClick={() => fileRef.current?.click()}
              onDragEnter={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                setDragging(false);
              }}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                const file = e.dataTransfer.files && e.dataTransfer.files[0];
                if (file) s.setUploadTarget(file);
              }}
            >
              <span className="big">拖拽 .so / ELF 到这里</span>
              或点击选择文件（仅在本地内存与临时文件中处理，不会外传）
            </div>
            <input
              type="file"
              id="file-input"
              accept=".so,.elf,.o,.dylib,.bin"
              hidden
              ref={fileRef}
              onChange={(e) => {
                const file = e.target.files && e.target.files[0];
                if (file) s.setUploadTarget(file);
                e.target.value = "";
              }}
            />
            <label className="form-label" htmlFor="target-name">
              目标名称
            </label>
            <input
              id="target-name"
              placeholder="默认取 SO 文件名"
              spellCheck={false}
              value={s.targetName}
              onChange={(e) => s.setTargetName(e.target.value)}
            />
            {s.target && (
              <div id="target-chip">
                <span className="tc-ico" aria-hidden="true">
                  📄
                </span>
                <span className="name">{s.target.name}</span>
                <span className="meta">
                  {targetLabel} ·{" "}
                  {s.target.size != null ? fmtBytes(s.target.size) : "大小将在分析后显示"}
                </span>
                <button className="small clear" type="button" onClick={s.clearTarget}>
                  移除
                </button>
              </div>
            )}
            <details className="more-src">
              <summary>使用已有数据（样本 / 服务器路径）</summary>
              <div className="or">或使用服务器上的文件</div>
              <div className="row">
                <select
                  aria-label="验证样本"
                  value={sampleIndex}
                  onChange={(e) => setSampleIndex(e.target.value)}
                >
                  {s.samples.length ? (
                    <>
                      <option value="">— 选择 in/ 目录样本（{s.samples.length} 个）—</option>
                      {s.samples.map((sample, i) => (
                        <option value={String(i)} key={sample.name + i}>
                          {sample.name} · {fmtBytes(sample.size)}
                        </option>
                      ))}
                    </>
                  ) : (
                    <option value="">（in/ 目录没有样本）</option>
                  )}
                </select>
                <button
                  className="small"
                  type="button"
                  disabled={sampleIndex === ""}
                  onClick={() => s.useSelectedSample(Number(sampleIndex))}
                >
                  使用样本
                </button>
              </div>
              <div className="row">
                <input
                  id="path-input"
                  placeholder="服务器绝对路径（文件或目录），如 E:/libs"
                  spellCheck={false}
                  value={s.pathValue}
                  onChange={(e) => s.setPathValue(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") s.useTypedPath();
                  }}
                />
                <button className="small" type="button" onClick={s.useTypedPath}>
                  使用路径
                </button>
              </div>
              <div className="row">
                <input
                  id="include-input"
                  placeholder="只分析匹配的文件，如 *.so（可留空）"
                  spellCheck={false}
                  value={s.include}
                  onChange={(e) => s.setInclude(e.target.value)}
                />
                <input
                  id="exclude-input"
                  placeholder="排除匹配的文件，如 *test*（可留空）"
                  spellCheck={false}
                  value={s.exclude}
                  onChange={(e) => s.setExclude(e.target.value)}
                />
              </div>
              <p className="hint">
                填目录时会展开其中的文件批量分析，规则与命令行 <code>--include</code>/
                <code>--exclude</code> 一致。
              </p>
            </details>
          </div>

          <div className={"w-panel" + (s.wizardStep === 2 ? " active" : "")}>
            <h3>
              分析能力
              <span className="cap-actions">
                <button className="small" type="button" onClick={s.selectAllCapabilities}>
                  全选
                </button>
                <button className="small" type="button" onClick={s.clearCapabilities}>
                  清空
                </button>
              </span>
            </h3>
            <div className="preset-bar">
              <label className="form-label" htmlFor="preset-select">
                预置分析脚本
              </label>
              <div className="row">
                <select
                  id="preset-select"
                  aria-label="预置分析脚本"
                  value={s.selectedPresetId}
                  onChange={(e) => s.setSelectedPresetId(e.target.value)}
                >
                  <option value="">— 不使用预置 —</option>
                  {s.presets.map((p) => (
                    <option value={p.id} key={p.id}>
                      {p.name + (p.mode === "scan" ? " · 全量分析" : " · 自定义分析项 " + (p.capabilities || []).length + " 项")}
                    </option>
                  ))}
                </select>
                <button
                  className="small"
                  type="button"
                  disabled={!s.selectedPresetId}
                  onClick={s.applySelectedPreset}
                >
                  套用
                </button>
                <button
                  className="small danger-btn"
                  type="button"
                  disabled={!s.selectedPresetId}
                  onClick={s.deleteSelectedPreset}
                >
                  删除
                </button>
              </div>
              <div className="row">
                <input
                  id="preset-name"
                  placeholder="预置名称，如「常规审计」"
                  spellCheck={false}
                  value={presetName}
                  onChange={(e) => setPresetName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void s.saveCurrentPreset(presetName).then(() => setPresetName(""));
                    }
                  }}
                />
                <button
                  className="small"
                  type="button"
                  onClick={() => {
                    void s.saveCurrentPreset(presetName).then(() => setPresetName(""));
                  }}
                >
                  保存当前勾选
                </button>
              </div>
              <p className="hint">
                把当前勾选（含全量分析开关）保存成一个预置文件，下次选中即可一次性套用其中的分析项。
              </p>
            </div>

            <CapabilityTree
              presets={s.capPresets}
              mode={s.mode}
              capabilities={s.capabilities}
              onToggle={s.toggleCapability}
              onToggleScan={s.toggleScan}
              onToggleGroup={s.toggleGroup}
            />
            <p className="hint">
              点击卡片勾选/取消，一次运行会执行所有选中项。<span id="cap-count">{capCount}</span>
              依赖会自动补齐：如选 <code>basic.elf</code> 会连带执行 <code>basic.file</code>。
            </p>
          </div>
        </div>
      </div>

      <div className="modal-foot">
        <span id="run-status">{runStatus}</span>
        <span id="elapsed">
          {s.running
            ? "已用 " + s.elapsed.toFixed(1) + " s / 上限 " + (s.health?.analysis_timeout_seconds || 180) + " s"
            : ""}
        </span>
        <button type="button" className="small" onClick={s.closeTaskModal}>
          取消
        </button>
        <button
          type="button"
          className="small"
          disabled={s.wizardStep === 1}
          onClick={() => s.setWizardStep(1)}
        >
          上一步
        </button>
        {s.wizardStep === 1 && (
          <button
            type="button"
            className="small"
            onClick={() => {
              if (!s.target) {
                s.showError("请先选择目标文件");
                return;
              }
              s.setWizardStep(2);
            }}
          >
            下一步
          </button>
        )}
        {s.running && (
          <button type="button" className="small" onClick={() => void s.cancelRun()}>
            ■ 停止分析
          </button>
        )}
        {s.wizardStep === 2 && (
          <button
            type="button"
            className="primary"
            disabled={!ready}
            onClick={() => void s.runAnalysis()}
          >
            <span className={"spinner" + (s.running ? " on" : "")} />
            <span>{s.running ? "分析中…" : "完成并运行"}</span>
          </button>
        )}
      </div>
    </Modal>
  );
}
