import { useRef, useState } from "react";
import { Modal } from "./common";
import { CapabilityTree } from "./CapabilityTree";
import { useConsole } from "../state";
import { fmtBytes } from "../shared/format";
import { binaryKindInfo } from "../shared/fileType";

function TypeBadge({ target }: { target: { detectedType?: "elf" | "pe" | "unknown"; typeChecking?: boolean } }) {
  if (target.typeChecking) {
    return <span className="type-badge checking">检测中…</span>;
  }
  const info = binaryKindInfo(target.detectedType);
  return (
    <span
      className={"type-badge " + info.kind}
      title={info.detail}
      data-kind={info.kind}
    >
      {info.label}
    </span>
  );
}

export function TaskWizardModal() {
  const s = useConsole();
  const fileRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [sampleIndex, setSampleIndex] = useState("");
  const [presetName, setPresetName] = useState("");
  const [targetTab, setTargetTab] = useState<"upload" | "existing">("upload");

  const uploads = s.uploadTargets;
  const batch = uploads.length > 1;
  const singleUpload = uploads.length === 1 ? uploads[0] : null;
  const singleTarget = singleUpload || (uploads.length ? null : s.target);
  const hasTarget = uploads.length > 0 || !!s.target;
  const hasProject = !!s.currentProjectId;
  const hasCaps = s.capabilities.length > 0;
  const ready =
    hasProject &&
    hasTarget &&
    (batch || !!s.targetName.trim()) &&
    !!s.health &&
    !s.running &&
    (s.mode === "scan" || hasCaps);
  const nextStep = () => {
    if (!hasTarget) {
      s.showError("请先选择目标文件");
      return;
    }
    if (!batch && !s.targetName.trim()) {
      s.showError("请填写目标名称");
      return;
    }
    s.setWizardStep(2);
  };
  let runStatus = "";
  if (s.running) runStatus = batch ? "批量分析中…" : "分析中…";
  else if (!hasProject) runStatus = "请先在项目详情里创建任务";
  else if (!hasTarget) runStatus = "请选择目标文件";
  else if (!batch && !s.targetName.trim()) runStatus = "请填写目标名称";
  else if (!s.health) runStatus = "本地服务未连接，无法运行";
  else if (s.mode !== "scan" && !hasCaps) runStatus = "请至少勾选一项分析能力";
  else if (s.mode === "scan")
    runStatus =
      (batch ? "就绪：批量 " + uploads.length + " 个文件，" : "就绪：") +
      "全量分析（basic + advanced + security）";
  else
    runStatus =
      (batch ? "就绪：批量 " + uploads.length + " 个文件，" : "就绪：") +
      s.capabilities.join(" + ") +
      "（" +
      s.capabilities.length +
      " 项）";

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
    singleTarget?.kind === "upload"
      ? "上传文件"
      : singleTarget?.kind === "sample"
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
        </aside>

        <div className="wizard-main">
          <div className={"w-panel" + (s.wizardStep === 1 ? " active" : "")}>
            <h3>选择目标</h3>
            <div className="target-tabs" role="tablist" aria-label="目标来源">
              <button
                type="button"
                role="tab"
                aria-selected={targetTab === "upload"}
                className={"target-tab" + (targetTab === "upload" ? " active" : "")}
                onClick={() => setTargetTab("upload")}
              >
                拖拽上传
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={targetTab === "existing"}
                className={"target-tab" + (targetTab === "existing" ? " active" : "")}
                onClick={() => setTargetTab("existing")}
              >
                使用已有数据
              </button>
            </div>

            {targetTab === "upload" ? (
              <div className="target-tab-panel" role="tabpanel">
                <div
                  id="dropzone"
                  className={dragging ? "drag" : undefined}
                  title="点击选择文件"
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
                    const files = e.dataTransfer.files
                      ? Array.from(e.dataTransfer.files)
                      : [];
                    if (files.length) s.setUploadTargets(files);
                  }}
                >
                  <span className="big">拖拽 .so / .elf / .dll / .exe 到这里</span>
                  支持一次拖入或选择多个文件（仅在本地处理，不会外传）
                </div>
                <input
                  type="file"
                  id="file-input"
                  accept=".so,.elf,.o,.dylib,.bin,.dll,.exe,.sys"
                  multiple
                  hidden
                  ref={fileRef}
                  onChange={(e) => {
                    const files = e.target.files ? Array.from(e.target.files) : [];
                    if (files.length) s.setUploadTargets(files);
                    e.target.value = "";
                  }}
                />
              </div>
            ) : (
              <div className="target-tab-panel" role="tabpanel">
                <div className="or">使用验证样本或服务器路径</div>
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
                    placeholder="只分析匹配的文件，如 *.so / *.dll（可留空）"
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
              </div>
            )}

            <div className="w-field" style={{ marginTop: 14 }}>
              <label className="form-label" htmlFor="target-name">
                {batch ? "目标名称（批量按文件名）" : "目标名称"}{" "}
                {!batch && <span className="req" aria-hidden="true">*</span>}
              </label>
              <input
                id="target-name"
                required={!batch}
                aria-required={!batch}
                disabled={batch}
                placeholder={
                  batch
                    ? "批量任务将按文件名自动生成 " + uploads.length + " 个任务"
                    : "默认取目标文件名"
                }
                spellCheck={false}
                value={batch ? "" : s.targetName}
                onChange={(e) => s.setTargetName(e.target.value)}
              />
            </div>
            {batch ? (
              <div className="batch-upload-list" aria-label="批量上传文件">
                <div className="batch-head">
                  <span>已选择 {uploads.length} 个文件</span>
                  <button type="button" className="small clear" onClick={s.clearTarget}>
                    清空
                  </button>
                </div>
                <ul>
                  {uploads.map((item, index) => (
                    <li key={item.name + index}>
                      <span className="name" title={item.name}>
                        {item.name}
                      </span>
                      <span className="batch-size">
                        {item.size != null ? fmtBytes(item.size) : "—"}
                      </span>
                      <TypeBadge target={item} />
                      <button
                        type="button"
                        className="small clear"
                        aria-label={"移除 " + item.name}
                        onClick={() => s.removeUploadTarget(index)}
                      >
                        移除
                      </button>
                    </li>
                  ))}
                </ul>
                <p className="hint">
                  批量任务会按每个文件名自动命名，并按顺序创建为 {uploads.length} 个任务。
                </p>
              </div>
            ) : (
              singleTarget && (
                <div id="target-chip">
                  <span className="tc-ico" aria-hidden="true">
                    📄
                  </span>
                  <span className="name">{singleTarget.name}</span>
                  <span className="meta">
                    {targetLabel} ·{" "}
                    {singleTarget.size != null
                      ? fmtBytes(singleTarget.size)
                      : "大小将在分析后显示"}
                  </span>
                  {singleTarget.kind === "upload" && (
                    <TypeBadge target={singleTarget} />
                  )}
                  <button className="small clear" type="button" onClick={s.clearTarget}>
                    移除
                  </button>
                </div>
              )
            )}
            {!batch && singleUpload && (
              <div className={"type-hint " + (singleUpload.detectedType || "unknown")}>
                {singleUpload.typeChecking
                  ? "正在检测目标类型…"
                  : binaryKindInfo(singleUpload.detectedType).label +
                    " · " +
                    binaryKindInfo(singleUpload.detectedType).detail}
              </div>
            )}

            <div className="w-field" style={{ marginTop: 14 }}>
              <label className="form-label" htmlFor="task-description">
                任务描述
              </label>
              <textarea
                id="task-description"
                rows={3}
                placeholder="选填，记录本次分析目的"
                spellCheck={false}
                value={s.taskDescription}
                onChange={(e) => s.setTaskDescription(e.target.value)}
              />
            </div>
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
        {s.wizardStep === 1 && (
          <button type="button" className="primary" onClick={nextStep}>
            下一步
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
        {s.running && (
          <button type="button" onClick={() => void s.cancelRun()}>
            ■ 停止分析
          </button>
        )}
        {s.wizardStep === 2 && (
          <button type="button" onClick={() => s.setWizardStep(1)}>
            上一步
          </button>
        )}
        <button type="button" onClick={s.closeTaskModal}>
          取消
        </button>
      </div>
    </Modal>
  );
}
