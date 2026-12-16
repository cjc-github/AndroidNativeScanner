import { useEffect, useState } from "react";
import { Modal } from "./common";
import { useConsole } from "../state";

export function ProjectModal() {
  const s = useConsole();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [version, setVersion] = useState("");

  useEffect(() => {
    if (s.projectModalOpen) {
      setName("");
      setDesc("");
      setVersion("");
    }
  }, [s.projectModalOpen]);

  const create = () => {
    const trimmed = name.trim();
    if (!trimmed) {
      s.showError("请输入项目名称");
      return;
    }
    const trimmedVersion = version.trim();
    if (!trimmedVersion) {
      s.showError("请输入项目版本");
      return;
    }
    if (trimmedVersion.length > 10) {
      s.showError("项目版本最长 10 个字符");
      return;
    }
    void s.createProject(trimmed, desc.trim(), trimmedVersion);
  };

  return (
    <Modal
      id="project-modal"
      open={s.projectModalOpen}
      title="新建项目"
      titleId="project-modal-title"
      onClose={s.closeProjectModal}
      trap={!s.confirm}
    >
      <div className="modal-body">
        <label className="form-label" htmlFor="project-modal-name">
          项目名称 <span className="req">*</span>
        </label>
        <input
          id="project-modal-name"
          placeholder="例如：XX 应用安全审计"
          spellCheck={false}
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") create();
          }}
        />
        <label className="form-label" htmlFor="project-modal-version" style={{ marginTop: 14 }}>
          项目版本 <span className="req">*</span>
        </label>
        <input
          id="project-modal-version"
          placeholder="最长 10 个字符，如 v1.0"
          spellCheck={false}
          maxLength={10}
          value={version}
          onChange={(e) => setVersion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") create();
          }}
        />
        <label className="form-label" htmlFor="project-modal-desc" style={{ marginTop: 14 }}>
          项目描述
        </label>
        <textarea
          id="project-modal-desc"
          rows={3}
          placeholder="选填，记录项目背景或范围"
          value={desc}
          onChange={(e) => setDesc(e.target.value)}
        />
      </div>
      <div className="modal-foot">
        <button type="button" className="small" onClick={s.closeProjectModal}>
          取消
        </button>
        <button type="button" className="primary" onClick={create}>
          创建项目
        </button>
      </div>
    </Modal>
  );
}

export function EditModal() {
  const s = useConsole();
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [version, setVersion] = useState("");

  useEffect(() => {
    if (s.editTarget) {
      setName(s.editTarget.name || "");
      setDesc(s.editTarget.description || "");
      setVersion(s.editTarget.version || "");
    }
  }, [s.editTarget]);

  const isProject = s.editTarget?.kind === "project";
  const save = () => {
    const trimmed = name.trim();
    if (!trimmed) {
      s.showError("名称不能为空");
      return;
    }
    const trimmedVersion = version.trim();
    if (isProject && !trimmedVersion) {
      s.showError("请输入项目版本");
      return;
    }
    if (isProject && trimmedVersion.length > 10) {
      s.showError("项目版本最长 10 个字符");
      return;
    }
    void s.saveEdit(trimmed, desc.trim(), isProject ? trimmedVersion : undefined);
  };

  return (
    <Modal
      id="edit-modal"
      open={!!s.editTarget}
      title={isProject ? "编辑项目" : "编辑任务"}
      titleId="edit-modal-title"
      onClose={s.closeEditModal}
      trap={!s.confirm}
    >
      <div className="modal-body">
        <label className="form-label" htmlFor="edit-modal-name">
          {isProject ? "项目名称" : "任务名称"} <span className="req">*</span>
        </label>
        <input
          id="edit-modal-name"
          spellCheck={false}
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") save();
          }}
        />
        {isProject && (
          <>
            <label className="form-label" htmlFor="edit-modal-version" style={{ marginTop: 14 }}>
              项目版本 <span className="req">*</span>
            </label>
            <input
              id="edit-modal-version"
              placeholder="最长 10 个字符，如 v1.0"
              spellCheck={false}
              maxLength={10}
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") save();
              }}
            />
          </>
        )}
        <label className="form-label" htmlFor="edit-modal-desc" style={{ marginTop: 14 }}>
          {isProject ? "项目描述" : "任务描述"}
        </label>
        <textarea
          id="edit-modal-desc"
          rows={3}
          value={desc}
          onChange={(e) => setDesc(e.target.value)}
        />
      </div>
      <div className="modal-foot">
        <button type="button" className="small" onClick={s.closeEditModal}>
          取消
        </button>
        <button type="button" className="primary" onClick={save}>
          保存
        </button>
      </div>
    </Modal>
  );
}

export function ConfirmModal() {
  const s = useConsole();
  return (
    <Modal
      id="confirm-modal"
      open={!!s.confirm}
      title={s.confirm?.title || "确认"}
      titleId="confirm-title"
      dialogRole="alertdialog"
      describedBy="confirm-message"
      onClose={s.closeConfirm}
    >
      <div className="modal-body">
        <p id="confirm-message" style={{ margin: 0, lineHeight: 1.6 }}>
          {s.confirm?.message}
        </p>
      </div>
      <div className="modal-foot">
        <button type="button" className="small" onClick={s.closeConfirm}>
          取消
        </button>
        <button type="button" className="primary danger" onClick={s.confirmOk}>
          {s.confirm?.okText || "确认删除"}
        </button>
      </div>
    </Modal>
  );
}
