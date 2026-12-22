# 分析脚本（预置 preset）

这个目录存放控制台「分析脚本」的 JSON 文件，**受 git 管理**，随仓库一起分发到
GitHub；换一台机器 `git clone` 下来就能直接套用这些脚本（项目与任务数据不在仓库里，
它们保存在本地 `backend/.soinsight/`，不进 git）。

## 文件格式

一个脚本一个文件，文件名就是脚本 id（只含 ASCII，纯中文名回退 `preset-<sha1 前 12 位>`）：

```json
{
  "name": "常规审计",
  "mode": "multi",
  "capabilities": ["basic.elf", "basic.file"]
}
```

- `name`：显示名称，最长 60 字，只能包含中英文、数字、空格和 `.` `_` `-`
- `mode`：`multi`（按 `capabilities` 勾选）或 `scan`（组合扫描）
- `capabilities`：勾选的能力 ID 列表；`mode=scan` 时为空数组

## 和数据库的关系

`backend/.soinsight/web.db` 里的 `presets` 表只是这些文件的**镜像**：
保存脚本时只写 JSON 文件，读取（`GET /api/presets`）时按文件全量对账同步进表，
文件是唯一真相源；`web.db` 已被 `.gitignore` 忽略，不进仓库。

## 相关

- 控制台代码：`backend/src/soinsight/web/console.py`（`_list_presets` / `_save_preset`）
- 旧版数据迁移：`backend/scripts/migrate_storage.py`