"""OpenAPI 3.0 description for the SOInsight web console."""

from soinsight.version import __version__


def build_openapi_spec() -> dict:
    """OpenAPI 3.0 description of every console HTTP endpoint."""

    def body_response(description: str) -> dict:
        return {
            "description": description,
            "content": {
                "application/json": {
                    "schema": {"type": "object", "additionalProperties": True}
                }
            },
        }

    error_response = {
        "description": "请求错误",
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/Error"}
            }
        },
    }

    def query(name: str, description: str, schema: dict | None = None, required: bool = False) -> dict:
        return {
            "name": name,
            "in": "query",
            "required": required,
            "description": description,
            "schema": schema or {"type": "string"},
        }

    def path_param(name: str, description: str, schema: dict | None = None) -> dict:
        return {
            "name": name,
            "in": "path",
            "required": True,
            "description": description,
            "schema": schema or {"type": "string"},
        }

    def operation(
        tag: str,
        summary: str,
        operation_id: str,
        *,
        description: str | None = None,
        parameters: list[dict] | None = None,
        request_body: dict | None = None,
        responses: dict | None = None,
    ) -> dict:
        item: dict = {
            "tags": [tag],
            "summary": summary,
            "operationId": operation_id,
            "responses": responses or {"200": body_response("成功")},
        }
        if description:
            item["description"] = description
        if parameters:
            item["parameters"] = parameters
        if request_body:
            item["requestBody"] = request_body
        return item

    id_param = lambda name, label: path_param(name, label, {"type": "integer", "minimum": 1})

    analyze_params = [
        query("mode", "分析模式", {"type": "string", "enum": ["single", "multi", "scan"], "default": "single"}),
        query("capability", "单能力模式下的能力 ID（mode=single）"),
        query("capabilities", "多能力模式下的能力 ID 列表，逗号分隔（mode=multi）"),
        query("modules", "组合扫描的模块列表，逗号分隔（mode=scan，默认 basic,advanced,security）"),
        query("project_id", "写入本地任务状态时所属项目 ID", {"type": "integer", "minimum": 1}),
        query("task_name", "任务名称（指定 project_id 时落库）"),
        query("task_description", "任务描述（指定 project_id 时落库）"),
        query("path", "服务器上的绝对路径目标（文件或目录）"),
        query("include", "目录批量展开时的包含通配符，逗号分隔"),
        query("exclude", "目录批量展开时的排除通配符，逗号分隔"),
        {
            "name": "X-Filename",
            "in": "header",
            "required": False,
            "description": "上传目标文件名；与原始请求体字节配合使用（path 与上传二选一）",
            "schema": {"type": "string"},
        },
    ]
    upload_body = {
        "required": False,
        "description": "直接上传目标文件字节（最大 128 MiB），文件名放在 X-Filename 头",
        "content": {
            "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
        },
    }
    patch_query = [
        query("name", "新名称；省略表示保持原样"),
        query("description", "新描述；空字符串表示清空"),
    ]

    paths: dict[str, dict] = {
        "/api/openapi.json": {
            "get": operation(
                "System",
                "获取 OpenAPI 3.0 接口描述",
                "getOpenApiSpec",
                responses={"200": body_response("OpenAPI 文档")},
            )
        },
        "/api/docs": {
            "get": operation(
                "System",
                "打开交互式 API 文档页",
                "getApiDocs",
                responses={
                    "200": {
                        "description": "HTML 文档页",
                        "content": {"text/html": {"schema": {"type": "string"}}},
                    }
                },
            )
        },
        "/api/health": {
            "get": operation(
                "System",
                "服务与运行环境状态",
                "getHealth",
                description="返回版本、Python、平台、仓库根目录、已注册 Analyzer 与超时上限。",
            )
        },
        "/api/modules": {
            "get": operation("System", "产品能力目录", "getModules")
        },
        "/api/samples": {
            "get": operation("System", "验证样本列表", "getSamples")
        },
        "/api/presets": {
            "get": operation("Presets", "预置分析脚本列表", "listPresets"),
            "post": operation(
                "Presets",
                "保存一个预置分析脚本",
                "createPreset",
                parameters=[
                    query("name", "预置名称", required=True),
                    query("mode", "保存模式", {"type": "string", "enum": ["multi", "scan"], "default": "multi"}),
                    query("capabilities", "能力 ID 列表，逗号分隔（mode=multi 时必填）"),
                ],
                responses={"200": body_response("预置已保存"), "400": error_response},
            ),
        },
        "/api/presets/{preset_id}": {
            "patch": operation(
                "Presets",
                "编辑一个预置分析脚本",
                "updatePreset",
                parameters=[
                    path_param("preset_id", "预置脚本 ID"),
                    query("name", "新名称；省略表示保持原样"),
                    query("mode", "新模式", {"type": "string", "enum": ["multi", "scan"]}),
                    query("capabilities", "能力 ID 列表，逗号分隔"),
                ],
                responses={"200": body_response("预置已更新"), "400": error_response, "404": error_response},
            ),
            "delete": operation(
                "Presets",
                "删除一个预置分析脚本",
                "deletePreset",
                parameters=[path_param("preset_id", "预置脚本 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/projects": {
            "get": operation("Projects", "项目列表", "listProjects"),
            "post": operation(
                "Projects",
                "创建项目",
                "createProject",
                parameters=[
                    query("name", "项目名称（唯一）", required=True),
                    query("description", "项目描述"),
                    query("version", "项目版本（必填，最长 10 个字符）", required=True),
                ],
                responses={"200": body_response("项目已创建"), "400": error_response, "409": error_response},
            ),
        },
        "/api/projects/{project_id}": {
            "patch": operation(
                "Projects",
                "编辑项目",
                "updateProject",
                parameters=[
                    id_param("project_id", "项目 ID"),
                    *patch_query,
                    query("version", "项目版本（提供时不能为空，最长 10 个字符）；省略保持原样"),
                ],
                responses={"200": body_response("项目已更新"), "400": error_response, "404": error_response},
            ),
            "delete": operation(
                "Projects",
                "删除项目及其全部任务",
                "deleteProject",
                parameters=[id_param("project_id", "项目 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/projects/{project_id}/tasks": {
            "get": operation(
                "Projects",
                "某项目下的任务列表",
                "listProjectTasks",
                parameters=[id_param("project_id", "项目 ID")],
            )
        },
        "/api/overview": {
            "get": operation("System", "总览聚合数据", "getOverview")
        },
        "/api/settings": {
            "get": operation("System", "读取服务设置", "getSettings"),
            "patch": operation(
                "System",
                "修改服务设置",
                "updateSettings",
                parameters=[
                    query(
                        "analysis_timeout_seconds",
                        "单次分析超时上限（秒，10-3600）",
                        {"type": "integer", "minimum": 10, "maximum": 3600},
                    ),
                    query(
                        "max_upload_mb",
                        "上传文件大小上限（MiB，1-1024）",
                        {"type": "integer", "minimum": 1, "maximum": 1024},
                    ),
                    query(
                        "max_reports_kept",
                        "报告保留数量（份，1-200）",
                        {"type": "integer", "minimum": 1, "maximum": 200},
                    ),
                    query(
                        "max_concurrent_analyses",
                        "最大并发分析数（1-8）",
                        {"type": "integer", "minimum": 1, "maximum": 8},
                    ),
                    query(
                        "max_results_kept",
                        "运行结果保留数量（0-5000，0 表示不按数量清理）",
                        {"type": "integer", "minimum": 0, "maximum": 5000},
                    ),
                    query(
                        "result_retention_days",
                        "结果按天保留（天，0 表示不按天数清理）",
                        {"type": "integer", "minimum": 0, "maximum": 3650},
                    ),
                    query(
                        "max_tasks_kept",
                        "任务保留数量（0-10000，0 表示不自动清理）",
                        {"type": "integer", "minimum": 0, "maximum": 10000},
                    ),
                ],
                responses={"200": body_response("设置已保存"), "400": error_response},
            ),
        },
        "/api/tasks": {
            "get": operation("Tasks", "全量任务列表", "listTasks")
        },
        "/api/task-runs": {
            "get": operation(
                "Tasks",
                "跨项目的运行实例列表（筛选、排序、分页）",
                "listAllTaskRuns",
                parameters=[
                    query("project_id", "按项目 ID 筛选，all 表示全部"),
                    query(
                        "status",
                        "按状态筛选：all / finished / success / failed / running",
                        {
                            "type": "string",
                            "enum": ["all", "finished", "success", "failed", "running"],
                            "default": "all",
                        },
                    ),
                    query("q", "搜索项目、任务、目标或实例序号"),
                    query("page", "页码（从 1 开始）", {"type": "integer", "minimum": 1, "default": 1}),
                    query(
                        "page_size",
                        "每页数量（1-200，默认 20）",
                        {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
                    ),
                ],
            )
        },
        "/api/tasks/{task_id}": {
            "get": operation(
                "Tasks",
                "任务详情",
                "getTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={"200": body_response("任务详情"), "404": error_response},
            ),
            "patch": operation(
                "Tasks",
                "编辑任务名称、描述或分析项配置",
                "updateTask",
                parameters=[
                    id_param("task_id", "任务 ID"),
                    *patch_query,
                    query("mode", "分析模式", {"type": "string", "enum": ["single", "multi", "scan"]}),
                    query("capabilities", "能力 ID 列表，逗号分隔"),
                    query("modules", "组合扫描的模块列表，逗号分隔"),
                ],
                responses={"200": body_response("任务已更新"), "404": error_response},
            ),
            "delete": operation(
                "Tasks",
                "删除单个任务",
                "deleteTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/tasks/{task_id}/runs": {
            "get": operation(
                "Tasks",
                "某任务的运行实例列表",
                "listTaskRuns",
                parameters=[id_param("task_id", "任务 ID")],
            )
        },
        "/api/tasks/{task_id}/run": {
            "post": operation(
                "Tasks",
                "按任务已有配置异步重跑",
                "rerunTask",
                parameters=[id_param("task_id", "任务 ID")],
                responses={
                    "200": body_response("已创建运行实例"),
                    "404": error_response,
                    "409": error_response,
                    "429": error_response,
                },
            )
        },
        "/api/task-runs/{run_id}": {
            "get": operation(
                "Tasks",
                "运行实例详情（含完整分析结果；summary=1 仅返回分析器元数据）",
                "getTaskRun",
                parameters=[
                    id_param("run_id", "运行实例 ID"),
                    query(
                        "summary",
                        "为 1 时返回轻量摘要，分析器正文通过 analyzer 接口按需拉取",
                        {"type": "string", "enum": ["0", "1"]},
                    ),
                ],
                responses={"200": body_response("实例详情"), "404": error_response},
            ),
            "delete": operation(
                "Tasks",
                "删除单个运行实例",
                "deleteTaskRun",
                parameters=[id_param("run_id", "运行实例 ID")],
                responses={"200": body_response("已删除"), "404": error_response},
            ),
        },
        "/api/task-runs/{run_id}/analyzer/{analyzer_id}": {
            "get": operation(
                "Tasks",
                "按需读取某个分析器的完整结果",
                "getTaskRunAnalyzer",
                parameters=[
                    id_param("run_id", "运行实例 ID"),
                    path_param("analyzer_id", "分析器 ID", {"type": "string"}),
                ],
                responses={"200": body_response("分析器结果"), "404": error_response},
            )
        },
        "/api/task-runs/{run_id}/target": {
            "get": operation(
                "Tasks",
                "按需读取批量结果中某个目标的完整结果",
                "getTaskRunTarget",
                parameters=[
                    id_param("run_id", "运行实例 ID"),
                    query("path", "批量结果中的目标路径", required=True),
                ],
                responses={"200": body_response("目标结果"), "404": error_response},
            )
        },
        "/api/task-runs/{run_id}/cancel": {
            "post": operation(
                "Tasks",
                "取消排队中或运行中的任务实例",
                "cancelTaskRun",
                parameters=[id_param("run_id", "运行实例 ID")],
                responses={"200": body_response("已请求取消"), "404": error_response},
            )
        },
        "/api/analyze": {
            "post": operation(
                "Analysis",
                "同步执行一次分析",
                "analyze",
                description="单能力 / 多选能力 / 组合扫描三种模式；目标通过 path 指定或直接上传文件字节。",
                parameters=analyze_params,
                request_body=upload_body,
                responses={
                    "200": body_response("分析结果 {ok, exit_code, command, duration_ms, payload, task?}"),
                    "400": error_response,
                },
            )
        },
        "/api/jobs": {
            "post": operation(
                "Analysis",
                "创建后台深度扫描任务",
                "createJob",
                description="默认全量能力扫描，进度通过 /api/jobs/{job_id}/log 轮询。",
                parameters=analyze_params,
                request_body=upload_body,
                responses={"200": body_response("后台任务已创建 {ok, job}"), "400": error_response},
            )
        },
        "/api/jobs/{job_id}/log": {
            "get": operation(
                "Analysis",
                "增量获取后台任务日志",
                "getJobLog",
                parameters=[
                    path_param("job_id", "后台任务 ID（12 位十六进制）", {"type": "string", "pattern": "^[0-9a-f]{12}$"}),
                    query("offset", "已读取的日志行偏移", {"type": "integer", "minimum": 0, "default": 0}),
                ],
                responses={"200": body_response("增量日志"), "404": error_response},
            )
        },
        "/api/jobs/{job_id}/result": {
            "get": operation(
                "Analysis",
                "获取后台任务完整结果",
                "getJobResult",
                parameters=[
                    path_param("job_id", "后台任务 ID（12 位十六进制）", {"type": "string", "pattern": "^[0-9a-f]{12}$"})
                ],
                responses={"200": body_response("完整 CLI JSON"), "404": error_response, "409": error_response},
            )
        },
        "/api/cancel": {
            "post": operation(
                "Analysis",
                "终止正在运行的同步分析子进程",
                "cancelAnalysis",
                responses={"200": body_response("{ok, cancelled}")},
            )
        },
        "/api/report": {
            "get": operation(
                "Reports",
                "下载服务端保存的分析报告 JSON",
                "downloadReport",
                parameters=[query("name", "报告文件名", required=True)],
                responses={
                    "200": {
                        "description": "报告文件内容",
                        "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
                    },
                    "404": error_response,
                },
            )
        },
    }

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "SOInsight Web Console API",
            "version": __version__,
            "description": "SOInsight 本地 Web 控制台 HTTP 接口（仅绑定回环地址，默认端口 8791）。",
        },
        "servers": [{"url": "/", "description": "当前控制台服务"}],
        "tags": [
            {"name": "System", "description": "服务状态、能力目录与总览"},
            {"name": "Projects", "description": "项目与项目任务"},
            {"name": "Tasks", "description": "任务与运行实例"},
            {"name": "Presets", "description": "预置分析脚本"},
            {"name": "Analysis", "description": "同步分析与后台深度扫描"},
            {"name": "Reports", "description": "分析报告下载"},
        ],
        "paths": paths,
        "components": {
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["ok", "error"],
                    "properties": {
                        "ok": {"type": "boolean", "enum": [False]},
                        "error": {"type": "string", "description": "错误说明"},
                    },
                }
            }
        },
    }
