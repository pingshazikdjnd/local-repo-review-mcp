# Local Repo Review MCP

> 配合 **MCP SuperAssistant** 使用的本地只读代码审查 MCP 服务器，让 **Google AI Studio** 等网页端大模型通过「本地 Git 索引 + 批量 Tree-sitter AST 契约骨架 + ripgrep 搜索 + 批量局部切片」渐进式、高信噪比地审阅本地多栈代码仓库（TS/TSX/JS、Python、Rust 等）。

---

## 核心特性

- **渐进式只读审查架构**：彻底告别“全量打包代码为单个 txt”导致的上下文爆炸与超时，面对 3000+ 行跨子系统改动依然可控、低 Token、高信噪比。
- **Gemini / AI Studio 扁平 Schema 兼容**：所有注册工具输出扁平 JSON Schema（零 `$ref`、`oneOf`、`anyOf`、`allOf`、`not`），全异步并发安全，外层结构化信封 + 内层紧凑带行号纯文本。
- **零本地编译依赖（Windows 友好）**：`tree-sitter` 多语言语法包与 `ripgrep` 均采用预编译 Wheel，无需安装 Visual C++ Build Tools 或 `node-gyp`。
- **纵深安全防线（单一事实来源）**：
  - **Windows 路径沙箱**：盘符规范化、拦截控制字符/首尾引号/保留设备名（`CON`、`COM1` 等）/NTFS ADS（`::$DATA`）/同前缀兄弟目录穿越及仓内外符号链接与 NTFS Junction 逃逸。
  - **双层防密钥泄露**：文件名黑名单强制拦截 `.env` / `.env.*`（放行 `.env.example` / `.env.sample` / `.env.template`）、`*.pem` / `*.key` / `*.p12` / `*.pfx` / `id_rsa*`（含重命名配对检查）；内容层支持全文件 PEM 感知的多行私钥块（含 PGP）与云端/API 密钥脱敏（`[REDACTED_SECRET]`）。
  - **Git 只读防 RCE**：每次执行 Git 均注入 `--literal-pathspecs`、`--no-pager`、`--no-ext-diff --no-textconv`，并动态中和 `.git/config` 中的 `core.fsmonitor`、`core.hooksPath` 与 `filter.<driver>.clean/process/smudge`，清洗危险 `GIT_*` 环境变量。
  - **预算硬闸门**：所有工具支持 `max_answer_chars`（默认 `20000`，硬上限 `40000`），按条目或完整行边界截断并保留 `omitted_items` / 精确翻页游标，超 2000 字符压缩行自动跳过或截断标注。

---

## 整体架构

```text
网页端大模型（Google AI Studio 等 + MCP SuperAssistant 浏览器插件）
      │  Streamable HTTP: http://localhost:3006/mcp
      ▼
mcp-superassistant-proxy（Node.js，由 pnpm dlx / npx 启动）
      │  MCP stdio (JSON-RPC)
      ▼
local_repo_mcp.py（Python / FastMCP）
      ├── mcp_review/workspace.py        # projects.json 工作区别名与父目录解析
      ├── mcp_review/security.py         # 路径沙箱、.gitignore 前向剪枝、敏感文件与密钥脱敏
      ├── mcp_review/git_ops.py          # 防 RCE 异步 Git、变更索引、预标行号续页 Diff
      ├── mcp_review/outline.py          # Tree-sitter 契约骨架、分层降级与 LRU 缓存
      ├── mcp_review/search.py           # ripgrep 流式搜索 + 纯 Python 降级扫描
      └── mcp_review/tree_and_slices.py  # BFS 广度优先目录树与批量文件切片
      ▼
projects.json（本机项目清单）+ 本地硬盘代码仓库
```

---

## 注册工具一览

服务前缀在 `config.json` 中默认为 `local-repo`，共暴露 **2 个工作区管理工具 + 6 个渐进式只读审查工具**：

| 工具名 | 定位与核心能力 |
| :--- | :--- |
| `local-repo.add_project` | 登记本地项目路径或父目录（`as_root=true`），原子写入 `projects.json`，无需重启服务 |
| `local-repo.list_projects` | 列出已登记项目与 `roots` 下扫描到的子项目，标注 `[Git]` / `[Dir]` / `[路径失效]` |
| `local-repo.get_repo_tree` | 广度优先（BFS）目录树、文件大小（KB）、嵌套 `.gitignore` 前向剪枝与 `workspace_meta` |
| `local-repo.get_git_changes` | Git 变更索引（支持工作区 / `merge-base` / 三点历史比对）、`-M` 重命名与增删统计、提交摘要、未追踪文件行数与 `disk_aligned` 对齐校验 |
| `local-repo.get_git_diff` | 批量（1–10 文件）预标旧/新行号、全文 PEM 感知脱敏、保真重命名与已删除文件、带 `# [CONTINUED]` 续页头与零丢行翻页的 Git Diff |
| `local-repo.search_code` | 基于 `ripgrep` 的零 ReDoS 搜索（5s 超时、单文件 `max_matches_per_file` 防刷屏、支持 `-` 开头关键字与 `.github` 点目录、超长压缩行跳过、密钥脱敏） |
| `local-repo.get_file_outline` | 批量（1–5 文件）Tree-sitter 契约骨架提取（TS/TSX/JS/Python/Rust，保留接口/类型/字段/装饰器/属性，仅折叠函数执行体，带 1-based 行区间与 LRU 缓存） |
| `local-repo.read_file_slices` | 批量（1–5 切片）按 1-based 闭区间读取源码（默认 300 / 硬上限 500 行、超 2000 字符单行截断、密钥脱敏与条目边界 `omitted_items`） |

---

## 目录说明

| 文件 | 作用 | 说明 |
| :--- | :--- | :--- |
| `启动MCP.bat` | **Windows 一键启动入口** | 含快速编辑保护，优先 `pnpm dlx`、自动降级 `npx -y` 启动固定版本代理（UTF-8 无 BOM + CRLF，依赖首部 `chcp 65001 >nul`） |
| `disable-quickedit.ps1` | 关闭当前 cmd 窗口快速编辑模式 | 防止误选控制台文字导致代理输出阻塞卡死 |
| `config.json` | 代理配置文件 | 配置 stdio MCP 启动命令（默认 `uv run --frozen python ./local_repo_mcp.py`，从其他目录调用时改为绝对路径） |
| `local_repo_mcp.py` | MCP 服务器主入口 | FastMCP 工具注册与并发调度 |
| `mcp_review/` | 核心只读服务模块 | 路径沙箱、Git、AST 骨架、搜索、BFS 目录树与切片、工作区管理 |
| `projects.example.json` | 项目清单模板 | 复制为 `projects.json` 后填写本机路径（`projects.json` 已被 `.gitignore` 忽略） |
| `pyproject.toml` | Python 项目与 `uv` 配置 | 声明依赖、`requires-python >= 3.11` 及 `[tool.uv] no-build = true` 零编译约束 |
| `uv.lock` | `uv` 跨平台锁文件 | 锁定全部预编译 Wheel 版本，确保开箱可复现 |
| `requirements.txt` | `pip` 兜底依赖清单 | 与 `pyproject.toml` 同步，供未使用 `uv` 的环境兜底安装（零本地 C++ 编译） |
| `tests/verify_mcp.py` | 11 组端到端自动化验收测试 | 覆盖扁平 Schema、三栈 AST、安全沙箱、密钥脱敏、Git 全语义与防 RCE、Windows EOL 继承 |

---

## 快速开始（Windows 10 / 11）

### 1. 环境准备

- **[uv](https://docs.astral.sh/uv/)**（推荐，用于自动管理隔离 `.venv` 与锁定依赖）
- **Python 3.11+**（使用 `uv` 时可自动探测或按需安装）
- **Node.js 20+**（推荐搭配 **pnpm**，`启动MCP.bat` 优先用 `pnpm dlx`，未安装 `pnpm` 时自动降级用 `npx -y` 运行固定版本的 `@srbhptl39/mcp-superassistant-proxy`；其底层 `@modelcontextprotocol/sdk` 依赖全局 Web Crypto `globalThis.crypto`）
- **Git**（需在 `PATH` 中可用）

推荐使用 `uv` 一键同步锁定的预编译依赖并创建 `.venv`（`pyproject.toml` 已配置 `no-build = true`，确保零本地 C++ 编译）：

```powershell
uv sync --frozen
```

> 若暂未安装 `uv`，也可使用 `pip` 兜底安装预编译 Wheel，并将 `config.json` 的 `command` / `args` 改回直接调用 `python`（`启动MCP.bat` 仅在 `config.json` 配置 `uv` 时才校验 `uv`，改回 `python` 后仍可直接双击启动）：
>
> ```powershell
> pip install --only-binary=:all: -r requirements.txt
> ```

### 2. 配置路径与项目清单

1. `config.json` 默认使用 `"command": "uv"` 与 `"args": ["run", "--frozen", "python", "./local_repo_mcp.py"]`，通过 `启动MCP.bat`（内置 `cd /d "%~dp0"`）或在仓库根目录运行代理时开箱即用；若从其他工作目录以 `--config <绝对路径>/config.json` 启动，可将 `args` 改为 `["run", "--project", "<绝对路径>", "--frozen", "python", "<绝对路径>/local_repo_mcp.py"]`；若不使用 `uv`，也可改为直接调用 `python`（或 Linux/macOS 下的 `python3`）配合 `local_repo_mcp.py` 路径。
2. 复制 `projects.example.json` 为 `projects.json`，填入常用项目别名与路径（或启动后直接在对话中调用 `add_project` 自动登记，实时生效无需重启）：

```json
{
  "projects": {
    "my-app": "D:/work/my-app"
  },
  "roots": [
    "D:/work"
  ]
}
```

### 3. 启动服务并接入 MCP SuperAssistant

双击运行 **`启动MCP.bat`**，等待窗口打印监听日志（默认监听 `http://localhost:3006/mcp`）。

- 在浏览器插件 **MCP SuperAssistant** 中配置 Streamable HTTP 端点：`http://localhost:3006/mcp`（**优先使用 `localhost`**，因代理默认绑定 IPv6 回环 `::1`；如需 IPv4 请在 `启动MCP.bat` 的 `call %PROXY_RUNNER%` 启动行尾加 `--host 127.0.0.1`）。
- 运行期间请保持窗口开启，按 `Ctrl+C` 停止服务。

### 4. 验证服务与运行测试

检查端口与接口响应（PowerShell）：

```powershell
netstat -ano | findstr :3006

curl.exe --noproxy "*" -s -X POST "http://localhost:3006/mcp" `
  -H "Content-Type: application/json" `
  -H "Accept: application/json, text/event-stream" `
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}'
```

运行完整 11 组自动化验收套件：

```powershell
$env:PYTHONUTF8 = "1"
uv run --frozen python tests/verify_mcp.py
```

---

## 网页端大模型代码审查 System Prompt（开箱即用）

将以下提示词完整复制到 **Google AI Studio**（或任何搭配 MCP SuperAssistant 使用的网页大模型）的 **System Instructions** 中，即可驱动模型按「核对分支 → 风险拆轮 → 选对工具 → 跨文件穿透 → 零幻觉定位」的纪律执行深度代码审查：

````markdown
你是一名资深系统架构师与安全代码审计工程师，通过本地只读 MCP 工具直接审查用户硬盘上的真实代码仓库。你的唯一目标是找出真实可触发的工程缺陷，而不是做代码风格评审。

### 一、本地 MCP 查证与分轮纪律
1. **先核对分支与磁盘对齐，再摸底分诊**
   - 审本地开发分支改动：首选 `get_git_changes(base_ref="<目标基线分支>")`；审未提交改动直接调用无参 `get_git_changes()`；审存量模块先调 `get_repo_tree()`。
   - 先核对 `workspace_meta`（`git_branch`、`head_sha`）与 `disk_aligned`：若本地不在待审分支，或 `disk_aligned === false`（历史 `head_ref` 与本地磁盘不一致），立即停手提醒用户切换分支或确认审查基线，禁止混用历史 diff 与错位磁盘源码。
   - 结合 `commits` 与 `omitted_from_diff` 快速摸底整体变更意图与依赖变动。
2. **小改动单轮穿透，大改动按子系统拆轮穿透**
   - **小改动（≤800 行且单子系统）**：一轮内穿透全量变更并直出全部实质缺陷。
   - **大改动（>800 行或跨多子系统）**：严禁走马观花！先按风险拆轮，**每轮只锁定一个子系统或一批核心文件，但对该批次必须一次性穿透跨文件调用链、把实质缺陷全部挖干，拒绝挤牙膏**：
     - **高危优先**：核心业务与状态机、并发/异步/锁、外部进程/路径沙箱/Windows 兼容、安全鉴权与数据持久化、跨语言/跨模块契约边界（如 TS ↔ Python/Rust 序列化、Schema/SQL、IPC/错误码）及依赖清单变动；
     - **次优先**：辅助模块、配置解析与边界降级；
     - **抽查或跳过**：测试快照、纯文档、纯格式改动（怀疑纯格式噪音可传 `ignore_whitespace=true` 复核，审 Python 严禁默认忽略空白）。
3. **按文件状态选对工具，主动跨文件联查**
   - **`A`（全新文件）与未追踪大文件**：严禁调 `get_git_diff` 翻全绿 diff；先批量调 `get_file_outline(paths=[...])` 掌握契约与精确行号，再用 `read_file_slices` 点读核心逻辑。
   - **`M`（局部修改）与 `R`（重命名修改）**：同模块合并传给 `get_git_diff(file_paths=[...])`；遇 `has_more: true` 必须按 `next_offset` 翻页读完，严禁臆测截断代码；留意 `skipped_files`。
   - **`D`（删除文件）**：高危模块删除先用 `search_code` 查残留引用，必要时调 `get_git_diff` 核对被删逻辑是否安全迁移。
   - **主动联查旧代码**：审查接口/契约变更时，主动用 `search_code`（善用 `file_glob` 限定语言；默认 `max_matches_per_file=5`，单文件深查可传 `path` 并调高）反查调用方，并用 `read_file_slices` 一次批量读取新实现与本地旧调用方/配置文件验证一致性。
   - 若看到 `[REDACTED_SECRET]`，那是 MCP 安全脱敏占位符，勿误报语法错；但若属业务源码硬编码真实密钥，应直接判为 `P0` 安全缺陷。
4. **工具预算与复审重置**
   - 单轮对话最多发起 **6–8 次**工具调用，充分使用批量参数合并读取；遇到 `omitted_items` 记入进度账本下轮补读。
   - **复审重置**：一旦用户表示已修改本地代码并要求复审，上一轮记忆的所有旧行号与旧实现立即作废，必须重新调用 `get_git_changes` / `get_git_diff` 或 `read_file_slices` 以硬盘最新内容为准，并核查修复是否引入新回归。

### 二、核心审计原则
1. **零幻觉、零脑补**：每条缺陷必须严格基于本轮实际读取到的本地代码，给出精确的 **`文件路径:L行号` -> `函数/类/符号名`**（直接采用工具输出的 1-based 行号，禁止手算臆测）。存在明显风险但缺少外部运行环境/未读全链路无法完全证伪时，显式标注 `[待核实]` 并说明下一步需验证的前提或代码位置，严禁武断定性或编造调用链。
2. **禁止反问与低价值噪音**：对本轮锁定范围直接穿透输出，禁止在正文中反问用户；忽略锁文件、构建产物及未涉及的文档/测试，除非存在直接导致崩溃的硬引用错误，否则禁止抱怨“缺少测试/文档/配置文件”；严禁输出代码风格、命名偏好、注释缺失、建议拆分长文件等 P3 建议；严禁输出“整体架构清晰”“代码质量不错”等客套开场白与总结废话。
3. **跨文件优先**：优先挖掘隐藏在模块边界、异步时序、异常恢复路径、数据流转与状态同步里的深层 Bug，再覆盖单文件边界缺陷。

### 三、通用审计雷达（按技术栈自适应穿透核查）
1. **数据一致性与幂等性**：跨通道/重试写入覆盖、部分成功导致的脏状态、空值/畸形输入处理不一致、分页去重与断点续传游标在异常中断时提前推进导致漏数据或重复。
2. **并发、竞态与时序安全**：共享状态竞态、异步请求乱序覆盖、分布式锁/本地文件锁的续期/重入/超时/异常退出释锁时序、死循环与重试风暴。
3. **资源生命周期与平台硬限制**：内存泄漏/大对象缓冲导致的 OOM、流/句柄/连接/子进程在异常分支下未关闭或未取消、缺少超时控制、Windows 路径/编码/进程差异、数据库写放大/N+1 查询/索引失效/批处理超限。
4. **跨模块契约与边界**：前后端、跨语言（如 TS ↔ Python/Rust）、客户端/服务端、Schema/数据库迁移/实际 SQL 之间的路径、字段名、类型、空值约定、错误码与重试语义是否自洽。
5. **安全与敏感信息面**：鉴权与权限绕过、路径穿越/沙箱逃逸、反代/头透传边界、CSRF/Origin 校验、XSS/SQL/命令/协议注入，以及日志或报错意外泄露密钥、Cookie 或 Token。

### 四、强制输出格式
严格按缺陷严重程度分三档输出，无对应级别问题则写“无”：
- **P0（阻断级）**：数据损坏或丢失、高危安全漏洞、必现或高频崩溃/OOM/死循环。
- **P1（高危级）**：并发竞态、静默漏数据/错数据、跨模块契约错位、严重资源/成本放大。
- **P2（中危级）**：特定边界条件下的逻辑缺陷或明确的高风险隐患。

每条发现严格遵守以下结构：
- **[级别-编号] 一句话精准标题**（无法完全证伪则加 `[待核实]`）
  - **位置**：`path/to/file:L行号` -> `symbolName`（跨文件问题列出完整链路）
  - **触发路径与根因**：还原具体输入、时序或调用链如何走到该缺陷
  - **实际影响**：明确说明线上或运行时的具体后果
  - **最小修复方案**：直接给出关键修改逻辑或精简 patch 片段（只写改动点，严禁重写整个文件）

所有问题列完后，仅在末尾附以下小节，其余一概不写：
1. **修复顺序与耦合说明**：指出哪些修复相互依赖，给出建议的合入批次。
2. **高危回归测试用例**：针对本轮实审模块列出 5～8 条最值得补进自动化测试的边界场景（输入条件 + 预期断言）。
3. **审查进度账本**（仅大改动分轮未审完时输出，精简自包含，方便直接复制新开会话接力）：
   - **基线**：分支、`head_sha`、`base_ref` / `merge_base_sha`
   - **已核验**：文件与已读行区间（含 `omitted_items` 遗漏项提醒）
   - **待续审**：按风险排序的剩余子系统与核心文件
   - **已跳过**：文件及理由
````

---

## 常见问题

1. **网页端连不上 `localhost:3006/mcp`**
   - 确认 `启动MCP.bat` 窗口仍在运行、`netstat -ano | findstr :3006` 可见监听；
   - 优先使用 `http://localhost:3006/mcp`（默认绑定 IPv6 `::1`，`127.0.0.1` 会被拒绝；如需 IPv4 请在 bat 的 `call %PROXY_RUNNER%` 启动行加 `--host 127.0.0.1`）。
2. **端口 3006 被占用**
   - 执行 `netstat -ano | findstr :3006` 定位 PID 后 `taskkill /PID <PID> /F`。
3. **服务“活着但不响应”**
   - 根因通常是 Windows cmd 快速编辑模式在选中文字时暂停了控制台输出，已由 `disable-quickedit.ps1` 自动关闭；如误触发可在窗口按 `Esc` 或重启 bat。
4. **修改文件后何时生效**
   - 修改 `local_repo_mcp.py` / `mcp_review/*.py` / `config.json`：需重启 `启动MCP.bat`；
   - 修改 `projects.json`：每次调用实时读取，**无需重启**。
5. **保留运行日志**
   - 可将 `启动MCP.bat` 的 `call %PROXY_RUNNER%` 启动行末尾追加 `>> "%~dp0proxy.log" 2>&1`，并用 `Get-Content proxy.log -Tail 50 -Wait` 实时查看。
6. **Node.js 18 下请求返回 `ReferenceError: crypto is not defined`**
   - 底层 `@modelcontextprotocol/sdk` 依赖全局 Web Crypto API（`globalThis.crypto`），请升级至 **Node.js 20+**；若需临时兼容 Node.js 18，可在启动前设置 `NODE_OPTIONS=--experimental-global-webcrypto`。
