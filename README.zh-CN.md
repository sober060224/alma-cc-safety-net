# alma-cc-safety-net

**在 Alma 里拦截危险命令与密钥文件访问，直接运行原封不动的上游 CC Safety Net v2.12.7 引擎。**

[English README](README.md)

[![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)](https://github.com/sober060224/alma-cc-safety-net/releases)
[![License: MIT](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)](LICENSE)
Alma >= 0.1.0

> **说明 — 社区移植：** 这是 [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net)（作者 **J Liew**，MIT 许可）的非官方社区移植版。上游 v2.12.7 引擎原样放在 `vendor/cc-safety-net/` 下；本插件挂钩 Alma 的 `tool.willExecute` 事件，直接调用上游引擎核心管线（`E`、`l`、`Lt`、`p`、`z`、`ue`、`te`），因此上游所有内置规则族、`policy.json`、自定义规则集（rulebook）和环境变量开关跑的都是上游原版逻辑。

## 目录

- [功能特性](#功能特性)
- [效果示例](#效果示例)
- [安装](#安装)
- [用法](#用法)
- [配置](#配置)
- [覆盖范围与规则细节](#覆盖范围与规则细节)
- [已知限制](#已知限制)
- [开发](#开发)
- [致谢与许可](#致谢与许可)

## 功能特性

- 通过内置的上游命令分析器拦截 `Bash` / `PowerShell` 命令（`git reset --hard`、`rm -rf /`、反弹 shell、危险下载等）。
- 为文件、搜索与补丁类工具保护密钥文件与敏感路径（`.env`、SSH/AWS 密钥、私钥扩展名、Coding CLI 凭据库）。
- 通过上游 `E()` 分类器检查 `Read`、`Write`、`Edit`、`MultiEdit`、`Glob`、`Grep`、`apply_patch` 等带路径参数的工具，并对非标准工具名提供显式路径回退。
- 从 `run_script` / `run_code` 中静态提取 `sh(...)` / `execSync(...)` / `alma("...")` 字面量调用并检查还原出的命令。
- 通过 `CC_SAFETY_NET_HOME`、`policy.json`、实时重载的自定义规则集以及所有 `CC_SAFETY_NET_*` 环境变量共享上游配置。
- 把脱敏审计记录写入插件存储，并在桌面通知里展示拦截原因；模型只看到 Alma 的通用取消文案。
- 注册一条宿主命令（`status`），并通过 `/cc-safety-net` 改写提示词提供内置使用指南与最近审计日志。

<details>
<summary>完整规则族覆盖表（上游 v2.12.7）</summary>

[官方仓库](https://github.com/kenryu42/cc-safety-net) / [官方文档](https://ccsafetynet.com/docs) 中列出的所有上游拦截规则族都由内置引擎评估并生效：

| 上游规则族 | 典型例子 | 本插件状态 |
|---|---|---|
| 灾难级删除/设备规则（Catastrophic） | `rm -rf /`、fork 炸弹、`mkfs`、`dd` 写裸设备 | 已生效（`rm.*`、`device.*` 等） |
| Git 破坏性规则 | `git reset --hard`、`git push --force`、`git clean -fd`、分支/历史破坏 | 已生效（`git.*`）；只能按上游 `policy.json` 覆盖或 worktree 模式放宽 |
| 文件系统破坏性规则 | 敏感目标递归强删、危险 `find -delete`、权限破坏 | 已生效（`rm.*`、`find.*`） |
| 磁盘与设备命令 | 格式化、分区、裸盘覆写 | 已生效 |
| 网络规则 | 云元数据 `169.254.169.254`、反弹 shell、危险 `curl`/`wget` 管道或上传 | 已生效（`network.*`）；Strict 额外拦截远程上传 |
| `unshare` / 用户命名空间 | 沙箱/权限绕过 `unshare` | 已生效 |
| Git 元数据保护 | 通过非文件/非 shell 路径写入 `.git/hooks/*` 等 git 元数据 | 已生效（`guard.git-metadata`）；`.git/config` 写入按上游策略允许 |
| 受保护的 `policy.json` | 写入/修改 `.cc-safety-net/policy.json` 或规则配置 | 已生效（`guard.policy-config`）；`Read` 读取策略文件允许 |
| PowerShell 命令 | `Remove-Item -Recurse -Force`、混淆/编码 PowerShell | 已生效（`powershell` 模式） |
| Shell 包装器与解释器单行命令 | `bash -c`、`sh -c`、`python -c`/`node -e` 危险代码（Paranoid 拦截全部单行解释器） | 已生效 |
| 容器运行 | 特权或挂载宿主目录的破坏性容器命令 | 已生效 |
| Heredoc 与文件脚本 | 不可验证的 heredoc（Strict 拦截不支持的 heredoc）、脚本文件内容 | 按上游档位语义生效 |
| 不可解析/超长命令 | `analysis.limit`（超限始终拦截）、`analysis.strict-unparseable`（Strict/Paranoid） | 已生效 |
| 密钥保护 — 文件名规则（basename） | `.env`、`.env.*`（含 `.env.example` 等豁免）、`.npmrc`、`.netrc`、`.git-credentials` | 已生效（`secret.basename.*`） |
| 密钥保护 — 用户目录规则（home） | `~/.ssh/id_*`、`~/.aws/credentials`、`~/.gnupg`、kube/docker/git 凭据 | 已生效（`secret.home.*`） |
| 密钥保护 — 变体与扩展名规则 | 私钥、`id_rsa`/`id_ed25519` 变体、`.pem`/`.key`/`.p12` 扩展名 | 已生效（`secret.extension.*` 等） |
| 密钥保护 — Coding CLI 凭据层（默认开） | Claude Code / Codex / OpenAI / Gemini CLI 凭据库 | 已生效 |
| 密钥保护 — Coding CLI 配置层（默认关） | 含认证配置的 CLI 配置文件 | 按上游默认策略关闭，与上游一致 |
| 用户 `denyPaths` / 豁免路径 | `policy.json` 的 `deny_paths` 与 `allow_paths` | 通过上游策略引擎生效 |
| 自定义规则集（`rulebook_version` 1 与 2） | v1 `rules` + `subcommand`/`block_args`；v2 `command` + `match.command_path`/`any_args`/`exclude_args`；`overrides` | 已生效，每次工具调用从磁盘实时读取（`custom.<book>/<rule>`） |
| `transparent_wrappers` 与 `command_tools` | 自定义透明包装器（如 `rtk`）、第三方 shell 工具（`ops_bash`、自定义 `command` 参数、`cwd` 参数或 `false`） | 通过引擎内部的 `rule.json` 解析生效 |

</details>

## 效果示例

| 输入 | 结果 |
|---|---|
| `Bash` `git reset --hard` | 拦截（`git.reset-hard`） |
| `sh` 执行 `cat .env` / `cmd` 执行 `git reset --hard` | 拦截（`secret.basename.env` / `git.reset-hard`） |
| `Read` `{"file_path": ".env"}` / `Move` `{"source": ".env", "destination": "x"}` | 拦截（`secret.basename.env`） |
| `Write`/`Edit` 修改 `.cc-safety-net/policy.json` | 拦截（`guard.policy-config`） |
| `apply_patch` 新增 `.env` | 拦截（`secret.basename.env`） |
| `run_script` 代码 `execSync("git reset " + "--hard")` | 拦截（`git.reset-hard`） |
| `Bash` 执行 `alma lead spawn alma --file /tmp/brief.md` / `Read` 读 `README.md` / `echo hello` | 放行 |

**拦截时模型看到的固定文案**（Alma `output.cancel = true` 的硬编码返回）：

```text
Tool execution cancelled by plugin hook: Bash
```

**用户**同时会收到带完整 `ruleId` 和脱敏 `reason` 的桌面通知，脱敏记录也会追加到 `audit.jsonl`。

## 安装

无需 `npm install`：内置引擎随包提交，Alma 会把仓库直接解压到 `~/.config/alma/plugins/alma-cc-safety-net`。

1. **Alma 桌面端（Settings → Plugins → Install）：**填入 GitHub 地址 `https://github.com/sober060224/alma-cc-safety-net`。
2. **插件 REST 接口：**

```bash
curl -X POST http://127.0.0.1:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"https://github.com/sober060224/alma-cc-safety-net","source":"global"}'
```

3. **先 clone 到本地，再用绝对路径安装：**

```bash
git clone https://github.com/sober060224/alma-cc-safety-net.git
curl -X POST http://127.0.0.1:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"/absolute/path/to/alma-cc-safety-net","source":"global"}'
```

> **避免重复拦截：** 若同一 Alma 实例还开着另一个 `cc-safety-net` 钩子插件（如旧的合并插件 `alma-ponytail-safety`），请关掉它的 Bash 拦截，或只启用一个安全插件，避免命令被检查两遍。

## 用法

本插件提供一条宿主命令和一个提示词改写入口：

- **`status` 命令** — 唯一注册的 Alma 命令（`manifest.json` 的 `contributes.commands` id 为 `status`，在 `main.ts` 中注册且不接受参数；通过 REST 调用时 commandId 为 `alma-cc-safety-net.status`）。返回插件版本、配置根目录、状态目录、审计文件路径、内置引擎是否加载、失败模式开关、`CC_SAFETY_NET_*` 环境变量标志，以及最近 10 条审计记录。

```bash
curl -X POST http://127.0.0.1:23001/api/plugins/execute-command \
  -H "Content-Type: application/json" \
  -d '{"commandId":"alma-cc-safety-net.status","args":[]}'
```

- **`/cc-safety-net` 提示词改写** — 不是宿主原生 slash 命令。插件在 `chat.message.willSend` 中用正则 `^[/@$]cc-safety-net(?:\b|:)/i` 匹配待发送的消息，并在到达模型前改写 prompt：
  - `/cc-safety-net`（或下面两种之外的任意参数）返回基于内置上游参考文档的使用指南。
  - `/cc-safety-net logs` 与 `/cc-safety-net audit` 等价：都会让模型读取 `<stateDir>/audit.jsonl` 并总结最近 15 条审计记录。

## 配置

插件每次评估都调用上游 `l()` 快照 `process.env`，因此官方环境变量全部直接生效：

| 环境变量 | 作用 |
|---|---|
| `CC_SAFETY_NET_HOME` | 用户级配置根目录（默认 `~/.cc-safety-net`）：移动用户 `policy.json` 与 `rules/`（`rule.json`、`<book>/rulebook.json`）。不移动项目文件，也不移动审计日志。 |
| `CC_SAFETY_NET_LEVEL` | `standard`（默认）/`strict`/`paranoid`。只会把 `policy.json` 的 `safety.level` 调高，不会调低。 |
| `CC_SAFETY_NET_STRICT` | `1` 或 `true` 强制开启 `fail_closed`（Strict）能力：拦截不可解析命令、不支持的 heredoc、动态删除目标、远程上传、密钥文件元数据探测。 |
| `CC_SAFETY_NET_PARANOID` | `1` 或 `true` 同时开启 `paranoid_rm` 和 `paranoid_interpreters`（本身不开启 `fail_closed`）。 |
| `CC_SAFETY_NET_PARANOID_RM` | `1` 或 `true` 拦截非临时路径的 `rm -r`/`rm -rf`/`find -delete`（工作目录内也拦）。 |
| `CC_SAFETY_NET_PARANOID_INTERPRETERS` | `1` 或 `true` 拦截所有解释器单行命令（`python -c`、`node -e` 等）。 |
| `CC_SAFETY_NET_WORKTREE` | `1` 或 `true` 在已确认的 linked git worktree 内放宽本地丢弃类 git 规则。 |
| `CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY` | `1`/`true` 时项目策略只能收紧、不能放宽用户策略。 |
| `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` | `1` 或 `true` 把钩子/引擎异常（不包括明确 `deny`）从 fail-open 改为 fail-closed。 |
| `CC_SAFETY_NET_AUDIT_HOME` | 重定向上游引擎自身的审计根目录（`<CC_SAFETY_NET_AUDIT_HOME>/.cc-safety-net/logs`）。对本插件审计无影响：本插件固定传 `getSessionId: () => null` 关闭上游会话日志，审计只写入 `context.storagePath/audit.jsonl`。 |

旧版 `SAFETY_NET_*` 别名以及 `CC_SAFETY_NET_AUDIT_SCOPE` / `CC_SAFETY_NET_DEBUG` 同样由上游 `l()` 直接读取。

**策略与自定义规则文件：**

- 用户级：`<CC_SAFETY_NET_HOME>/policy.json` 与 `<CC_SAFETY_NET_HOME>/rules/rule.json`（及 `rules/<name>/rulebook.json`）。
- 项目级：`<cwd>/.cc-safety-net/policy.json` 与 `<cwd>/.cc-safety-net/rules/rule.json`（及 `rules/<name>/rulebook.json`）。上游只在解析出的 `cwd` 这一层查找项目 `.cc-safety-net/`，不向上遍历父目录。规则文件每次工具调用实时从磁盘读取，改完下一次调用即生效。
- `rule.json` 里的 `command_tools`（如 `["ops_bash", {"name": "ctx_execute", "command": "code"}]`）能把第三方 shell 工具纳入完整的命令规则分析。

**Legacy 文件名更正：** 上游真正的旧配置文件名是 **`.safety-net.json`**（项目根）和 **`~/.cc-safety-net/config.json`**（用户目录），不是 `safety-net.json`；运行时**不读**它们，需用 `npx -y cc-safety-net rule migrate` 迁移。

**`cwd` 解析顺序：** `args.cwd` → `input.context.cwd` / `input.context.workspacePath` → Alma 服务进程的 `process.cwd()`。

**状态与审计位置：** `context.storagePath`（Windows 下 `%APPDATA%/alma/plugin-storage/alma-cc-safety-net/`），回退到 `context.globalStoragePath` 或 `~/.config/alma/cc-safety-net`。只有至少有一个检查目标的评估才会写审计记录（放行与拦截都写）；未解析的脚本片段（`run_script.unparsed-sh`）只记审计、不拦截。文件：`audit.jsonl`（追加式 JSONL）与 `last-decision.json`。这里是**唯一**的审计去向：插件调用上游引擎时固定传 `getSessionId: () => null`，上游不再往 `~/.cc-safety-net/logs` 写会话日志；此前已存在的上游日志原样保留。

## 覆盖范围与规则细节

| 类别 | 工具名（shell 工具名大小写不敏感） | 检查的参数 | 路由 / 模式 |
|---|---|---|---|
| Shell 命令 | `Bash`、`PowerShell`、`pwsh`、`sh`、`zsh`、`cmd`（含 `BASH`、`PWSH` 等大小写变体） | `command`、`script`、`cmd`（字符串或字符串数组） | 上游命令分析（`Bash`/`cmd` 用 `auto`，PowerShell/pwsh 用 `powershell`，sh/zsh 用 `posix`） |
| 文件/路径工具 — 上游原生路由 | `Read`、`Write`、`Edit`、`MultiEdit`、`NotebookEdit`、`EditHashline`、`WriteFile`、`ReadFile`、`ReplaceFileContent`、`LS`、`ListDir`、`Glob`、`Grep` | `path`、`file_path`、`filePath`、`notebook_path`、`target_file`、`destination`、`edits[].file_path` 等引擎键；`Glob` 查 `pattern` 与 `path`；`Grep` 查 `path`（`pattern` 是搜索正则，不是路径） | 上游 `E()` 分类路由（`path` / `glob` / `grep`） |
| 文件/路径工具 — 显式路径回退 | `EditFile`、`DeleteFile`、`Move`、`Rename`、`Copy` 以及其余非 shell 工具 | 上述标准键加 `source`、`source_file`、`source_path`、`old_path`、`oldpath`、`destination`、`destination_path`、`new_path`、`target`、`target_path`、`dir`、`directory`、`dirpath`、`from`、`to`、`files`、`paths` 及嵌套 `edits[]` 路径字段 | 先走上游 `E()` 路由；若放行且路由非 `path`，把额外路径值逐一交给上游 `path` 路由复核 |
| 补丁工具 | `apply_patch`、`Patch` | `patch`、`input`（上游补丁解析器） | 上游 `patch` 路由（`E()`）+ 路径回退 |
| 代码执行工具 | `run_script`、`run_code` | `code` 或 `script` 中裸调用 `sh(...)`、`execSync(...)`、`exec(...)`、`spawnSync(...)` 的字面量及字面量 `+` 静态拼接（支持无 `${}` 的反引号），以及 `alma("subcmd")` 字面量（还原为 `alma subcmd`） | 每条提取出的命令串按 shell 命令检查（`auto`） |

完整规则族表见上方 [功能特性](#功能特性) 的折叠块。

## 已知限制

- **宿主不暴露工作目录：** 当前 Alma 的 `tool.willExecute` context 只含 `{threadId, messageId, source, ...}`，没有工作区路径。若 `args.cwd` 也未传，相对路径规则与项目级 `.cc-safety-net/policy.json` 会回退到 Alma 服务进程目录。
- **模型只看到通用取消文案：** Alma 的 `output.cancel = true` 硬编码 `Tool execution cancelled by plugin hook: <tool>`。完整 `ruleId` 与 `reason` 只写入审计记录和桌面通知。
- **动态拼接脚本 fail-open：** `run_script` / `run_code` 中无法静态提取为受检命令串的调用（点号 `.sh(...)`、已知 child_process 接收者上的 `.exec`/`.execSync`/`.spawnSync`、局部别名、运行期动态值）不会被拦截，只记 `run_script.unparsed-sh` 审计。降噪：未知接收者或正则风格的 `.exec(...)`、函数声明、字符串/注释里像别名的文本均不计入 unparsed。
- **拦截原因写审计与通知：** 用户在桌面通知或 `audit.jsonl` 中看到完整 `ruleId` 与脱敏 `reason`；不能指望模型看到或转述它们。
- **`/cc-safety-net` 仍需过一轮模型：** Alma 没有原生 slash 命令拦截器；插件在 `chat.message.willSend` 里改写用户提示词。

## 开发

```bash
bun run build   # bun build main.ts --target node --format esm --outdir dist
bun test        # 单元测试，使用隔离的临时配置/项目/状态目录
```

**CI（`.github/workflows/ci.yml`）：** 在推送到 `main`、`v*` tag 以及 pull request 时触发；矩阵为 `ubuntu-latest` + `windows-latest`，`fail-fast: false`；`oven-sh/setup-bun@v2` 使用 `bun-version: latest`；步骤依次为：版本一致性校验（`manifest.json` 与 `package.json` 一致，`v*` tag 时 tag 必须等于 manifest 版本）、`bun run build`、`bun test`。测试使用隔离的临时 `CC_SAFETY_NET_HOME`、临时项目目录和临时状态目录，绝不读写真实用户配置目录。

**配套 ponytail 仓库：** [alma-ponytail](https://github.com/sober060224/alma-ponytail) 使用相同的触发条件（`push` 到 `main` / `v*` tag、`pull_request`）和同样的双 OS 矩阵与 `fail-fast: false`，bun 版本固定，步骤为先测试后构建。

**引擎加载与上游升级：** 本插件在运行时通过间接的 `new Function('s', 'return import(s)')` 动态 import `context.extensionPath` 下 `vendor/cc-safety-net/dist/chunks/` 的 chunk 文件，因此 `bun build` 不会把它们内联进 `dist/main.js`。升级上游步骤：

1. 用新的上游 `dist/api.js`、`dist/chunks/`、`LICENSE` 和 `package.json` 原样替换 `vendor/cc-safety-net/`。
2. 更新 `src/policy-resolver.ts` 的 `dynamicImport(...)` 路径（v2.12.7 为 `index-1ncqt359.js`、`index-pkpjs3ap.js`、`index-9rttc9th.js`）。
3. 核对压缩导出名（核心 `E, l, Lt, p, te, ue, h`，审计 `z, ke`，文档 `le`）仍然存在。
4. 运行 `bun test` 与 `bun run build`，并更新 README/CHANGELOG 版本号。

## 致谢与许可

MIT — 见 [LICENSE](LICENSE) 与 [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE)。

- 上游 **cc-safety-net** v2.12.7：Copyright (c) **J Liew** — https://github.com/kenryu42/cc-safety-net
- Alma 社区移植：`sober060224`
