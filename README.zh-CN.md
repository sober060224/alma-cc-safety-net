# alma-cc-safety-net

> 在 Alma 里拦截危险命令与密钥文件访问，直接运行原封不动的上游 CC Safety Net v2.12.7 引擎。

[English README](README.md)

![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)
![License](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)
![Alma](https://img.shields.io/badge/Alma-plugin-8b5cf6)

> **说明 — 社区移植：** 这是 [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net)（作者 **J Liew**，MIT 许可）的非官方社区移植版。上游 v2.12.7 引擎原样放在 `vendor/cc-safety-net/` 下；本插件挂钩 Alma 的 `tool.willExecute` 事件，直接调用上游引擎核心管线（`E`、`l`、`Lt`、`p`、`z`、`ue`、`te`），因此上游所有内置规则族、`policy.json`、自定义规则集（rulebook）和环境变量开关跑的都是上游原版逻辑。

## 上游规则覆盖（v2.12.7）

[官方仓库](https://github.com/kenryu42/cc-safety-net) / [官方文档](https://ccsafetynet.com/docs) 中列出的所有上游拦截规则族都由内置引擎评估并生效：

| 上游规则族 | 典型例子 | 本插件状态 |
|---|---|---|
| 灾难级删除/设备规则（Catastrophic） | `rm -rf /`、fork 炸弹、`mkfs`、`dd` 写裸设备 | 已生效（`rm.*`、`device.*` 等） |
| Git 破坏性规则 | `git reset --hard`、`git push --force`、`git clean -fd` | 已生效（`git.*`）；只能按上游 `policy.json` 覆盖或 worktree 模式放宽 |
| 文件系统破坏性规则 | 敏感目标递归强删、危险 `find -delete` | 已生效（`rm.*`、`find.*`） |
| 磁盘与设备命令 | 格式化、分区、裸盘覆写 | 已生效 |
| 网络规则 | 云元数据 `169.254.169.254`、反弹 shell、危险 `curl`/`wget` 管道或上传 | 已生效（`network.*`）；Strict 额外拦截远程上传 |
| `unshare` / 用户命名空间 | 沙箱/权限绕过 `unshare` | 已生效 |
| Git 元数据保护 | 写入 `.git/hooks/*` 等 git 元数据 | 已生效（`guard.git-metadata`）；`.git/config` 写入按上游策略允许 |
| 受保护的 `policy.json` | 写入/修改 `.cc-safety-net/policy.json` | 已生效（`guard.policy-config`）；`Read` 读取策略文件允许 |
| PowerShell 命令 | `Remove-Item -Recurse -Force`、混淆/编码 PowerShell | 已生效（`powershell` 模式） |
| Shell 包装器与解释器单行命令 | `bash -c`、`sh -c`、`python -c`/`node -e` 危险代码（Paranoid 拦截全部单行解释器） | 已生效 |
| 容器运行 | 特权或挂载宿主目录的破坏性容器命令 | 已生效 |
| Heredoc 与文件脚本 | 不可验证的 heredoc（Strict 拦截不支持的 heredoc）、脚本文件内容 | 按上游档位语义生效 |
| 不可解析/超长命令 | `analysis.limit`（超限始终拦截）、`analysis.strict-unparseable`（Strict/Paranoid） | 已生效 |
| 密钥保护 — 文件名规则（basename） | `.env`、`.npmrc`、`.netrc`、`.git-credentials`（含上游豁免如 `.env.example`） | 已生效（`secret.basename.*`） |
| 密钥保护 — 用户目录规则（home） | `~/.ssh/id_*`、`~/.aws/credentials`、`~/.gnupg` 等 | 已生效（`secret.home.*`） |
| 密钥保护 — 变体与扩展名规则 | `id_rsa`/`id_ed25519` 变体、`.pem`/`.key` 等 | 已生效（`secret.extension.*` 等） |
| 密钥保护 — Coding CLI 凭据层（默认开） | Claude Code / Codex / Gemini 等 CLI 凭据目录 | 已生效 |
| 密钥保护 — Coding CLI 配置层（默认关） | CLI 配置文件 | 按上游默认策略关闭，可由 `policy.json` 开启 |
| 用户 `denyPaths` / 豁免路径 | `policy.json` 的 `deny_paths` 与豁免 | 已生效 |
| 自定义规则集（`rulebook_version` 1 与 2） | v1 `command`+`subcommand`+`block_args`；v2 `command`+`match.command_path`/`any_args`/`exclude_args`；`overrides` | 已生效，每次工具调用从磁盘实时读取（`custom.<book>/<rule>`） |
| `transparent_wrappers` 与 `command_tools` | 自定义透明包装器、`ops_bash` 等第三方 shell 工具（含自定义 `command` 参数、`cwd` 参数或 `false`） | 已生效（引擎内部解析 `rule.json`） |

## 工具与参数覆盖范围

| 类别 | 工具名（shell 工具名大小写不敏感） | 检查的参数 | 路由 / 模式 |
|---|---|---|---|
| Shell 命令 | `Bash`、`PowerShell`、`pwsh`、`sh`、`zsh`、`cmd`（含 `BASH`、`PWSH` 等大小写变体） | `command`、`script`、`cmd`（字符串或字符串数组） | 上游命令分析（`Bash`/`cmd` 用 `auto`，PowerShell/pwsh 用 `powershell`，sh/zsh 用 `posix`） |
| 文件/路径工具 — 上游原生路由 | `Read`、`Write`、`Edit`、`MultiEdit`、`NotebookEdit`、`EditHashline`、`WriteFile`、`ReadFile`、`ReplaceFileContent`、`LS`、`ListDir`、`Glob`、`Grep` | `path`、`file_path`、`filePath`、`notebook_path`、`target_file`、`destination`、`edits[].file_path` 等引擎键；`Glob` 查 `pattern` 与 `path`；`Grep` 查 `path`（`pattern` 是搜索正则，不是路径） | 上游 `E()` 分类路由（`path` / `glob` / `grep`） |
| 文件/路径工具 — 显式路径回退 | `EditFile`、`DeleteFile`、`Move`、`Rename`、`Copy` 以及其余非 shell 工具 | 上述标准键加 `source`、`source_file`、`source_path`、`old_path`、`oldpath`、`destination`、`destination_path`、`new_path`、`target`、`target_path`、`dir`、`directory`、`dirpath`、`from`、`to` 及嵌套 `edits[]` | 先走上游 `E()` 路由；若放行且路由非 `path`，把额外路径值逐一交给上游 `path` 路由复核 |
| 补丁工具 | `apply_patch`、`Patch` | `patch`、`input`（上游补丁解析器） | 上游 `patch` 路由（`E()`）+ 路径回退 |
| 代码执行工具 | `run_script`、`run_code` | `code` 或 `script` 中裸调用 `sh(...)`、`execSync(...)`、`exec(...)`、`spawnSync(...)` 的字面量及字面量 `+` 静态拼接（支持无 `${}` 的反引号），以及 `alma("subcmd")` 字面量（还原为 `alma subcmd`） | 每条提取出的命令串按 shell 命令检查（`auto`） |


## 效果示例

| 输入 | 结果 |
|---|---|
| `Bash` `git reset --hard` | 拦截（`git.reset-hard`） |
| `sh` 执行 `cat .env` / `cmd` 执行 `git reset --hard` | 拦截（`secret.basename.env` / `git.reset-hard`） |
| `Move` 参数 `{"source": ".env", "destination": "x"}` | 拦截（`secret.basename.env`） |
| `Write`/`Edit` 修改 `.cc-safety-net/policy.json` | 拦截（`guard.policy-config`） |
| `run_script` 代码 `execSync("git reset " + "--hard")` | 拦截（`git.reset-hard`） |
| `Bash` 执行 `alma lead spawn alma --file /tmp/brief.md` / `Read` 读 `README.md` | 放行 |

**拦截时模型看到的固定文案**（Alma `output.cancel = true` 的硬编码返回）：

```text
Tool execution cancelled by plugin hook: Bash
```

**用户**同时会收到带完整 `ruleId` 和脱敏 `reason` 的通知，审计记录（已脱敏）追加到 `audit.jsonl`。

## 安装

Alma 会拉取 `main` 分支 zip 并解压到 `~/.config/alma/plugins/alma-cc-safety-net`。仓库根目录有 `manifest.json`，`vendor/` 已提交（Alma 不执行 `npm install`）。

**方式 A — 用 GitHub URL 安装（REST 字段是 `sourcePath`，不是 `url`）：**

```bash
curl -X POST http://localhost:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"https://github.com/sober060224/alma-cc-safety-net"}'
```

**方式 B — 先 clone 到本地，再用本地路径安装：**

```bash
git clone https://github.com/sober060224/alma-cc-safety-net.git
curl -X POST http://localhost:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"本地克隆目录的绝对路径"}'
```

也可在桌面端 **Settings → Plugins → Install** 填 GitHub 地址。

> **避免重复拦截：** 若同一 Alma 实例还开着旧的合并插件 `alma-ponytail-safety`（它也拦 Bash），请只启用其中一个安全钩子插件。

## 配置

插件每次评估都调用上游 `l()` 快照 `process.env`，因此官方环境变量全部直接生效：

| 环境变量 | 作用 |
|---|---|
| `CC_SAFETY_NET_HOME` | 用户级配置根目录（默认 `~/.cc-safety-net`），移动用户 `policy.json` 与 `rules/`；不移动项目配置，也不移动审计日志。 |
| `CC_SAFETY_NET_LEVEL` | `standard`（默认）/`strict`/`paranoid`。只会把 `policy.json` 的 `safety.level` 调高，不会调低。 |
| `CC_SAFETY_NET_STRICT` | `1` 或 `true` 强制开启 Strict（`fail_closed`）能力：拦截不可解析命令、不支持的 heredoc、动态删除目标、远程上传、密钥文件元数据探测。 |
| `CC_SAFETY_NET_PARANOID` | `1` 或 `true` 同时开启 `paranoid_rm` 和 `paranoid_interpreters`（本身不开启 `fail_closed`）。 |
| `CC_SAFETY_NET_PARANOID_RM` | `1` 或 `true` 拦截非临时路径的 `rm -r`/`rm -rf`/`find -delete`（工作目录内也拦）。 |
| `CC_SAFETY_NET_PARANOID_INTERPRETERS` | `1` 或 `true` 拦截所有解释器单行命令（`python -c`、`node -e` 等）。 |
| `CC_SAFETY_NET_WORKTREE` | `1` 或 `true` 在已确认的 linked git worktree 内放宽本地丢弃类 git 规则。 |
| `CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY` | `1`/`true` 时项目策略只能收紧、不能放宽用户策略。 |
| `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` | `1` 或 `true` 把钩子/引擎异常（不包括明确 `deny`）从 fail-open 改为 fail-closed。 |

**策略与自定义规则文件：**
- 用户级：`<CC_SAFETY_NET_HOME>/policy.json` 与 `<CC_SAFETY_NET_HOME>/rules/rule.json`（及 `rules/<name>/rulebook.json`）。
- 项目级：`<cwd>/.cc-safety-net/policy.json` 与 `<cwd>/.cc-safety-net/rules/rule.json`（及 `rules/<name>/rulebook.json`）。上游只在解析出的 `cwd` 这一层查找项目 `.cc-safety-net/`，不向上遍历父目录。规则文件每次工具调用实时从磁盘读取，改完下一次调用即生效。
- `rule.json` 里的 `command_tools`（如 `["ops_bash", {"name": "ctx_execute", "command": "code"}]`）能把第三方 shell 工具纳入完整的命令规则分析。

**Legacy 文件名更正：** 上游真正的旧配置文件名是 **`.safety-net.json`**（项目根）和 **`~/.cc-safety-net/config.json`**（用户目录），不是 `safety-net.json`；运行时**不读**它们，需用 `npx -y cc-safety-net rule migrate` 迁移。

**`cwd` 解析顺序：** `args.cwd` → `input.context.cwd` / `input.context.workspacePath` → Alma 服务进程的 `process.cwd()`。

**审计位置：** `context.storagePath`（Windows 下 `%APPDATA%/alma/plugin-storage/alma-cc-safety-net/`）下的 `audit.jsonl`（每次至少有一个检查目标的评估都会写（含放行，以及 `run_script.unparsed-sh` 计数）；目标数为 0 的评估提前返回、不写目标审计记录）与 `last-decision.json`。这里是今后**唯一**的审计去向：插件调用上游引擎时固定传 `getSessionId: () => null`，上游不再往 `~/.cc-safety-net/logs` 写自己的会话日志。此前已经存在的上游历史日志原样保留，不做删除或迁移。

## 已知限制（运行时边界，非遗漏规则）

- **拦截原因不回传给模型：** Alma 只给模型看 `Tool execution cancelled by plugin hook: <tool>`，完整 `ruleId`/`reason` 请看桌面通知或 `audit.jsonl`。
- **`run_script` 静态提取边界：** 只把裸调用 `sh`/`execSync`/`exec`/`spawnSync` 中的字符串字面量及其 `+` 拼接直接作为 shell 命令送检；`alma("subcmd")` 字面量会还原为 `alma subcmd` 走同一套上游命令检查（因此 `alma("git reset --hard")` 会被拦截）。由于 `alma("...")` 整串会按命令行送检，参数里未加引号的危险词序列可能命中上游字符串级检查；把内部检索词用引号包起来即可避免这类误报。无法静态解析为受检命令串的调用——点号 `.sh(...)`（如 `obj.sh(...)`）、已知 child_process 接收者（`cp`、`child_process`、`childProcess` 或 `require("child_process")`）上的 `.exec`/`.execSync`/`.spawnSync`、真实代码里的局部函数别名（`const s = sh; s(...)`、`const s = globalThis.sh; s(...)`）以及运行期动态值（`sh(cmdVar)`、`sh("rm -rf " + dir)`、带 `${}` 模板）——一律 fail-open：只累加 unparsed 计数并写入 `decision: "allow"`、`ruleId: "run_script.unparsed-sh"` 的审计记录，不会仅因未解析而拦截。**降噪说明：** 未知接收者的点号调用或正则风格的 `.exec(...)`（如 `re.exec("abc")`）、`function name(...)` 函数声明（如 `function alma(cmd) {}`、`function sh(...) {}`）以及字符串或注释里长得像别名赋值的文本，均**不会**增加 unparsed 计数或写 `run_script.unparsed-sh` 审计。仍需注意的边界：字符串/注释里通过 `eval` 等动态执行的代码静态扫描器看不到；接收者不叫 `cp`/`child_process`/`childProcess` 的 child_process 调用也不会按间接调用计入 unparsed。
- **`cwd` 回退：** 当前 Alma 的 `tool.willExecute` context 不含工作区路径，若 `args.cwd` 也未传，项目级 `.cc-safety-net/policy.json` 会按 Alma 服务进程 `cwd` 解析。
- **`/cc-safety-net` 仍需过一轮模型：** 在 `chat.message.willSend` 改写提示词（支持 `/cc-safety-net` 与 `/cc-safety-net logs`）。

## 引擎加载与上游升级

本插件在运行时直接动态 import `vendor/cc-safety-net/dist/chunks/` 下的 chunk 文件（通过间接的 `new Function('s', 'return import(s)')`，因此 `bun build` 不会把它们内联进 `dist/main.js`）。升级上游时：替换 `vendor/cc-safety-net/` 原文件 → 更新 `src/policy-resolver.ts` 的 chunk 文件名（v2.12.7 为 `index-1ncqt359.js`、`index-pkpjs3ap.js`、`index-9rttc9th.js`）→ 核对压缩导出名（核心 `E, l, Lt, p, te, ue, h`，审计 `z, ke`，文档 `le`）→ 跑测试并更新版本号。

## 开发与许可

```bash
bun build main.ts --target node --format esm --outdir dist
bun test
```

CI（`.github/workflows/ci.yml`）在 `ubuntu-latest` 上跑构建和测试。测试使用临时 `CC_SAFETY_NET_HOME`、临时项目目录和临时状态目录，绝不读写真实用户配置目录。

MIT — 见 [LICENSE](LICENSE) 与 [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE)。上游作者 **J Liew**（`kenryu42/cc-safety-net`），Alma 移植 `sober060224`。
