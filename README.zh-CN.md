# alma-cc-safety-net

> 在 Alma 里拦截危险命令与密钥文件访问，使用与上游完全一致的 CC Safety Net v2.12.7 引擎。

[English README](README.md)

![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)
![License](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)
![Alma](https://img.shields.io/badge/Alma-plugin-8b5cf6)

> **说明 — 社区移植：** 这是 [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net)（作者 **J Liew**，MIT 许可）的非官方社区移植版。上游 v2.12.7 引擎原样放在 `vendor/cc-safety-net/` 下，本插件只负责对接 Alma 的 `tool.willExecute` 钩子。

## 功能特性

- **Shell 命令防护：** 检查 `Bash`（`shell: "auto"`）、`PowerShell` 与 `pwsh`（`shell: "powershell"`）命令，如 `git reset --hard`、递归强删等。工具名大小写不敏感，`BASH`、`PWSH` 同样受保护。
- **非 shell 工具防护：** `Read`/`Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`EditHashline`/`Glob`/`Grep` 等经上游分类函数 `E(toolName)` 映射（`patch`/`grep`/`glob`/`path`/`unknown`），拦截对 `.cc-safety-net/policy.json`、git 元数据、`.env`、私钥、云凭据等敏感路径的访问。
- **`run_script` 的 `sh()` 检查：** 从 `args.code` 中提取字面量 `sh("...")` / `sh('...')` / ``sh(`...`)``（不含 `${}` 的模板字符串）命令并交给同一套引擎检查；带 `${}` 插值的模板字符串与其他动态形式记为 unparsed。
- **与 pi / 上游共用配置：** 支持 `CC_SAFETY_NET_HOME`（默认 `~/.cc-safety-net`）、项目 `.cc-safety-net/policy.json`、自定义规则集及 `CC_SAFETY_NET_LEVEL` / `STRICT` / `PARANOID*` 等环境变量。
- **官方异常策略：** 明确 `deny` 一律拦截；引擎报错或加载失败默认 **fail-open（放行并记审计）**，设置 `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE=1`（或 `true`）才改为 fail-closed。
- **脱敏审计与弹窗通知：** 每次评估（包括放行）都会写入一条经脱敏的 `audit.jsonl` 记录（fail-open 记录同样脱敏：引擎可用时用上游脱敏器，加载失败时用本地兜底脱敏），每次拦截额外弹出带 `ruleId` 与 `reason` 的桌面通知。
- **`/cc-safety-net` 命令：** 把 `/cc-safety-net` 和 `/cc-safety-net logs` 改写为模型指令，附带官方使用指南或读取审计摘要的请求。

## 效果示例

| 输入 | 结果 |
|---|---|
| `Bash` 执行 `git reset --hard` | 拦截（`git.reset-hard`） |
| `Read` 读取 `.env` | 拦截（`secret.basename.env`） |
| `Write`/`Edit` 改 `.cc-safety-net/policy.json` | 拦截（`guard.policy-config`） |
| `run_script` 里 `sh("git reset --hard")` | 拦截（`git.reset-hard`） |
| `Read` 读 `README.md`、`echo hello` | 放行 |

**拦截时模型看到的固定文案**（Alma `output.cancel = true` 的硬编码返回）：

```text
Tool execution cancelled by plugin hook: Bash
```

**用户**同时会收到带完整 `reason`/`ruleId` 的通知，且审计记录（已脱敏）追加到 `audit.jsonl`。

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

## 使用与配置

- **状态查询：** 调用命令 `alma-cc-safety-net.status`（例如 `POST /api/plugins/execute-command`，body `{"commandId":"alma-cc-safety-net.status"}`），返回 `configHome`、审计目录、`vendorLoaded`、异常开关状态及最近 10 条判定。
- **聊天内命令：** `/cc-safety-net`（查看官方说明）、`/cc-safety-net logs`（让模型读取并总结最近 15 条审计）。
- **主要环境变量：** `CC_SAFETY_NET_HOME`（默认 `~/.cc-safety-net`）、`CC_SAFETY_NET_LEVEL`（`standard`/`strict`/`paranoid`）、`CC_SAFETY_NET_STRICT`、`CC_SAFETY_NET_PARANOID`、`CC_SAFETY_NET_PARANOID_RM`、`CC_SAFETY_NET_PARANOID_INTERPRETERS`、`CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY`、`CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE`。
- **Legacy 文件名更正：** 上游真正的旧配置文件名是 **`.safety-net.json`**（项目根）和 **`~/.cc-safety-net/config.json`**（用户目录），不是 `safety-net.json`；引擎运行时不读它们，需用 `npx -y cc-safety-net rule migrate` 迁移。
- **审计位置：** `context.storagePath`（Windows 下 `%APPDATA%/alma/plugin-storage/alma-cc-safety-net/`）下的 `audit.jsonl` 与 `last-decision.json`。官方 `ccsn logs` 读的是上游自己的 `.cc-safety-net/logs/` 目录，和本插件的 `audit.jsonl` 不是同一个文件。

## 已知限制

- **拦截原因不回传给模型：** Alma 只给模型看 `Tool execution cancelled by plugin hook: <tool>`，模型可能换个写法重试；完整原因请看桌面通知或 `audit.jsonl`。
- **`run_script` 只覆盖字面量 `sh(...)`：** 单引号、双引号或不含 `${}` 的反引号字符串会被提取；`sh("rm -rf " + dir)`、模板 `${}` 拼接、`sh(cmd)` 变量、`execSync(...)` 等动态形式提取不到，按 fail-open 放行并在审计里以 `run_script.unparsed-sh` 记数。
- **`cwd` 回退：** `tool.willExecute` 的 `context` 不含工作区路径、Bash 参数也没有 `cwd`，默认回退到 Alma 服务进程的 `process.cwd()`。isolated 线程或绑定到其他工作区的线程，项目级 `.cc-safety-net/policy.json` 可能按错误的目录解析。
- **`/cc-safety-net` 仍需过一轮模型：** Alma 没有原生斜杠命令拦截入口，本插件在 `chat.message.willSend` 改写提示词让模型作答。

## 引擎加载与上游升级

本插件在运行时直接动态 import `vendor/cc-safety-net/dist/chunks/` 下的 chunk 文件（通过间接的 `new Function('s', 'return import(s)')`，因此 `bun build` 不会把它们内联进 `dist/main.js`）。这是有意为之：上游 `dist/api.js` 只导出处理 shell 命令字符串的 `checkCommand`，非 shell 工具分类、评估、脱敏和内置指南都在 chunk 的压缩导出里；静态 import 会把约 400 KB 代码打进 bundle，并产生状态不同的第二份模块实例。

升级上游依赖的步骤：

1. 用新上游 release 的 `dist/api.js`、`dist/chunks/`、`LICENSE`、`package.json` 替换 `vendor/cc-safety-net/`（保持不改动）。
2. 查看 `vendor/cc-safety-net/dist/chunks/` 下新的 chunk 文件名，更新 `src/policy-resolver.ts` 的 `doLoadEngine` 里四处 `dynamicImport(...)` 路径（v2.12.7 为 `index-1ncqt359.js`、`index-atntx3e5.js`、`index-pkpjs3ap.js`、`index-9rttc9th.js`）。
3. 核对这些压缩导出名在新 bundle 里仍存在（核心 chunk 的 `E, l, Lt, p, te, ue, h`，审计包装的 `z, ke`，文档 chunk 的 `le`）；缺失时 `loadEngine` 会抛 `vendor chunk is missing expected function: <name>`。
4. 跑 `bun test` 与 `bun run build`，并更新 `README.md`、`README.zh-CN.md`、`CHANGELOG.md` 里的版本引用。

## 开发与许可

```bash
bun build main.ts --target node --format esm --outdir dist
bun test
```

MIT — 见 [LICENSE](LICENSE) 与 [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE)。上游作者 **J Liew**（`kenryu42/cc-safety-net`），Alma 移植 `sober060224`。
