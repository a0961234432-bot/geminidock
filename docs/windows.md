# GeminiDock for Windows 11

Windows 11 版 `geminidock` 通过 `--force-renderer-accessibility` + Windows UI Automation（`win_helper.cs` → `gemini-win-helper.exe`，由系统内置 .NET Framework 4.x `csc.exe` 零警告编译）在后台驱动官方桌面版 `Gemini.exe`，保留上游 `mcp_server.py` 与 Python 3.9+ 零外部依赖原则。

> **为何不使用 CDP（`--remote-debugging-port`）？**
> 实测 Windows 官方 `Gemini.exe app-1.29.3` 内置安全检查，携带 `--remote-debugging-port` 会主动拒绝启动（`[security] refusing to start`）；改用官方 `--force-renderer-accessibility` + Windows UIA 可在后台读取与操作 `RootWebArea`。实测提示：调用 Chromium UIA `ValuePattern.SetValue` 写入提示词时，窗口可能短暂取得前台焦点（`fg_after_is_gemini=True`），但无需剪贴板或全局模拟按键。

## 安装与自检

```powershell
# 1. 预检（不写盘）
.\install.ps1 -DryRun -AddPath -CreateShortcut
.\scripts\setup-agent.ps1 -Agent antigravity -DryRun

# 2. 正式安装
.\install.ps1 -AddPath -CreateShortcut
.\scripts\setup-agent.ps1 -Agent antigravity

# 3. 8 维度环境体检
.\scripts\doctor.ps1
```

- **启动快捷方式**：`-CreateShortcut` 会在桌面创建 `Gemini (GeminiDock A11y).lnk` 并携带 `--force-renderer-accessibility` 启动。若 `Gemini.exe` 已在运行但未带此参数，`gemini-win-helper.exe` **绝不会强制关闭既有窗口**，仅返回退出码 `10` 提示重开。
- **Skill 隔离**：Antigravity Skill 固定安装于 `~/.agents/skills/gemini-app/SKILL.md`，严禁放入 `~/.gemini/config/skills/`，避免 Gemini 桌面版读取造成递归套娃。
- **无弹窗后台轮询**：`gemini-app-run` 在 Windows 下对所有子进程（`gemini-win-helper.exe`、`csc.exe`、`icacls`、`taskkill`）统一附加 `CREATE_NO_WINDOW` 与 `stdin=DEVNULL`，避免后台轮询闪烁黑窗。

## 确认卡安全分级（L2 自动 / L3 拦截）

`win_helper.cs`（点击前实时拦截）与 `win_backend.py`（`gemini-app-run` 第二层复核与共用策略测试基准）双重防线（Fail-Closed）：

- **L2 自动放行**：目标挂载目录内的常规读写与测试（如 `pytest`、`python -m unittest`、`git status`、`git diff`，完整支持含空格路径如 `D:\My Projects\geminidock`）。Windows 下默认每 `10s` 检查一次确认卡（可通过 `GEMINI_APP_RUN_CONTINUE_CHECK_SEC` 覆盖；macOS 保持 `60s`）。
- **L3 强制拦截（不点击，回报 `exit 17`）**：
  - 空白、缺少 `--mount-dir`、上下文不足或超长（`>16384` 字符）的确认卡文本
  - 破坏性 Git 命令（含 `.exe`、参数插入如 `git -C . push`、`git --work-tree=. push`、`git reset`、`rebase`、`clean`、`checkout --`/`-f`/`--force`/`.`、`restore .`、`branch -D`/`--delete`）
  - 破坏性文件或系统命令（`rm -rf`、`Remove-Item`、`ri -`、`del`、`erase`、`rmdir`、`rd /s`、`iex`、`setx`、`reg add/delete`、`schtasks`、`icacls`）
  - 敏感路径（`.env`、`keystore`、`credentials`、`id_rsa`、`id_ed25519`、`.gemini\config`、`C:\Windows`、`System32`）
  - 路径穿越（`../`、`/../`、`\..\`）、UNC 路径（`\\server\share`）、兄弟目录前缀碰撞（如 `geminidock_evil\`）及任何超出目标 `--mount-dir` 的外部磁盘路径（含正斜杠 `C:/OtherRepo/...`）

## 多账号与已连接文件夹

- **多账号识别**：直接解码 `%LOCALAPPDATA%\Google\Gemini\Config\account_config` 的 protobuf field 4（`active_user_alias`，如 `user1` / `user2`），严格隔离不同账号目录。
- **已连接文件夹**：登记于 `%LOCALAPPDATA%\geminidock\connected_folders.json`（按 `accounts.<alias>` 隔离），禁止挂载磁盘根目录（`C:\`、`A:\`）、用户主目录或系统目录。请同步在 Gemini 桌面版 **设置 → 任务 → 关联的文件夹** 授权对应目录。
- **界面兼容**：`win_helper.cs` 兼容繁中 / 简中 / 英文 UIA 标签，已过滤空白输入框 placeholder（如 `Ask Gemini` / `问问 Gemini` / `提出後續問題`）与历史残留 `IsEnabled=false` 的 `允许` 按钮。

## 常见退出码

| 退出码 | 说明 |
| :---: | :--- |
| `0` | 成功（`result.md` 末行为 `DONE`） |
| `10` | `Gemini.exe` 未启用 `--force-renderer-accessibility`（缺少 `RootWebArea`） |
| `11` | `Gemini.exe` 未安装、未运行或找不到主窗口 |
| `12` | 会话、任务模式、输入框或模型切换异常 |
| `13` | 目录未连接、禁止挂载根目录或无空闲会话槽位 |
| `14` | 发送失败或 `MAYBE_SENT`（防重派） |
| `17` | 确认卡触发 **L3 安全拦截**或等待人工确认超时 |
