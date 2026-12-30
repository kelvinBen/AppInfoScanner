#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
# AppInfoScanner i18n：按系统语言输出提示。
# 优先级 APPINFO_LANG > LC_ALL/LC_MESSAGES/LANG > locale 探测，判不了默认 zh。
# 只翻译 UI 提示(标题/错误/进度/摘要)；config 里的 CVE/权限/厂商说明是用户数据，不译。
import os
import locale
import string

_LANG = None

# key 为代码中的消息模板(静态串或带 {} 的动态模板)，值为各语言译文
_CATALOG = {
    # ---- AI 语义复核 ----
    "[*] AI verify: {} files / {} hits, granularity={}": {"zh": "[*] AI 复核: {} 个文件 / {} 条命中, 粒度={}", "en": "[*] AI verify: {} files / {} hits, granularity={}"},
    "[-] AI verify: all providers failed, skip remaining": {"zh": "[-] AI 复核: 全部 provider 失败, 跳过剩余批次", "en": "[-] AI verify: all providers failed, skip remaining"},
    "[*] AI verify done: {} verdicts ({} confirm)": {"zh": "[*] AI 复核完成: {} 条判定 ({} 条确认)", "en": "[*] AI verify done: {} verdicts ({} confirm)"},
    "[*] Deploy rules to workspace: {}": {"zh": "[*] 部署规则库到工作区: {}", "en": "[*] Deploy rules to workspace: {}"},
    "[*] Split rules {} keys -> rules.toml (config backup: {})": {"zh": "[*] 已拆分 {} 个规则键 -> rules.toml (config 备份: {})", "en": "[*] Split rules {} keys -> rules.toml (config backup: {})"},
    "[*] Pruned {} old out/ run dirs (kept {} recent / {}d)": {"zh": "[*] 已清理 {} 个过期 out/ 运行子目录(保留最近 {} 个 / {} 天内)", "en": "[*] Pruned {} old out/ run dirs (kept {} recent / {}d)"},
    "[*] Agent resume: skipped {} cached files, replayed {} hits": {"zh": "[*] Agent 断点续扫: 跳过 {} 个缓存文件, 回放 {} 条命中", "en": "[*] Agent resume: skipped {} cached files, replayed {} hits"},
    "[!] Agent resume: old cache has no hit records, this report EXCLUDES those files; delete agent-cache.json for a full rescan": {"zh": "[!] Agent 断点续扫: 旧缓存无命中记录, 本报告不含这些文件的命中; 删除 agent-cache.json 可全量重扫", "en": "[!] Agent resume: old cache has no hit records, this report EXCLUDES those files; delete agent-cache.json for a full rescan"},
    "[*] Agent resume: skipped {} cached files": {"zh": "[*] Agent 断点续扫: 跳过 {} 个已缓存文件", "en": "[*] Agent resume: skipped {} cached files"},
    "[*] AI asset review: {} media reviewed": {"zh": "[*] AI 资产理解: 已复核 {} 个媒体文件", "en": "[*] AI asset review: {} media reviewed"},
    "[*] ========= AI verdict summary: {} total / {} confirm ===============": {"zh": "[*] ========= AI 复核摘要: 共 {} 条 / 确认 {} 条 ===============", "en": "[*] ========= AI verdict summary: {} total / {} confirm ==============="},
    # ---- 启动/目录 ----
    "[*] Output root: {}": {"zh": "[*] 输出根目录: {}", "en": "[*] Output root: {}"},
    "[*] Create directory {}": {"zh": "[*] 创建目录 {}", "en": "[*] Create directory {}"},
    "[*] Result directory: {}": {"zh": "[*] 结果目录: {}", "en": "[*] Result directory: {}"},
    "[*] AppInfoScanner v{} start: {} {}": {"zh": "[*] AppInfoScanner v{} 启动: {} {}", "en": "[*] AppInfoScanner v{} start: {} {}"},
    # ---- 工作区/配置 ----
    "[*] Deploy config to workspace: {}": {"zh": "[*] 部署配置到工作区: {}", "en": "[*] Deploy config to workspace: {}"},
    "[*] Deploy tools to workspace: {}": {"zh": "[*] 部署工具到工作区: {}", "en": "[*] Deploy tools to workspace: {}"},
    "[*] Migrated workspace config: config.py -> {} (backup kept as config.py.bak)": {"zh": "[*] 旧版配置已迁移: config.py -> {} (原文件保留为 config.py.bak)", "en": "[*] Migrated workspace config: config.py -> {} (backup kept as config.py.bak)"},
    "[-] Migrate legacy config failed ({}), deploy default config.toml": {"zh": "[-] 旧配置迁移失败 ({})，改为部署默认 config.toml", "en": "[-] Migrate legacy config failed ({}), deploy default config.toml"},
    "[-] Load workspace config failed ({}), fallback to built-in config": {"zh": "[-] 工作区配置加载失败 ({})，回退内置默认配置", "en": "[-] Load workspace config failed ({}), fallback to built-in config"},
    "[-] __removed__ target not rule-managed: {}": {"zh": "[-] __removed__ 中的键不是托管规则项，删除未生效: {}", "en": "[-] __removed__ target not rule-managed: {}"},
    "[-] __removed__ item not found (copy the exact text): {} = {}": {"zh": "[-] __removed__ 中的 {} 项未找到，请核对原文: {}", "en": "[-] __removed__ item not found (copy the exact text): {} = {}"},
    "[+] Config migrated to v{}": {"zh": "[+] 配置已迁移到 v{}", "en": "[+] Config migrated to v{}"},
    "[*] Config is compatible, no migration needed": {"zh": "[*] 配置格式兼容, 无需迁移", "en": "[*] Config is compatible, no migration needed"},
    # ---- 环境/命令 ----
    "[*] Java not found, auto-installing via {}...": {"zh": "[*] 未找到 Java，正在通过 {} 自动安装...", "en": "[*] Java not found, auto-installing via {}..."},
    "[+] Java installed successfully": {"zh": "[+] Java 安装成功", "en": "[+] Java installed successfully"},
    "[-] Java auto-install failed, please install JDK 11+ manually": {"zh": "[-] Java 自动安装失败，请手动安装 JDK 11+", "en": "[-] Java auto-install failed, please install JDK 11+ manually"},
    "[*] adb not found, auto-installing via {}...": {"zh": "[*] 未找到 adb，正在通过 {} 自动安装...", "en": "[*] adb not found, auto-installing via {}..."},
    "[+] adb installed successfully": {"zh": "[+] adb 安装成功", "en": "[+] adb installed successfully"},
    "[-] adb auto-install failed, please install android platform-tools manually": {"zh": "[-] adb 自动安装失败，请手动安装 android platform-tools", "en": "[-] adb auto-install failed, please install android platform-tools manually"},
    "[*] {} not found, auto-installing via pip...": {"zh": "[*] 未找到 {}，正在通过 pip 自动安装...", "en": "[*] {} not found, auto-installing via pip..."},
    "[*] pip install target interpreter: {}": {"zh": "[*] pip 安装落点解释器: {}（--user 会遮蔽该解释器自带的同名包）", "en": "[*] pip install target interpreter: {} (--user shadows same-named packages already in this interpreter)"},
    "[!] frida version drift vs pinned set: {} (left untouched)": {"zh": "[!] 已安装 frida 与锁定版本不一致: {}（不覆盖现有环境）", "en": "[!] frida version drift vs pinned set: {} (left untouched)"},
    "[*] {} missing but auto-install is disabled by APPINFO_SKIP_FRIDA_INSTALL; install manually: {}": {"zh": "[*] 缺少 {}，但 APPINFO_SKIP_FRIDA_INSTALL 已禁用自动安装；请手动执行: {}", "en": "[*] {} missing but auto-install is disabled by APPINFO_SKIP_FRIDA_INSTALL; install manually: {}"},
    "[+] frida installed successfully": {"zh": "[+] frida 安装成功", "en": "[+] frida installed successfully"},
    "[-] frida auto-install failed, run: {}": {"zh": "[-] frida 自动安装失败，请执行: {}", "en": "[-] frida auto-install failed, run: {}"},
    "[*] frida core {} <-> frida-server {} aligned ({})": {"zh": "[*] frida core {} 与 frida-server {} 版本一致 ({})", "en": "[*] frida core {} <-> frida-server {} aligned ({})"},
    "[-] frida-server version mismatch: bundled {} vs core {}, downloading matching release...": {"zh": "[-] frida-server 版本不匹配: 自带 {} 与 core {} 不一致，正在下载匹配版本...", "en": "[-] frida-server version mismatch: bundled {} vs core {}, downloading matching release..."},
    "[+] frida-server {} downloaded for {}": {"zh": "[+] frida-server {} 已下载 ({})", "en": "[+] frida-server {} downloaded for {}"},
    "[-] frida-server download failed ({}); ensure a matching frida-server {} manually": {"zh": "[-] frida-server 下载失败 ({}); 请手动准备版本匹配的 frida-server {}", "en": "[-] frida-server download failed ({}); ensure a matching frida-server {} manually"},
    "Please install the Java environment!": {"zh": "请先安装 Java 环境!", "en": "Please install the Java environment!"},
    "Please install the Frida environment!": {"zh": "请先安装 Frida 环境!", "en": "Please install the Frida environment!"},
    "[-] strings tool not found, skip: {}": {"zh": "[-] 未找到 strings 工具，跳过: {}", "en": "[-] strings tool not found, skip: {}"},
    "[-] Skip large file (>{}MB): {}": {"zh": "[-] 跳过大文件 (>{}MB): {}", "en": "[-] Skip large file (>{}MB): {}"},
    # ---- 文件类型/下载 ----
    "Retrieval of this file type is not supported. Select APK file or DEX file.": {"zh": "不支持的文件类型，请提供 APK 或 DEX 文件。", "en": "Retrieval of this file type is not supported. Select APK file or DEX file."},
    "Retrieval of this file type is not supported. Select IPA file or Mach-o file.": {"zh": "不支持的文件类型，请提供 IPA 或 Mach-O 文件。", "en": "Retrieval of this file type is not supported. Select IPA file or Mach-o file."},
    "[-] Invalid APK file: {}": {"zh": "[-] 无效的 APK 文件: {}", "en": "[-] Invalid APK file: {}"},
    "[-] Invalid IPA file: {}": {"zh": "[-] 无效的 IPA 文件: {}", "en": "[-] Invalid IPA file: {}"},
    "File download failed! Please check the URL/network or configure headers, data and method in config.toml, then download manually.": {"zh": "文件下载失败！请检查 URL/网络，或在 config.toml 中配置 headers、data、method 后重试，也可手动下载。", "en": "File download failed! Please check the URL/network or configure headers, data and method in config.toml, then download manually."},
    "[-] Download failed ({}): {}": {"zh": "[-] 下载失败 ({}): {}", "en": "[-] Download failed ({}): {}"},
    "[*] Download progress: {}": {"zh": "[*] 下载进度: {}", "en": "[*] Download progress: {}"},
    # ---- 反编译/壳 ----
    "[*] Decompilation failed, trying fix_magic repair...": {"zh": "[*] 反编译失败，尝试 fix_magic 修复...", "en": "[*] Decompilation failed, trying fix_magic repair..."},
    "[*] Repair applied, retrying decompilation": {"zh": "[*] 修复完成，重试反编译", "en": "[*] Repair applied, retrying decompilation"},
    "[-] apktool output: {}": {"zh": "[-] apktool 输出: {}", "en": "[-] apktool output: {}"},
    "[-] Decompilation failed, please submit error information at https://github.com/kelvinBen/AppInfoScanner/issues": {"zh": "[-] 反编译失败，请到 https://github.com/kelvinBen/AppInfoScanner/issues 提交错误信息", "en": "[-] Decompilation failed, please submit error information at https://github.com/kelvinBen/AppInfoScanner/issues"},
    "[*] Detect shell by manifest: {} (加固厂商: {})": {"zh": "[*] 壳检测(manifest): {} (加固厂商: {})", "en": "[*] Detect shell by manifest: {} (packer vendor: {})"},
    "[*] Package {} not found in the dex code path (not counted as a shell signal); if the result looks incomplete, rescan with -p {}": {"zh": "[*] 包名 {} 未出现在 dex 代码路径中(不计入壳信号); 结果不完整时可加 -p {} 重扫", "en": "[*] Package {} not found in the dex code path (not counted as a shell signal); if the result looks incomplete, rescan with -p {}"},
    "[*] Package {} not found in the dex code path (not counted as a shell signal); the package name may be rewritten or split": {"zh": "[*] 包名 {} 未出现在 dex 代码路径中(不计入壳信号); 可能是包名改写或分包", "en": "[*] Package {} not found in the dex code path (not counted as a shell signal); the package name may be rewritten or split"},
    "[*] Shell file signatures confirmed ({}): {}": {"zh": "[*] 壳文件特征已确认 ({}): {}", "en": "[*] Shell file signatures confirmed ({}): {}"},
    "[*] Shell suspected but no vendor signature found in decoded output": {"zh": "[*] 疑似加固，但反编译产物中未找到厂商文件特征", "en": "[*] Shell suspected but no vendor signature found in decoded output"},
    "[*] Shell confirmed by manifest only ({} 无文件特征记录)": {"zh": "[*] 仅凭 manifest 确认壳({} 无文件特征记录)", "en": "[*] Shell confirmed by manifest only (no file signatures recorded for {})"},
    "Frida server failed to start, check the terminal output above.": {"zh": "Frida server 启动失败，请检查上方终端输出。", "en": "Frida server failed to start, check the terminal output above."},
    "Failed to install the APK on the device.": {"zh": "APK 安装到设备失败。", "en": "Failed to install the APK on the device."},
    "frida-dexdump unpack failed.": {"zh": "frida-dexdump 脱壳失败。", "en": "frida-dexdump unpack failed."},
    "can't get the app info": {"zh": "无法获取应用信息(aapt)", "en": "can't get the app info (aapt)"},
    "{}: it's not a valid APK(zip) file. Please check the file integrity.": {"zh": "{}: 不是有效的 APK(zip) 文件，请检查文件完整性。", "en": "{}: it's not a valid APK(zip) file. Please check the file integrity."},
    "{}: it's not a valid IPA(zip) file. Please check the file integrity.": {"zh": "{}: 不是有效的 IPA(zip) 文件，请检查文件完整性。", "en": "{}: it's not a valid IPA(zip) file. Please check the file integrity."},
    "Decompilation failed": {"zh": "反编译失败", "en": "Decompilation failed"},
    # ---- 任务流程/输出 ----
    "[*] AI is analyzing filtering rules......": {"zh": "[*] AI 正在分析过滤规则......", "en": "[*] AI is analyzing filtering rules......"},
    "[*] The filtering rules obtained by AI are as follows: {}": {"zh": "[*] AI 得到的过滤规则如下: {}", "en": "[*] The filtering rules obtained by AI are as follows: {}"},
    "[*] =========  Searching for strings that match the rules ===============": {"zh": "[*] =========  正在搜索匹配规则的内容  ===============", "en": "[*] =========  Searching for strings that match the rules  ==============="},
    "[*] ========= The package name of this APP is: ===============": {"zh": "[*] =========  应用包名:  ===============", "en": "[*] =========  Package name:  ==============="},
    "[*] ========= Shell detection: ===============": {"zh": "[*] =========  壳检测:  ===============", "en": "[*] =========  Shell detection:  ==============="},
    "[*] ========= Component information is as follows: ===============": {"zh": "[*] =========  组件信息:  ===============", "en": "[*] =========  Components:  ==============="},
    "[*] ========= Sensitive permission information is as follows: ===============": {"zh": "[*] =========  敏感权限:  ===============", "en": "[*] =========  Sensitive permissions:  ==============="},
    "[*] ========= Sniffing the URL address of the search ===============": {"zh": "[*] =========  正在嗅探搜索到的 URL  ===============", "en": "[*] =========  Sniffing discovered URLs  ==============="},
    "[*] ========= Summary: ===============": {"zh": "[*] =========  摘要:  ===============", "en": "[*] =========  Summary:  ==============="},
    "[*] Progress: {} files scanned, {} hits": {"zh": "[*] 进度: 已扫描 {} 个文件, 命中 {} 条", "en": "[*] Progress: {} files scanned, {} hits"},
    "[*] Skipped sniffing {} internal addresses (kept in reports)": {"zh": "[*] 已跳过 {} 个内网地址的嗅探(仍保留在报告中)", "en": "[*] Skipped sniffing {} internal addresses (kept in reports)"},
    "[*] unpacking": {"zh": "[*] 正在脱壳", "en": "[*] unpacking"},
    "[-] Unpack stage timed out after {}s (suspected anti-debug or device issue)": {"zh": "[-] 脱壳阶段超时({}秒)，疑似反调试或设备异常", "en": "[-] Unpack stage timed out after {}s (suspected anti-debug or device issue)"},
    "[*] Falling back to static scan of shell payload": {"zh": "[*] 降级到壳 payload 静态扫描", "en": "[*] Falling back to static scan of shell payload"},
    "[-] Frida server {} failed (possible anti-debug kill)": {"zh": "[-] Frida server {} 失败(可能被反调试杀掉)", "en": "[-] Frida server {} failed (possible anti-debug kill)"},
    "[-] frida-dexdump failed (target process may be killed by anti-debug)": {"zh": "[-] frida-dexdump 失败(目标进程可能被反调试杀掉)", "en": "[-] frida-dexdump failed (target process may be killed by anti-debug)"},
    "[!] frida-dexdump produced no DEX under {}": {"zh": "[!] frida-dexdump 在 {} 下没有产出 dex", "en": "[!] frida-dexdump produced no DEX under {}"},
    "[*] Unpacked DEX: {} files, scanning {}": {"zh": "[*] 脱出 DEX {} 个文件, 开始扫描 {}", "en": "[*] Unpacked DEX: {} files, scanning {}"},
    "[*] Unpack failed, continuing with static scan of decoded artifacts": {"zh": "[*] 脱壳失败，继续扫描已解出的静态产物", "en": "[*] Unpack failed, continuing with static scan of decoded artifacts"},
    "[*] Scanning pre-dumped DEX from: {}": {"zh": "[*] 扫描已有 dump 目录: {}", "en": "[*] Scanning pre-dumped DEX from: {}"},
    "[*] Scope file loaded: {} domains": {"zh": "[*] 已加载授权域名清单: {} 条", "en": "[*] Scope file loaded: {} domains"},
    "[-] Split rules failed ({}), deploy default rules.toml": {"zh": "[-] 规则拆分失败({}), 部署默认 rules.toml", "en": "[-] Split rules failed ({}), deploy default rules.toml"},
    "[-] Failed to read scope file: {} — sniffing disabled": {"zh": "[-] 授权域名清单读取失败: {} — 已禁用嗅探", "en": "[-] Failed to read scope file: {} — sniffing disabled"},
    "[*] Sniffing restricted to {} scope domains": {"zh": "[*] 嗅探限定在 {} 个授权域名内", "en": "[*] Sniffing restricted to {} scope domains"},
    "[*] Intermediate artifacts in out/: {:.1f} MB, clean with: rm -rf {}": {"zh": "[*] 中间产物 out/ 占用 {:.1f} MB, 清理: rm -rf {}", "en": "[*] Intermediate artifacts in out/: {:.1f} MB, clean with: rm -rf {}"},
    "[*] Log file: {}": {"zh": "[*] 日志文件: {}", "en": "[*] Log file: {}"},
    "[*] Config v{} -> v{} migrating...": {"zh": "[*] 配置格式 v{} -> v{} 迁移中...", "en": "[*] Config v{} -> v{} migrating..."},
    "[-] Cannot reach GitHub for update check. Download manually: {}": {"zh": "[-] 无法连接 GitHub 检测更新，请手动下载: {}", "en": "[-] Cannot reach GitHub for update check. Download manually: {}"},
    "[!] New version available: v{} (current v{}). Run 'python app.py update' or download: {}": {"zh": "[!] 新版本可用: v{}(当前 v{})。执行 python app.py update 或手动下载: {}", "en": "[!] New version available: v{} (current v{}). Run 'python app.py update' or download: {}"},
    "[-] Cannot reach GitHub. Download manually: {} (Gitee: {})": {"zh": "[-] 无法连接 GitHub。请手动下载: {}(Gitee: {})", "en": "[-] Cannot reach GitHub. Download manually: {} (Gitee: {})"},
    "[*] Already up to date (v{})": {"zh": "[*] 已是最新版本(v{})", "en": "[*] Already up to date (v{})"},
    "[*] Updating to v{}...": {"zh": "[*] 正在更新到 v{}...", "en": "[*] Updating to v{}..."},
    "[-] No release package found. Download manually: {}": {"zh": "[-] 未找到发布包。请手动下载: {}", "en": "[-] No release package found. Download manually: {}"},
    "[-] Download failed. Download manually: {} (Gitee: {})": {"zh": "[-] 下载失败。请手动下载: {}(Gitee: {})", "en": "[-] Download failed. Download manually: {} (Gitee: {})"},
    "[+] MD5 verified": {"zh": "[+] MD5 校验通过", "en": "[+] MD5 verified"},
    "[-] MD5 verification failed. File may be corrupted. Please retry.": {"zh": "[-] MD5 校验失败，文件可能损坏，请重试", "en": "[-] MD5 verification failed. File may be corrupted. Please retry."},
    "[+] Updated to v{} successfully": {"zh": "[+] 已成功更新到 v{}", "en": "[+] Updated to v{} successfully"},
    "[*] Please restart the tool to apply changes": {"zh": "[*] 请重启工具以应用更新", "en": "[*] Please restart the tool to apply changes"},
    "[*] Tool updates available: {}": {"zh": "[*] 工具更新可用: {} 个", "en": "[*] Tool updates available: {}"},
    "[*] Sniffing: {} done, current {}": {"zh": "[*] 嗅探: 已完成 {}, 当前 {}", "en": "[*] Sniffing: {} done, current {}"},
    # 嗅探对端地址的来源标注(值本身进报告, 不是日志): 实测连上的 IP 不带后缀,
    # DNS 解析兜底得到的带此后缀, 双栈/CDN 轮转下两者可能不同, 报告必须可区分
    "(DNS resolved, not measured)": {"zh": "(解析所得, 非实测)", "en": "(DNS resolved, not measured)"},
    "[+] The string searched for matching rule is: {}": {"zh": "[+] 命中规则的内容: {}", "en": "[+] Hit: {}"},
    "[*] Pruned {} old log files, kept {}": {"zh": "[*] 已清理 {} 个过期日志，保留最新 {}", "en": "[*] Pruned {} old log files, kept {}"},
    "[*] Loopback capture hint: run a proxy on host, then 'adb reverse tcp:P tcp:P' for ports: {}": {"zh": "[*] 回环抓包提示: 宿主机起代理后执行 adb reverse tcp:P tcp:P, 涉及端口: {}", "en": "[*] Loopback capture hint: run a proxy on host, then 'adb reverse tcp:P tcp:P' for ports: {}"},
    "[*] Reports saved to: {}": {"zh": "[*] 报告已保存至: {}", "en": "[*] Reports saved to: {}"},
    "[-] Write {} report failed: {}": {"zh": "[-] 写入 {} 报告失败: {}", "en": "[-] Write {} report failed: {}"},
    "[-] Some worker threads aborted, results may be incomplete (see log file)": {"zh": "[-] 部分工作线程异常退出，结果可能不完整(详见 run.log)", "en": "[-] Some worker threads aborted, results may be incomplete (see run.log)"},
    "[-] Task failed: {}": {"zh": "[-] 任务失败: {}", "en": "[-] Task failed: {}"},
    "[-] We can't detect protect": {"zh": "[-] 未识别到已知加固", "en": "[-] No known packer detected"},
    "[*] Install the APK": {"zh": "[*] 安装 APK", "en": "[*] Install the APK"},
    "Push Frida Server": {"zh": "推送 Frida Server", "en": "Push Frida Server"},
    "[*] Running Frida Server": {"zh": "[*] 启动 Frida Server", "en": "[*] Running Frida Server"},
    "[*] Frida Server started": {"zh": "[*] Frida Server 已启动", "en": "[*] Frida Server started"},
    "[-] Running failed, please check the error in terminal": {"zh": "[-] 运行失败，请检查终端错误输出", "en": "[-] Running failed, please check the error in terminal"},
    "[-] We can't install the APP": {"zh": "[-] 无法安装应用", "en": "[-] We can't install the APP"},
    "[-] An error occurred in the unpack": {"zh": "[-] 脱壳过程出错", "en": "[-] An error occurred in the unpack"},
    "[*] Detected that the task is not local, preparing to download file......": {"zh": "[*] 检测到输入非本地路径，准备下载文件......", "en": "[*] Input is not local, preparing to download......"},
    # ---- 更新/脱壳/dex 直提(此前只写了调用点未登记目录, zh 下静默出英文) ----
    "[*] No MD5 published for this release, integrity check skipped": {"zh": "[*] 发布页未提供 MD5，已跳过完整性校验", "en": "[*] No MD5 published for this release, integrity check skipped"},
    "[-] Failed to push frida-server": {"zh": "[-] frida-server 推送失败", "en": "[-] Failed to push frida-server"},
    "[*] dex direct strings: {} ({} strings, {} files)": {"zh": "[*] dex 字符串直提: {} ({} 条字符串, {} 个文件)", "en": "[*] dex direct strings: {} ({} strings, {} files)"},
    # ---- update 命令出口 ----
    "[*] All tools are up to date.": {"zh": "[*] 工具均为最新版本。", "en": "[*] All tools are up to date."},
    "[*] Current: v{}  Latest: v{}": {"zh": "[*] 当前: v{}  最新: v{}", "en": "[*] Current: v{}  Latest: v{}"},
    # ---- init 引导式配置(向导全部提示; 代码侧写英文模板, zh 由本目录给出) ----
    "[*] Cancelled, nothing changed": {"zh": "[*] 已取消, 未做任何修改", "en": "[*] Cancelled, nothing changed"},
    "Download task personal settings": {"zh": "下载任务个人配置", "en": "Download task personal settings"},
    "AI semantic review ([ai_verify])": {"zh": "AI 语义复核([ai_verify])", "en": "AI semantic review ([ai_verify])"},
    "Space mapping (engine settings land in V1.0.15)": {"zh": "空间测绘(引擎配置将在 V1.0.15 提供)", "en": "Space mapping (engine settings land in V1.0.15)"},
    "HTTP method (get/post)": {"zh": "HTTP 方法(get/post)", "en": "HTTP method (get/post)"},
    'Custom request headers (TOML inline table, e.g. { User-Agent = "x" }; Enter to skip)': {'zh': '自定义请求头(TOML 内联表, 如 { User-Agent = "x" }, 留空跳过)', 'en': 'Custom request headers (TOML inline table, e.g. { User-Agent = "x" }; Enter to skip)'},
    'POST data (TOML inline table, e.g. { username = "u" }; Enter to skip)': {'zh': 'POST 数据(TOML 内联表, 如 { username = "u" }, 留空跳过)', 'en': 'POST data (TOML inline table, e.g. { username = "u" }; Enter to skip)'},
    "Enable AI review (true/false)": {"zh": "启用 AI 复核(true/false)", "en": "Enable AI review (true/false)"},
    "Request timeout in seconds": {"zh": "请求超时秒数", "en": "Request timeout in seconds"},
    "Files per batch sent for review": {"zh": "每批送检文件数", "en": "Files per batch sent for review"},
    "Review granularity: method (hit body only) / file (whole file)": {"zh": "送检粒度 method(仅命中方法体)/file(全文件)", "en": "Review granularity: method (hit body only) / file (whole file)"},
    "Token limit per file": {"zh": "单文件 token 上限", "en": "Token limit per file"},
    "workspace config not found: {} (run a scan task once to deploy the workspace)": {"zh": "workspace 配置不存在: {} (先运行一次扫描任务以部署工作区)", "en": "workspace config not found: {} (run a scan task once to deploy the workspace)"},
    "[*] {} : no configurable items in this version, skipped": {"zh": "[*] {} : 本版本暂无可配置项, 跳过", "en": "[*] {} : no configurable items in this version, skipped"},
    "\n===== Change summary =====": {"zh": "\n===== 变更摘要 =====", "en": "\n===== Change summary ====="},
    "[*] No changes": {"zh": "[*] 无变更", "en": "[*] No changes"},
    "Confirm writing to {} ? (y/n) ": {"zh": "确认写入 {} ? (y/n) ", "en": "Confirm writing to {} ? (y/n) "},
    "{} (current {!r}, Enter keeps, q cancels): ": {"zh": "{} (现值 {!r}, 回车保留, q 取消): ", "en": "{} (current {!r}, Enter keeps, q cancels): "},
    "[-] Invalid integer: {!r}, keeping current value": {"zh": "[-] 无效整数: {!r}, 保留现值", "en": "[-] Invalid integer: {!r}, keeping current value"},
    "[-] Invalid TOML ({}), keeping current value": {"zh": "[-] 无效 TOML ({}), 保留现值", "en": "[-] Invalid TOML ({}), keeping current value"},
    "[-] Invalid option, keeping current value": {"zh": "[-] 无效选项, 保留现值", "en": "[-] Invalid option, keeping current value"},
    "[+] Written, backup: {}": {"zh": "[+] 已写入, 备份: {}", "en": "[+] Written, backup: {}"},
    "[*] Rules moved to {}: {} keys": {"zh": "[*] 规则已搬到 {}: {} 个键", "en": "[*] Rules moved to {}: {} keys"},
    "[-] AI verification failed, continuing without it: {}": {"zh": "[-] AI 复核失败, 本次报告不含判定结果: {}", "en": "[-] AI verification failed, continuing without it: {}"},
    "\n----- AI provider wizard -----": {"zh": "\n----- AI provider 向导 -----", "en": "\n----- AI provider wizard -----"},
    "local-ollama (local service detected)": {"zh": "local-ollama(已探测到本地服务)", "en": "local-ollama (local service detected)"},
    "skip": {"zh": "skip(跳过)", "en": "skip"},
    "Available providers:": {"zh": "可选 provider:", "en": "Available providers:"},
    "Choose a number: ": {"zh": "选择序号: ", "en": "Choose a number: "},
    "[-] Invalid number, skipping provider setup": {"zh": "[-] 无效序号, 跳过 provider 配置", "en": "[-] Invalid number, skipping provider setup"},
    "api_key (supports ${ENV_VAR}; Enter for empty locally): ": {"zh": "api_key(支持 ${ENV_VAR} 写法, 本地可回车留空): ", "en": "api_key (supports ${ENV_VAR}; Enter for empty locally): "},
    "Available models (first 10):": {"zh": "可用模型(前 10):", "en": "Available models (first 10):"},
    "Choose a model_text number (Enter uses default {}): ": {"zh": "选择 model_text 序号(回车用默认 {}): ", "en": "Choose a model_text number (Enter uses default {}): "},
    "Failed to fetch the model list, type model_text manually (Enter uses default): ": {"zh": "模型列表拉取失败, 手动输入 model_text(回车用默认): ", "en": "Failed to fetch the model list, type model_text manually (Enter uses default): "},
    "[*] Testing connectivity...": {"zh": "[*] 连通性测试中...", "en": "[*] Testing connectivity..."},
    "[+] Connectivity OK": {"zh": "[+] 连通正常", "en": "[+] Connectivity OK"},
    "[-] Connectivity failed, writing it anyway (fix api_key/model later)": {"zh": "[-] 连通失败, 仍写入配置(可稍后修改 api_key/model)", "en": "[-] Connectivity failed, writing it anyway (fix api_key/model later)"},
    # 脱壳/解码/更新链路的用户可见提示(此前是裸英文, zh 用户只能看英文)
    "[-] Java not found. Install JDK 11+ manually (e.g. https://adoptium.net).": {"zh": "[-] 未找到 Java, 请手动安装 JDK 11+(例如 https://adoptium.net)。", "en": "[-] Java not found. Install JDK 11+ manually (e.g. https://adoptium.net)."},
    "[-] Java missing and no supported package manager (brew/apt/dnf/yum/pacman/zypper). Install JDK 11+ manually, e.g. https://adoptium.net": {"zh": "[-] 缺少 Java 且没有受支持的包管理器(brew/apt/dnf/yum/pacman/zypper), 请手动安装 JDK 11+, 例如 https://adoptium.net", "en": "[-] Java missing and no supported package manager (brew/apt/dnf/yum/pacman/zypper). Install JDK 11+ manually, e.g. https://adoptium.net"},
    "[-] adb not found and no supported package manager. Install android-platform-tools/adb manually.": {"zh": "[-] 未找到 adb 且没有受支持的包管理器, 请手动安装 android-platform-tools/adb。", "en": "[-] adb not found and no supported package manager. Install android-platform-tools/adb manually."},
    "[-] frida core not importable; run provision.ensure_frida() first": {"zh": "[-] frida 核心模块不可导入, 先执行 provision.ensure_frida()", "en": "[-] frida core not importable; run provision.ensure_frida() first"},
    "[-] Frida environment missing; unpack skipped, continuing with static scan": {"zh": "[-] frida 环境缺失, 已跳过脱壳, 继续做静态扫描", "en": "[-] Frida environment missing; unpack skipped, continuing with static scan"},
    "[!] Shell confirmed but --unpack not specified; skipping device interaction": {"zh": "[!] 已确认加壳但未指定 --unpack, 不触碰设备", "en": "[!] Shell confirmed but --unpack not specified; skipping device interaction"},
    "[*] Tip: rerun with --unpack to unpack, or --prefer-dump <dir> to scan existing DEX dumps": {"zh": "[*] 提示: 加 --unpack 脱壳, 或用 --prefer-dump <目录> 直接扫描已有 dex", "en": "[*] Tip: rerun with --unpack to unpack, or --prefer-dump <dir> to scan existing DEX dumps"},
    "[!] Shell suspected but unconfirmed; continuing scan, results may be incomplete": {"zh": "[!] 疑似加壳但未确认, 继续扫描, 结果可能不完整", "en": "[!] Shell suspected but unconfirmed; continuing scan, results may be incomplete"},
    "[-] adb not available, cannot unpack": {"zh": "[-] adb 不可用, 无法脱壳", "en": "[-] adb not available, cannot unpack"},
    "[-] Cannot determine package name for frida-dexdump": {"zh": "[-] 无法确定包名, frida-dexdump 不能启动", "en": "[-] Cannot determine package name for frida-dexdump"},
    "[!] Partial decompilation succeeded (some classes may have dependency errors)": {"zh": "[!] 部分反编译成功(部分类可能因依赖缺失失败)", "en": "[!] Partial decompilation succeeded (some classes may have dependency errors)"},
    "[-] Error: This application has shell, the retrieval results may not be accurate, Please remove the shell and try again!": {"zh": "[-] 错误: 该应用已加壳, 提取结果可能不准, 请先脱壳后重试!", "en": "[-] Error: This application has shell, the retrieval results may not be accurate, Please remove the shell and try again!"},
    # 下载/更新/脱壳链路的用户可见消息(此前在出口处 .format(), zh 用户只能看英文)
    "[*] Download: {:.0f}%": {"zh": "[*] 下载: {:.0f}%", "en": "[*] Download: {:.0f}%"},
    "[-] Download failed: {}": {"zh": "[-] 下载失败: {}", "en": "[-] Download failed: {}"},
    "[-] Extract failed: {}": {"zh": "[-] 解包失败: {}", "en": "[-] Extract failed: {}"},
    "  {} : {} -> {}": {"zh": "  {} : {} -> {}", "en": "  {} : {} -> {}"},
    "[-] Unpack tool missing: {}": {"zh": "[-] 脱壳工具缺失: {}", "en": "[-] Unpack tool missing: {}"},
    "[-] Unpack failed: {}": {"zh": "[-] 脱壳失败: {}", "en": "[-] Unpack failed: {}"},
    "[-] Unsupported device ABI for frida-server: {}": {"zh": "[-] frida-server 不支持该设备 ABI: {}", "en": "[-] Unsupported device ABI for frida-server: {}"},
    "[-] Package filter '{}' matched no files; the empty report may indicate a wrong package name": {"zh": "[-] 包名过滤 '{}' 未匹配到任何文件, 空报告可能是包名写错", "en": "[-] Package filter '{}' matched no files; the empty report may indicate a wrong package name"},
    "[-] Invalid AK rule skipped: {} ({})": {"zh": "[-] 无效 AK/SK 规则已跳过: {} ({})", "en": "[-] Invalid AK rule skipped: {} ({})"},
}


# C/POSIX 及其带编码写法(C.UTF-8、POSIX@euro)不是语种: 截前两位得到的 c/po 查不到目录会静默回落英文
def _locale_lang(value):
    name = (value or "").split(".")[0].split("@")[0].strip()
    if not name or name.upper() in ("C", "POSIX"):
        return ""
    return name.split("_")[0].lower()[:2]


def detect_lang():
    override = _locale_lang(os.environ.get("APPINFO_LANG"))
    if override:
        return override
    for env in ("LC_ALL", "LC_MESSAGES", "LANG"):
        lang = _locale_lang(os.environ.get(env))
        if lang:
            return lang
    try:
        current = _locale_lang(locale.getlocale()[0] or locale.getdefaultlocale()[0])
        if current:
            return current
    except Exception:
        pass
    return "zh"


def get_lang():
    global _LANG
    if _LANG is None:
        _LANG = detect_lang()
    return _LANG


def set_lang(lang):
    global _LANG
    _LANG = lang.strip().lower()[:2]


# 模板里的字面花括号(api_key 提示的 ${ENV_VAR})不是占位符: 未知字段原样保留, 带参调用不再 KeyError
class _KeepBraces(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def t(template, *args):
    """动态模板翻译：按目录取译文后 format。无目录条目时原样返回。"""
    entry = _CATALOG.get(template)
    text = entry.get(get_lang(), template) if entry else template
    # 不带参不走 format: 译文里的字面花括号原样显示, 不会被转义成双花括号
    return string.Formatter().vformat(text, args, _KeepBraces()) if args else text


def ts(message):
    """静态消息翻译：logp/progress 等出口处对完整消息做精确匹配。"""
    entry = _CATALOG.get(message)
    if entry:
        return entry.get(get_lang(), message)
    return message
