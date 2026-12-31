# AppInfoScanner (English)

![License](https://img.shields.io/badge/Version-V1.0.13-red) ![Language](https://img.shields.io/badge/Language-Python3-blue) ![License](https://img.shields.io/badge/License-GPL3.0-orange) [![HitCount](https://hits.dwyl.com/kelvinBen/kelvinBen/AppInfoScanner.svg?style=flat&show=unique)](http://hits.dwyl.com/kelvinBen/kelvinBen/AppInfoScanner)

**Language**: [简体中文](README.md) | [English](README_EN.md)

This project is just the tip of the iceberg of a larger plan. If you are interested in contributing to development or translation, please email [blsm@vip.qq.com](mailto:blsm@vip.qq.com) with your skills and intent.

## AppInfoScanner

A mobile (Android, iOS, WEB, H5, static sites) information-gathering scanner for HW operations / red team / penetration testing teams. It helps pentesters, attack team members, and red teamers quickly collect key asset information from mobile apps or static web bundles, providing basic information output such as: Title, Domain, CDN, status info, etc.

**Website / Docs**: https://blog.52zhuanke.cn/AppInfoScanner-Site/

## Preface

- The developer is an individual developer with a full-time job; new features are developed in spare time, bugs are prioritized.
- If you encounter problems or have feature requests, please submit a bug report at [issues](https://github.com/kelvinBen/AppInfoScanner/issues). Read the FAQ at the end before submitting.
- If you find this project useful, please click the "star" button at the top right.
- If you want to follow new versions, please click the "Watch" button at the top right.
- If you want to contribute to this project, please click the "Fork" button. Otherwise, please do NOT click "Fork".

## Disclaimer

Do NOT use this project's techniques or code for malicious software creation, software copyright/IP theft, or improper profit. Violations may constitute violations of the Criminal Law of the People's Republic of China (Articles 217, 286), the Cybersecurity Law, the Computer Software Protection Regulations, and other laws. The techniques mentioned in this project may only be used for private learning and testing in lawful scenarios. The project author is not responsible for any criminal or civil liability arising from improper use of these techniques.

## Use Cases

- Daily pentest: key asset information collection from APPs (URLs, IPs, keywords, etc.)
- Large-scale attack-defense exercises: key asset information collection from APPs
- WEB source code information collection (open-source code or saved page source)
- H5 page URL, IP, keyword collection
- Targeted information gathering on a specific APP

## Features

- [x] Directory-level batch scanning
- [x] DEX, APK, IPA, Mach-O, HTML, JS, Smali file information collection
- [x] Auto-download and one-shot scanning of APK, IPA, H5 files
- [x] Custom request headers, body, method
- [x] Custom rules: workspace config.toml
- [x] Custom resource file filtering
- [x] Android packer detection: unified vendor signature library detection
- [x] CVE/RCE component detection: 20 Android and 22 iOS CVE/RCE components
- [x] Sensitive permission detection: 49 Android and 22 iOS high-risk permissions
- [x] Credential (AK/SK) detection: Aliyun/Tencent/AWS/Google/GitHub/GitLab/Slack/Stripe/JWT/private keys/URL-embedded passwords and more
- [x] Personal/corporate sensitive information detection: phone/ID card/email/bank card/license plate/name/passport/VIN/IMEI/USCC and more
- [x] Common protocol collection: http(s)/ws/jdbc/redis/mysql and more
- [x] Basic network sniffing: status code/title/Server/CDN/resolved IP (--sniffer explicit, --scope authorized)
- [x] Multiple output formats: json, txt, xlsx result files
- [x] i18n: auto-output Chinese/English based on system language
- [x] Windows/macOS/Linux and other mainstream OS support
- [x] APK file magic number auto-repair
- [x] Component version detection: extract version, assess CVE impact (affected/safe)
- [x] Authorized sniffing: domain list file to limit sniffing scope (--scope)
- [x] Auto-update: GitHub Release check/download/MD5 verify (update subcommand)
- [x] Config version management: config.toml versioned with cross-version auto-migration preserving user rules
- [x] Standalone rule library with explicit removal: rules.toml (tool-managed) + config.toml (personal) union-merged; the `[__removed__]` shadow table drops default items
- [x] Loopback service identification: 127.0.0.1:port / localhost:port classified separately, port kept with an adb reverse capture hint
- [x] AI Agent integration: MCP Server (mcp subcommand exposing scan_app/scan_web), --agent mode (safe defaults / MD5 resume / semantic exit codes), --format json-only structured output contract
- [x] Output redaction: --redact none|hash|full, same policy across report.json/stdout/txt/xlsx/resume cache (sniffer rows exempt)
- [x] AI semantic review and multimodal asset understanding: pii/credentials hits sent to an LLM for confirm/reject/unknown verdicts, images/audio under decoded output sent to a vision model / transcription; multiple providers with local-first, ${ENV_VAR} api_key references, automatic fallback ([ai_verify], off by default)
- [x] Task timeout: --timeout in seconds; on expiry external child processes are reclaimed and the run exits with code 3
- [x] Guided configuration: init subcommand step-by-step wizard (download settings / AI review and provider), Enter keeps the current value, config backed up before writing
- [ ] Fingerprint module (Web framework/CDN/WAF/CMS)
- [ ] ELF/.so and Flutter (libapp.so) parsing, HarmonyOS/HyperOS package support

## Screenshots

![](result.png)

## Environment

- Python 3.11+ runtime (3.14 verified)
- Toolchain and versions (auto-install on macOS/Linux, bundled or manual on Windows):

| Tool | Version | How to get |
| --- | --- | --- |
| Java | 11+ (Zulu 11 verified) | Manual on Windows; auto via brew/apt on macOS/Linux |
| adb | platform-tools current | Bundled in tools/unpacker on Windows; auto-install on macOS/Linux when unpacking |
| frida | 17.18.0 | pip install, must match device frida-server version |
| frida-tools | 14.10.4 | pip install |
| frida-dexdump | 2.0.1 | pip install |
| apktool | 3.0.3 | Bundled tools/apktool.jar, auto-deployed to workspace |
| baksmali | 2.5.2-dev | Bundled tools/baksmali.jar |
| smali | 3.0.9-dev | Built into apktool (for dex rebuilding) |

- Auto-install only fills what is missing and never overwrites what is already installed: if the installed frida differs from the pins above, the tool only reports the version drift and keeps using your environment (the device-side frida-server already follows the python-side core). In managed interpreters (mise/pyenv/shared venv) set `APPINFO_SKIP_FRIDA_INSTALL=1` to disable pip auto-install entirely; the tool prints the exact command for you to run. Core dependencies also include `urllib3>=2,<3` (the measured peer address in sniffing needs urllib3 2.x)

## Directory Structure
```
AppInfoScanner
    |-- libs  Core code
        |-- core
            |-- __init__.py Global config, workspace/log init (Bootstrapper)
            |-- default_config.py Built-in defaults, config.toml generation/migration
            |-- parses.py Static info parsing and extraction (filters/AK/PII)
            |-- report.py Result classification and json/txt/xlsx report output
            |-- download.py File auto-download
            |-- net.py Network sniffing
            |-- i18n.py Multi-language messages
            |-- provision.py Toolchain auto-install and frida version consistency
            |-- fix_magic.py dex/zip/AndroidManifest magic detection and repair
            |-- ai_verify.py AI semantic review and multimodal asset understanding (off by default)
            |-- mcp_server.py MCP Server (stdio) exposing scan_app/scan_web
            |-- updater.py Auto-update (Release check/download/MD5 verify)
            |-- wizard.py Guided configuration wizard for init
        |-- task
            |-- base_task.py Unified task dispatch center
            |-- android_task.py Android tasks
            |-- ios_task.py iOS tasks
            |-- web_task.py Web/H5 tasks
            |-- net_task.py Network sniffing tasks
            |-- download_task.py Auto-download tasks
    |-- tools Third-party tools
        |-- apktool.jar / baksmali.jar Decompilation tools
        |-- strings.exe / strings64.exe String extraction on Windows
        |-- unpacker Windows unpacking tools (adb/aapt/frida-server)
    (unit tests are a local-only suite, not distributed with the repo)
    |-- app.py Main program
    |-- requirements.txt Core dependencies (explicit versions)
    |-- requirements-unpack.txt Unpacking dependencies (frida trio, only for --unpack)
    |-- README.md / README_EN.md Documentation (CN/EN)
    |-- update.md / update_EN.md Changelog (CN/EN)
```

## Usage

1. Download
```
    git clone https://github.com/kelvinBen/AppInfoScanner.git

    Or copy this link to your browser to download the latest release:

    https://github.com/kelvinBen/AppInfoScanner/releases/latest

    Fast download in China:

    git clone https://gitee.com/kelvin_ben/AppInfoScanner.git
```

2. Install dependencies
```
    cd AppInfoScanner
    python -m pip install -r requirements.txt
    # 如需脱壳(--unpack)再安装:
    python -m pip install -r requirements-unpack.txt
```

3. Run (basic)

- Scan Android APK files, DEX files, APK download URLs, or directories

```
    python app.py android -i <APK/DEX file or download URL or directory>
```

- Scan iOS IPA files, Mach-O files, IPA download URLs, or directories

```
    python app.py ios -i <IPA/Mach-O file or download URL or directory>
```

- Scan Web site files, directories, or URLs to cache

```
    python app.py web -i <site file or directory or URL>
```

## Advanced Guide

### Basic Command Format
```
python app.py [TYPE] [OPTIONS] <the file or directory or URL to scan>
```

### Symbol Description

```
<> The file or directory or URL to scan
| OR relationship, choose only one
[] Parameter to input
```

### TYPE Parameter
Corresponds to [TYPE] in the basic command format. Currently supports android/ios/web, must specify one.

```
android: For scanning Android app related file contents
ios: For scanning iOS app related file contents
web: For scanning WEB site or H5 related file contents
```

Auto-correction by file suffix: even if you input ios, if the -i parameter's file is XXX.apk, android scanning will be executed.

### OPTIONS Parameter
Corresponds to [OPTIONS] in the basic command format. Multiple parameters can be combined.

```
-i or --inputs: File, directory, or URL to scan (or auto-download). Wrap long paths in double quotes("). Required.
-r or --rules: Temporary scan rules for file content.
--sniffer / --no-sniffer: Enable network sniffing. Default: disabled. Use with --scope in red team scenarios.
--scope: Authorized domain list file path (one domain or suffix per line). Only listed domains are sniffed; redirects are re-checked hop by hop against the list and the resolved address, and decimal/hex IP encodings (2130706433 == 127.0.0.1) are refused.
--allow-sniffer: Agent-mode-only switch (--agent). Agent mode never sniffs by default; sniffing is released only when this flag is paired with --scope, and omitting --scope aborts with an error. Using it outside agent mode is rejected as well (use --sniffer).
--agent: AI Agent mode. Safe defaults: sniffing always off (released only by --allow-sniffer + --scope), --unpack rejected, English messages, default output directory agent-out under the current directory. Resumes by file MD5 (retrying with the same output directory scans only unprocessed files and replays cached hits). Exit codes are semantic (see "Exit Codes").
--redact none|hash|full: Output redaction level. none keeps values as-is; hash keeps the first 8 characters plus a sha256 fingerprint (e.g. abcd1234...#1a2b3c4d); full masks completely. Asset forms such as URLs/IPs are kept as-is; bare strings of credentials, PII and other hits are redacted by level. report.json, stdout, txt, xlsx and the resume cache share one policy (sniffer rows are network-side observations and are exempt). Under hash the full values remain only in the report.json written to disk; under full report.json is masked as well. Defaults to hash in agent mode, none otherwise.
--format all|json-only: all writes the json/txt/xlsx reports (default); json-only prints the report JSON to stdout only (all progress goes to stderr) for Agent piping, and report.json is still written to disk.
--timeout: Total task timeout in seconds. On expiry, external child processes such as apktool/baksmali are reclaimed and the run exits with code 3. Defaults to 300 seconds in agent mode, unlimited otherwise.
--unpack: Explicitly unpack a hardened APK (pushes frida-server to device). Default: report only, no device interaction. Android only.
--prefer-dump: Directory of already-dumped DEX files to scan directly, no device interaction. Android only.
-n or --no-resource: Ignore all resource files including network sniffing resources (configure sniffer_filter in workspace config.toml first). Default: do not ignore.
-a or --all: Output each matching string (verbose mode). Default: summary only.
-t or --threads: Set concurrent thread count. Default: 10.
-o or --output: Output directory for results and temporary files. Default: AppInfoScanner under user documents. Log files follow this directory.
-p or --package: Java package name to scan within APK/DEX. Android only.
```

### update Subcommand

```
python app.py update --check    Check for updates only, show current/latest version
python app.py update            Perform update (GitHub Release download/MD5 verify/auto-replace)
python app.py update --tools    Check tool versions (apktool/baksmali)
```

### init Subcommand

Step-by-step wizard for non-rule settings (detection rules are still edited directly in config.toml / rules.toml):

```
python app.py init                      Configure all sections
python app.py init --section ai         AI semantic review only (enabled/timeout/batch size/granularity/per-file token cap) plus the provider wizard
python app.py init --section download   Auto-download settings only (method/headers/data)
python app.py init --section space      Space mapping (no configurable items in this version, skipped)
```

Interaction: Enter keeps the current value, q or Ctrl-C cancels. Before writing, a change summary is shown and config.toml is backed up as config.toml.bak.<timestamp> in the same directory. Only personal keys are written; rule-library content (managed by rules.toml) is never copied into config.toml. Run a scan task once first so the workspace is deployed.

### mcp Subcommand (MCP Server)

Starts an MCP stdio server (protocol version 2024-11-05) that exposes the scanner as Agent tools. It reuses the --agent safe defaults internally (runs a child process with --agent --format json-only --timeout 540):

| Tool | Arguments | Description |
| --- | --- | --- |
| scan_app | target (required), task_type (android/ios, default android), rules, scope, allow_sniffer | Scan an APK/DEX/IPA file or directory and return the structured report JSON |
| scan_web | target (required), rules, scope, allow_sniffer | Scan a Web/H5 site directory, file or URL and return the structured report JSON |

Sniffing is off by default: pass allow_sniffer=true together with scope (path to an authorized-domain list file) to release it; scope missing is an error. Client configuration example for Claude Desktop / Cursor (replace <repo path> with the absolute path of your AppInfoScanner checkout):

```json
{
  "mcpServers": {
    "appinfoscanner": {
      "command": "python",
      "args": ["<repo path>/app.py", "mcp"]
    }
  }
}
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Task failed (unsupported input file, download failed with nothing to scan, no Mach-O under the directory, invalid option combination, etc.) |
| 2 | Shell/packer detected (unpack first, or pass --unpack to unpack explicitly) |
| 3 | --timeout total timeout exceeded |
| 4 | Environment dependency missing (Java not installed or auto-install failed) |

### Specific Usage Examples

#### Android Basic Operations
- Scan a local APK file
```
python app.py android -i <Your apk file>

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk
```

- Scan a local DEX file
```
python app.py android -i <Your DEX file>

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo.dex
```

- Scan an APK from a URL
```
python app.py android -i <APK Download Url>

Example:

python app.py android -i "https://127.0.0.1/Demo.apk"
```
Note: wrap long URLs in double quotes(")

#### iOS Basic Operations
- Scan a local IPA file
```
python app.py ios -i <Your ipa file>

Example:

python app.py ios -i "C:\Users\Administrator\Desktop\Demo.ipa"
```

- Scan a local Mach-O file
```
python app.py ios -i <Your Mach-o file>

Example:

python app.py ios -i "C:\Users\Administrator\Desktop\Demo\Payload\Demo.app\Demo"
```

- Scan an IPA from a URL
```
python app.py ios -i <IPA Download Url>

Example:

python app.py ios -i "https://127.0.0.1/Demo.ipa"
```
Note: wrap long URLs in double quotes("). App Store IPAs are not supported.

#### Web Basic Operations

- Scan a local WEB site
```
python app.py web -i <Your web file>

Example:

python app.py web -i "C:\Users\Administrator\Desktop\Demo.html"
```
- Scan a WEB file from a URL
```
python app.py web -i <Web Download Url>

Example:

python app.py web -i "https://127.0.0.1/Demo.html"
```

#### Common Operations

The following examples use android type:

- Scan a local directory
```
python app.py android -i <Your Dir>

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo
```

- Add temporary rules or keywords

```
python app.py android -i <Your apk> -r <the keyword | the rules>

Example:
Add scanning for Baidu domains

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -r ".*baidu.com.*"
```

- Enable network sniffing (disabled by default; pair with --scope in red team scenarios)
```
python app.py android -i <Your apk> --sniffer --scope <authorized domain list file>

Example:
python app.py android -i C:\Users\Administrator\Desktop\Demo.apk --sniffer --scope authorized_domains.txt
```

- Ignore all resource files
```
python app.py android -i <Your apk> -n

Example:
python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -n
```

- Enable verbose output (show each match)
```
python app.py android -i <Your apk> -a

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -a
```

- Set concurrency
```
python app.py android -i <Your apk> -t 20

Example:
Set 20 concurrent threads
python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -t 20
```

- Specify output directory
```
python app.py android -i <Your apk> -o <output path>

Example:
Output to Desktop Temp directory
python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -o C:\Users\Administrator\Desktop\Temp
```

- Scan specific Java package (Android only)

```
python app.py android -i <Your apk> -p <Java package name>

Example:
Filter content under com.baidu package

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk -p "com.baidu"
```

- AI Agent mode (for Agents/scripts consuming a pipe)

```
python app.py android -i <Your apk> --agent --format json-only

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk --agent --format json-only --timeout 600
```

stdout carries a single line of report JSON (meta/urls/hosts/ip_private/ip_public/ipv6/loopback/credentials/pii/other/components/permissions/shell/ai_verdict/ai_assets/details); all progress goes to stderr, and the result is judged by exit code (see "Exit Codes"). Retrying with the same output directory skips already-processed files by MD5 and replays their hits (resume); replayed hits come from the cache, which under the default hash level already holds redacted values, so their fingerprints match the first-run report (and those hits stay redacted in report.json as well). Delete agent-cache.json under the output root for a full rescan.

- Output redaction (reports contain plaintext credentials; recommended before sharing)

```
python app.py android -i <Your apk> --redact hash

Example:

python app.py android -i C:\Users\Administrator\Desktop\Demo.apk --redact full
```

## Advanced Usage

Built-in rules are limited; not all inputs yield ideal results. Adjust rules in config.toml as needed — proper rule configuration significantly improves retrieval quality.

- Config is in TOML format, auto-deployed to ~/Documents/AppInfoScanner/config.toml on first run, with Chinese comments. Edit directly; takes effect on next run. Delete the file and re-run to restore defaults.
- Legacy config.py is automatically migrated to config.toml on first run after upgrade; original preserved as config.py.bak.
- Detection rules live in a separate rules.toml (same workspace directory as config.toml, auto-deployed on first run): append items to the relevant array and upgrades keep your additions while merging newly shipped defaults; config.toml wins on same-key conflicts.
- To remove a tool-managed default rule, do not delete the array item (the union merge restores it on upgrade). Register it in the shadow table at the end of rules.toml instead:

```toml
[__removed__]
filter_no = ['^0\.']          # list keys: exact item text to drop
filter_ak_map = ["Amazon_AWS_AccessKeyID"]    # dict keys: sub-key name to drop
```

  Removal wins (an item present in both the rule array and __removed__ is removed); a mistyped key or item text is reported at startup instead of failing silently.
- TOML regex syntax: single-quoted literal strings preserve backslashes verbatim, ideal for regex rules like '.*accessKeyId.*".*?"'. Use double-quoted strings with doubled backslashes only when the rule contains single quotes.
- AI semantic review is off by default: enable it in the [ai_verify] section of the workspace config.toml with at least one provider (or generate it with the `python app.py init --section ai` wizard):

```toml
[ai_verify]
enabled = true
timeout = 60              # request timeout in seconds
batch_size = 5            # files sent per batch
granularity = "method"    # method = send only the method body around the hit; file = send the whole file
max_file_tokens = 6000    # per-file token cap

[ai_verify.provider.local-ollama]
kind = "openai_compatible"       # openai_compatible (OpenAI/DeepSeek/GLM/Kimi/Qwen/Ollama/vLLM) or anthropic
base_url = "http://127.0.0.1:11434/v1"
api_key = "${MY_API_KEY}"        # ${ENV_VAR} references keep plaintext keys out of the file
model_text = "qwen2.5-coder:7b"  # per-capability slots: model_text / model_vision / model_audio
priority = 0                     # lower wins; a base_url on this machine (127.0.0.1/localhost) is top priority by default
```

  Once enabled, pii/credentials hits are sent to an LLM for confirm/reject/unknown verdicts; images under the decoded output go to a vision model and audio to transcription. Results are written back to the report's ai_verdict and ai_assets. Text review tries providers by priority and falls back to the next one on error; vision/audio use the first provider with the matching model slot. Reports are still written when every provider fails. Reviewed content leaves the machine, so prefer a local model.

### Configuration Items
```
apk_permissions: Android sensitive permission map (manifest declaration -> Chinese risk note)
ios_permissions: iOS privacy permission map (Info.plist key -> Chinese risk note), auto-parsed from .app/Info.plist
filter_components: Android component map (package prefix -> component and risk note), focused on RCE/CVE components
ios_components: iOS component map (marker string -> component and risk note), matched via binary strings
filter_strs: Extraction rules (regex), covering common protocols, IPv4/IPv6, loopback services
filter_no: Ignore rules (regex), defaults include reserved address blocks only
filter_no_domains: Public domain suffix table; bare domains, no .* prefix needed
shell_vendors: Android packer unified signature library (vendor -> {classes, so, assets})
web_file_suffix: Web scan file suffixes (case-insensitive)
sniffer_filter: Network sniffing ignored suffixes (static/binary resources)
headers: Request headers for auto-download
data: Request body for auto-download
method: Request method for auto-download
ai_verify: AI semantic review (off by default): enabled/timeout/batch_size/verify_buckets (buckets sent for review, default pii+credentials)/granularity (method|file)/max_file_tokens/asset_max_count (multimodal file count cap)/asset_max_mb (per-file size cap in MB), plus the [ai_verify.provider.<name>] multi-instance table (kind/base_url/api_key/model_text|vision|audio/priority)
dex_strings_direct: DEX input parsing mode (only applies when a single .dex is the input; APKs go through apktool and are unaffected): true = direct binary string extraction (default, seconds, artifacts scanned line by line); false = full baksmali decompilation (minutes for large dex, component fingerprints matched by smali path, host and version available). A personal setting that rule-library upgrades never touch
```

## FAQ

### 1. Too much garbage data?

```
Method 1: Adjust rules in workspace config.toml
Method 2: Ignore resource files
```

### 2. Error: This application has shell, the retrieval results may not be accurate, Please remove the shell and try again!

The app has a shell/packer. You need to unpack it first:
```
    Android:
        xposed module: dexdump
        frida module: FRIDA-DEXDump
        No-root unpacking: blackdex
    iOS:
        frida module:
            Windows: frida-ipa-dump
            macOS: frida-ios-dump
```

### 3. Error: File download failed! Please download the file manually and try again.

File download failed.
```
1) Check if the URL is correct
2) Check network issues or configure headers, data, method in workspace config.toml
```

### 4. Error: Decompilation failed, please submit error information at https://github.com/kelvinBen/AppInfoScanner/issues

File decompilation failed.
```
Please submit the error screenshot and corresponding APK file at https://github.com/kelvinBen/AppInfoScanner/issues
```

## Custom Rule Submission

Submit path: [Add custom rules](https://github.com/kelvinBen/AppInfoScanner/issues/7)

Format:
```
1. APP component addition

Example: fastjson rule
APP component: fastjson com.alibaba.fastjson

2. String to search

Example: Aliyun AK rule
String:
Aliyun AK .*accessKeyId.*".*"

3. Web file suffix to search

Example: jsp rule
Site: java jsp

4. Android shell rule
Example: a certain digital company's shell rule
Shell: DigitalCompany com.stub.StubApp
```

## Contact Author

**WeChat**: bromomo (note: GitHub)

**WeChat Group**:

![image](https://user-images.githubusercontent.com/19259171/177041407-66b627d7-39b5-40e7-9858-85dca5b4f958.png)

If you can't join, add the author as a friend first.

**Email**: [blsm@vip.qq.com](mailto:blsm@vip.qq.com)

For feature requests, bug fixes, technical discussion, or business cooperation.

## Stargazers over time
[![Stargazers over time](https://api.star-history.com/svg?repos=kelvinBen/AppInfoScanner&type=Date)](https://star-history.com/#kelvinBen/AppInfoScanner&Date)

## 404StarLink 2.0 - Galaxy
![](https://github.com/knownsec/404StarLink-Project/raw/master/logo.png)

AppInfoScanner is part of 404Team [StarLink 2.0](https://github.com/knownsec/404StarLink2.0-Galaxy). For questions or discussion, refer to the StarLink community.

[https://github.com/knownsec/404StarLink2.0-Galaxy#community](https://github.com/knownsec/404StarLink2.0-Galaxy#community)
