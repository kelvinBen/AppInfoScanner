# Changelog (English)

**Language**: [简体中文](update.md) | [English](update_EN.md)

### V1.0.13
Added:
- Split settings from rules: the workspace now uses config.toml (personal settings) plus rules.toml (rule library); legacy single-file configs split automatically with a backup kept
- Added an explicit deletion shadow table ([__removed__]): list keys are removed by exact item text and dict keys by sub-key name, so tool-managed defaults can be deleted; a wrong key is reported at startup
- Added AI semantic review and multimodal asset understanding: multi-provider dual-protocol adapters, local models preferred, ${ENV_VAR} api_key references, automatic fallback, images sent to vision and audio transcribed, verdicts written back into all three report formats
- Added the init command: step-by-step wizard for non-rule settings, automatic backup before write-back, AI provider wizard with connectivity test
- Added AI Agent mode (--agent): no sniffing by default (released only with --allow-sniffer plus --scope), --unpack rejected, English output, isolated results, semantic exit codes, three-level --redact, json-only stdout, total timeout, MD5 checkpoint resume
- Added an MCP server (stdio): scan_app/scan_web over the standard protocol, reusing the full --agent safety defaults
- Added the ai_verify config section (enabled / provider instances / granularity / asset budgets)

Fixed:

- Fixed agent exit codes swallowed by the daemon thread, plaintext reaching json-only stdout, startup logs polluting stdout, and empty reports on checkpoint resume
- Fixed runaway report size: per-file hit collections reset, per-value file lists capped at 20, shape validation added to the domain list
- Closed the redaction gap: bare strings in the other bucket, the txt details section, xlsx Details/AI_Verdict and ai_assets summaries now share one redact_detail_value policy across all four outlets
- Fixed field-feedback batch five: iOS 32/64-bit cryptid read window, fix_magic dex version gate plus revalidation before write-back, -p zero-hit warning, _file_md5 OSError fallback, wizard crashes on invalid input and Enter misread as cancel
- Fixed field-feedback batch six: the updater missing multicast/unspecified/reserved rejections and a declared-but-unread local_ok, atomic writes widening target permissions, 33 bare prints bypassing the stdout switch and i18n, templates rendered at the outlet turning catalog keys dead, same-second backup collisions
- Fixed the P-5 dex direct-strings coverage regression: bare-line products are scanned whole through one reusable predicate; re-measured, the six asset buckets match baksmali item for item and direct extraction is about 6x faster, so it is the default again
- Fixed the permanently empty sniffer peer/local addresses: the socket reference is taken before the body is read so the measured peer wins, DNS fallback carries a "(DNS resolved, not measured)" annotation, and the row gains a 10th Local IP column
- Fixed frida auto-provision overstepping into the user's environment: presence short-circuits, version drift is reported but never overwritten, only the missing distribution is installed, plus the explicit APPINFO_SKIP_FRIDA_INSTALL gate

Optimized:

- Booked the sniffer-row redaction exemption explicitly (network-side observations, not secrets extracted from the sample), pinned by both comment and test
- Pinned urllib3>=2,<3 in the core dependencies: the measured peer address column needs urllib3 2.x
- Consolidated update downloads behind a single safe_urlopen entry point: https + release host allowlist + post-resolution IP boundary + manual hop-by-hop redirects
- Made every write atomic (workspace config, reports, resume cache, fix_magic output) and closed stale log handlers before rebuilding the logger
- Added an output-outlet guard test: bare print sites and i18n template registrations must match one for one
- out/ now uses a per-run subdirectory with automatic pruning, so parallel instances no longer destroy each other
- The unit-test suite is now local-only and no longer ships with the repository or release packages

### V1.0.12
Added:
- Added official website (separate repo AppInfoScanner-Site: bilingual docs site / download center / ad slots, blog.52zhuanke.cn/AppInfoScanner-Site) plus sponsorship entry (FUNDING.yml) and responsible-disclosure policy (SECURITY.md); README bilingual website links and fixed outdated sniffing example flags
- Added component aggregation with host attribution: duplicate copies grouped per host SDK (locating embedded copies in TingYun/UnionPay etc.), component details upgraded to Component/Host/Version/Verdict columns (json/txt/xlsx), unversioned entries marked "version not extracted, manual review"
- Added three PII rules: HK/Macau travel permit (bare C/H/M+8 form plus keyword-anchored form), driving license (license/archive numbers, keyword-anchored), credit card (Visa/Mastercard/Amex/JCB/UnionPay brand prefixes + Luhn check, merged into the bank-card bucket)
- Added suspected symmetric-key heuristic (low-confidence annotation for SecretKeySpec adjacent to 16/24/32-byte printable constants, declaring the prefix-less key blind spot)
- Added Email TLD whitelist (offline built-in gTLD+ccTLD, rejecting template strings like %s@2x.png)
- Added component_hosts (host SDK mapping) and pii_test_paths (test-vector path downweight) config keys
- Added direct binary string extraction for dex inputs (enabled by default, completes in seconds; can be disabled to fall back to baksmali for component path context)

Fixed:
- Fixed field-feedback batch: report tool_version wrongly showed v1.0.10 (now reads program version); Authorization_Header cross-line fake credentials (backslash-s narrowed to space/tab); HK/Macau permit bare form matching ARM immediates (uppercase-only); USCC all-hex strings rejected even when checksum passes; duplicate PII entries with/without downweight annotation merged; dex direct-extract mode falls back to baksmali by default due to URL coverage regression
- Fixed shell gate wrongly blocking --prefer-dump and --unpack success/failure fallback paths (explicit unpack works end to end for the first time); unconfirmed shell suspicion now downgrades to a warning and scanning continues
- Fixed frida being a hard prerequisite for plain scans (only --unpack needs it); --scope file read failure now denies all sniffing
- Fixed OID pseudo-versions being treated as component versions (prefix filtering for 1.2.840.* etc. plus semantic validation, withdrawing false "safe" verdicts)
- Fixed a whole class of false positives where numeric PII is embedded in hex/base64 strings (standalone-token boundary for the full document family: ID card/passport/permit/driving license/phone/bank card/credit card/USCC/IMEI/QQ etc.)
- Fixed environment-dependent red suite in test_provision (find_spec isolated via mock; pass/fail no longer depends on local installs)
- Fixed directory-input task name truncation (com.nbbank_dex no longer cut to com)

Optimized:
- Optimized shell detection output stream (suspected line suppressed once vendor is confirmed; quiet process logs in prefer-dump mode)
- Optimized progress output for non-tty scenarios (chunked printing for background/redirect instead of invisible \r refresh)
- Optimized PII test-vector defense in depth (path downweight made config-driven covering all PII types, plus neighborhood heuristic annotation)
- Optimized dependency layering (frida trio split into requirements-unpack.txt; plain scanning no longer requires it)

### V1.0.11
Added:
- Added --unpack flag for explicit APK unpacking (default: report only, no device interaction)
- Added --prefer-dump option to scan pre-dumped DEX directories directly
- Added --sniffer/--no-sniffer flag (default: sniffing disabled for safety)
- Added --scope authorized-domain list file (only listed domains are sniffed)
- Added component version extraction (fastjson/bcprov/log4j) with CVE impact assessment
- Added intermediate artifact size report (out/ usage with cleanup hint)
- Added credential detection expanded to 56 rule sets (AI service keys/Chinese SDK/database connections/map keys)
- Added PII detection expanded to 14 rule sets (passport/VIN/IMEI/intl phone/Chinese address)
- Added dex partial decompilation fallback (scan smali output even when baksmali returns non-zero)
- Added auto-update mechanism (update subcommand: GitHub Release check/download/MD5 verify/tool version)
- Added config format versioning (config_version field with cross-version auto-migration)
- Added scan performance optimization (PII trigger pre-check + AK/SK prefix bucketing, 79% faster on plain code)
- Added config deep merge (new rules auto-preserved on version upgrade, user customizations take priority)

Fixed:
- Fixed frida detection false negatives in venv deployments (switched to find_spec)
- Fixed PII false positives from cryptographic test vectors (blacklist + path-based downweighting)
- Fixed USCC false positives (added format validation for dept/type codes)
- Fixed old config.toml overwriting new rules (shallow replace changed to deep merge)
- Fixed baksmali dependency errors discarding valid smali output (partial success now continues)

Improved:
- Unpack pipeline: 120s per-stage timeout (anti-debug resilience), failure falls back to static scan
- Log directory now follows -o output; stdout forced flush

### V1.0.10
Added:
- User workspace: config & tools auto-deployed to ~/Documents/AppInfoScanner on first run
- TOML workspace config (config.toml) with automatic migration from legacy config.py
- Credential detection (24 AK/SK rule sets) and personal/corporate PII detection (9 rule sets, ID-card & USCC checksum-validated)
- Sensitive-permission detection (49 Android / 22 iOS, Chinese risk notes) and component detection (20 Android / 22 iOS, CVE notes)
- Unified packer library (39 vendors) with three-signal shell detection (manifest class / file signatures / package-missing heuristic)
- Multi-protocol / IPv4 (with ports) / IPv6 / loopback-service extraction with adb-reverse capture hints
- Structured reports (report.json/txt/xlsx) and centralized per-task logs (logs/, newest 20 kept)
- Toolchain auto-install on macOS/Linux (Java/adb/frida) with frida version-consistency management (trio explicitly pinned)
- i18n (Chinese/English, APPINFO_LANG) and a unit-test suite (59 cases)

Fixed:
- apktool 3.x decode failure and wrong baksmali output directory
- macOS strings missing ~90% of binary strings
- Directory-mode web-scan crash, raw tracebacks on corrupt APK/IPA, and misplaced dex decompile output
- Flutter apps falsely flagged as packed, 0.0.0.0 over-filtering sibling IPs, greedy uses-permission matching
- Sniffer undefined-name regression, scan-thread queue race, history existence check, exit() bypassing error handling

Improved:
- Path handling and external commands normalized (os.path.join / subprocess argument lists)
- Two-tier public-domain filtering (126-entry suffix table); private addresses never sniffed
- Console output (noise reduction, single-line progress, [!] sensitive prefix) and regex-escaped history domains

### V1.0.9
- Updated apktool to the latest version
- Streamlined several stages
- Fixed excel export row limits
- Fixed script stuttering
- Fixed macOS Payload permission issues

### V1.0.8
- AK/SK detection
- Rule-submission entry point
- Added .gitignore
- Improved txt result output
- Fixed directory names containing spaces
- Fixed WEB page/directory scanning
- Fixed launching the app store with the default python on Windows
- Fixed empty results for iOS IPA scans

### V1.0.7
- Auto-download for APK, non-AppStore IPA and H5/HTML pages
- Suffix-based task-type auto-correction
- Improved AI-filter module, CLI parameters and config
- Improved domain filter rules
- Fixed download progress, Android dir-scan overwrite, AI filter quality
