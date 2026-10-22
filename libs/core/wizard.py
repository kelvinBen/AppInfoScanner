#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
# init 引导式配置(非规则层): 分步向导, 每步可 q 取消, 写回前备份
import os
import shutil
import time

import requests

import libs.core as cores
from libs.core import default_config as dc
from libs.core import ai_verify

# 云厂商模板(预填 base_url/kind/常用模型), 本地 Ollama 由探测自动发现
CLOUD_TEMPLATES = {
    "deepseek": {"kind": "openai_compatible", "base_url": "https://api.deepseek.com/v1",
                 "model_text": "deepseek-chat"},
    "glm": {"kind": "openai_compatible", "base_url": "https://open.bigmodel.cn/api/paas/v4",
            "model_text": "glm-4-flash"},
    "kimi": {"kind": "openai_compatible", "base_url": "https://api.moonshot.cn/v1",
             "model_text": "moonshot-v1-8k"},
    "openai": {"kind": "openai_compatible", "base_url": "https://api.openai.com/v1",
               "model_text": "gpt-4o-mini"},
    "anthropic": {"kind": "anthropic", "base_url": "https://api.anthropic.com",
                  "model_text": "claude-sonnet-4"},
}
LOCAL_OLLAMA = {"kind": "openai_compatible", "base_url": "http://127.0.0.1:11434/v1"}

# 非规则层配置项注册表: (键路径, 说明模板(i18n 目录键), 输入类型 text|bool|int|choice|toml)
# 说明一律写英文模板并进 i18n 目录(与 logp 出口同约定), zh 用户拿到中文提示
REGISTRY = [
    ("download", "Download task personal settings", [
        ("method", "HTTP method (get/post)", "choice:get,post"),
        ("headers", 'Custom request headers (TOML inline table, e.g. { User-Agent = "x" }; Enter to skip)', "toml"),
        ("data", 'POST data (TOML inline table, e.g. { username = "u" }; Enter to skip)', "toml"),
    ]),
    ("ai", "AI semantic review ([ai_verify])", [
        ("ai_verify.enabled", "Enable AI review (true/false)", "bool"),
        ("ai_verify.timeout", "Request timeout in seconds", "int"),
        ("ai_verify.batch_size", "Files per batch sent for review", "int"),
        ("ai_verify.granularity", "Review granularity: method (hit body only) / file (whole file)", "choice:method,file"),
        ("ai_verify.max_file_tokens", "Token limit per file", "int"),
    ]),
    ("space", "Space mapping (engine settings land in V1.0.15)", None),
]


class Cancel(Exception):
    # 用户按 q/Ctrl-C 取消, 不落盘
    pass


# 提问器: 生产用 input, 测试注入应答序列
# 提示词随 input() 同流下发(不与 logp 的 stderr 切流混排), 文案本身已在调用点翻译
def _stdin_ask(prompt, default=None):
    try:
        tip = "[{}] ".format(default) if default is not None else "[] "
        raw = input("{}{}".format(prompt, tip)).strip()
    except (EOFError, KeyboardInterrupt):
        raise Cancel()
    if raw.lower() == "q":
        raise Cancel()
    return raw


def run(section="all", config_path=None, ask=None):
    # 入口: 读工作区配置->分节引导->确认->备份->写回; 返回变更摘要
    ask = ask or _stdin_ask
    path = config_path or getattr(cores, "config_path", "") or os.path.join(
        str(getattr(cores, "default_out_root", os.path.expanduser("~/Documents/AppInfoScanner"))),
        "config.toml")
    if not os.path.exists(path):
        raise OSError(cores.i18n.t("workspace config not found: {} (run a scan task once to deploy the workspace)", path))
    import tomllib
    with open(path, "rb") as f:
        parsed = tomllib.load(f)
    # config.toml 里手写的删除影子表: 不属个人键(merge 后不在 cfg 里),
    # 但直接丢弃会让用户的显式删除静默失效, 写回时原样保留
    own_removed = parsed.get(dc.REMOVED_KEY)
    # rules.toml 规则库并入展示(个人配置同键优先)
    rules_path = os.path.join(os.path.dirname(path), "rules.toml")
    if os.path.exists(rules_path):
        with open(rules_path, "rb") as f:
            rules_parsed = tomllib.load(f)
        dc.merge_rules_into(parsed, rules_parsed)
    cfg = dc.merge_over_defaults(parsed)
    changed = []
    for sec_name, sec_desc, items in REGISTRY:
        if section not in ("all", sec_name):
            continue
        if items is None:
            cores.logp(cores.i18n.t("[*] {} : no configurable items in this version, skipped",
                                    cores.i18n.t(sec_desc)))
            continue
        cores.logp("\n===== {} ({}) =====".format(cores.i18n.t(sec_desc), sec_name))
        for key_path, desc, kind in items:
            new_value = _ask_value(cfg, key_path, desc, kind, ask)
            if new_value is not None:
                _set_path(cfg, key_path, new_value)
                changed.append("{} = {!r}".format(key_path, new_value))
        if sec_name == "ai":
            provider = _wizard_provider(ask)
            if provider:
                name, fields = provider
                cfg.setdefault("ai_verify", {}).setdefault("provider", {})[name] = fields
                changed.append("ai_verify.provider.{} = {{...}}".format(name))
    if not changed:
        cores.logp(cores.i18n.t("[*] No changes"))
        return changed
    cores.logp(cores.i18n.t("\n===== Change summary ====="))
    for c in changed:
        cores.logp("  " + c)
    # 回车=接受默认 y: 提示词带 [y], 回车返回 "" 旧逻辑会误判为取消丢弃全部改动
    answer = ask(cores.i18n.t("Confirm writing to {} ? (y/n) ", path), "y").strip().lower()
    if answer not in ("", "y", "yes"):
        raise Cancel()
    stamp = time.strftime("%Y%m%d%H%M%S")
    backup = "{}.bak.{}".format(path, stamp)
    # 秒级同名会让同一秒内的第二次运行覆盖前一份备份——写回前的备份是唯一回滚点,
    # 撞名就顺延后缀(实测连跑两次 init 只留下 1 个 .bak)
    n = 1
    while os.path.exists(backup):
        backup = "{}.bak.{}.{}".format(path, stamp, n)
        n += 1
    shutil.copy2(path, backup)
    # 只写个人配置键: 规则键(rules.toml 托管)不落 config.toml;
    # 原子写: 写回途中失败不留半份配置
    rules, personal = dc.split_config(cfg)
    if own_removed is not None:
        personal[dc.REMOVED_KEY] = own_removed
    # 旧工作区的规则还写在 config.toml 里: 直接只落 personal 会把用户手加的规则删掉
    # (只剩一份 .bak), 所以先把规则侧内容搬到 rules.toml。已存在则不覆盖——
    # 那种情况下的拆分由 Bootstrapper 的 __split_legacy_rules__ 负责
    rules_path = os.path.join(os.path.dirname(path), "rules.toml")
    if rules and not os.path.exists(rules_path):
        cores.write_text_atomic(
            rules_path,
            "# 检测规则库(工具托管, 16-3 自动更新目标); 允许手改, 同键优先级低于 config.toml\n"
            + dc.dump_config(rules))
        cores.logp(cores.i18n.t("[*] Rules moved to {}: {} keys", rules_path, len(rules)))
    cores.write_text_atomic(path, dc.dump_config(personal))
    cores.logp(cores.i18n.t("[+] Written, backup: {}", backup))
    return changed


# 单键提问: 回车保留现值; 返回 None 表示未改
def _ask_value(cfg, key_path, desc, kind, ask):
    current = _get_path(cfg, key_path)
    raw = ask(cores.i18n.t("{} (current {!r}, Enter keeps, q cancels): ",
                           cores.i18n.t(desc), current))
    if raw.lower() == "q":
        raise Cancel()
    if raw == "":
        return None
    if kind == "bool":
        return raw.lower() in ("true", "1", "yes", "y")
    if kind == "int":
        # 非数字输入不崩向导, 保留现值
        try:
            return int(raw)
        except ValueError:
            cores.logp(cores.i18n.t("[-] Invalid integer: {!r}, keeping current value", raw))
            return None
    if kind == "toml":
        # headers/data 必须落成表: 原始字符串写回会把 dict 覆盖成 str,
        # download 阶段 requests 收到 str headers 直接 AttributeError
        import tomllib
        try:
            return tomllib.loads("v = " + raw).get("v")
        except Exception as e:
            cores.logp(cores.i18n.t("[-] Invalid TOML ({}), keeping current value", e))
            return None
    if kind.startswith("choice:"):
        options = kind.split(":", 1)[1].split(",")
        if raw not in options:
            cores.logp(cores.i18n.t("[-] Invalid option, keeping current value"))
            return None
        return raw
    return raw


# AI provider 向导: 探测本地 Ollama -> 云模板 -> key(${ENV} 支持) -> 拉模型 -> 连通测试
def _wizard_provider(ask):
    cores.logp(cores.i18n.t("\n----- AI provider wizard -----"))
    local_up = _probe_local_ollama()
    # (标识, 展示文本): 选择逻辑只认标识, 展示文本才走翻译——
    # 旧实现用 startswith("skip") 判分支, 译文一改判据就失效
    options = []
    if local_up:
        options.append(("local-ollama", cores.i18n.t("local-ollama (local service detected)")))
    options.extend((k, "{} ({})".format(k, v["base_url"])) for k, v in CLOUD_TEMPLATES.items())
    options.append(("skip", cores.i18n.t("skip")))
    cores.logp(cores.i18n.t("Available providers:"))
    for i, (_, label) in enumerate(options, 1):
        cores.logp("  {}. {}".format(i, label))
    pick = ask(cores.i18n.t("Choose a number: "))
    if pick.lower() == "q":
        raise Cancel()
    try:
        name = options[int(pick) - 1][0]
    except (ValueError, IndexError):
        cores.logp(cores.i18n.t("[-] Invalid number, skipping provider setup"))
        return None
    if name == "skip":
        return None
    fields = dict(LOCAL_OLLAMA if name == "local-ollama" else CLOUD_TEMPLATES[name])
    raw_key = ask(cores.i18n.t("api_key (supports ${ENV_VAR}; Enter for empty locally): "))
    if raw_key.lower() == "q":
        raise Cancel()
    fields["api_key"] = raw_key
    models = _fetch_models(fields)
    if models:
        cores.logp(cores.i18n.t("Available models (first 10):"))
        for i, m in enumerate(models[:10], 1):
            cores.logp("  {}. {}".format(i, m))
        pick_m = ask(cores.i18n.t("Choose a model_text number (Enter uses default {}): ",
                                  fields.get("model_text", "")))
        if pick_m.isdecimal() and 1 <= int(pick_m) <= min(10, len(models)):
            fields["model_text"] = models[int(pick_m) - 1]
    else:
        manual = ask(cores.i18n.t("Failed to fetch the model list, type model_text manually (Enter uses default): "))
        if manual:
            fields["model_text"] = manual
    fields.setdefault("model_text", "")
    cores.logp(cores.i18n.t("[*] Testing connectivity..."))
    if ai_verify.healthy(fields):
        cores.logp(cores.i18n.t("[+] Connectivity OK"))
        return name, fields
    cores.logp(cores.i18n.t("[-] Connectivity failed, writing it anyway (fix api_key/model later)"))
    return name, fields


# 探测/拉模型的出口边界: 仅 http(s); 本地服务(127.0.0.1/localhost 的 Ollama
# 探测)放行, 云端(用户配置或云厂商模板的 base_url)要求 https
def _guard_probe_url(url, allow_local=True):
    from urllib.parse import urlparse
    parsed = urlparse(str(url))
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise OSError("blocked non-http(s) probe url: {}".format(url))
    if host in ("127.0.0.1", "localhost", "::1"):
        if not allow_local:
            raise OSError("local probe not allowed: {}".format(url))
        return
    if parsed.scheme != "https":
        raise OSError("cloud probe must be https: {}".format(url))


# 探测本地 Ollama(短超时, 失败即视为无)
def _probe_local_ollama():
    try:
        url = LOCAL_OLLAMA["base_url"] + "/models"
        _guard_probe_url(url)
        resp = requests.get(url, timeout=2)
        return resp.status_code == 200
    except Exception:
        return False


# 拉取 /models 模型列表(失败返回 [])
def _fetch_models(fields):
    try:
        url = fields["base_url"].rstrip("/") + "/models"
        _guard_probe_url(url)
        headers = {}
        key = ai_verify.expand_env(fields.get("api_key", "")).strip()
        if key:
            headers["Authorization"] = "Bearer " + key
        # 禁自动重定向: _guard_probe_url 只校验了初始 URL, 跳转目标不再经过它,
        # 而这一发带着 api_key(requests 跨源会剥掉 Authorization, 但不依赖它)
        resp = requests.get(url, headers=headers, timeout=8, allow_redirects=False)
        if resp.status_code != 200:
            return []
        return [m.get("id", "") for m in resp.json().get("data", []) if m.get("id")]
    except Exception:
        return []


# 按点路径取值(支持 ai_verify.enabled 两级)
def _get_path(cfg, key_path):
    node = cfg
    for part in key_path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


# 按点路径写值(中间层缺失自动建 dict)
def _set_path(cfg, key_path, value):
    parts = key_path.split(".")
    node = cfg
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value
