#! /usr/bin/python3
# -*- coding: utf-8 -*-
# Author: kelvinBen (微信/WeChat: bromomo )
# Github: https://github.com/kelvinBen/AppInfoScanner
# Gitee: https://gitee.com/kelvin_ben/AppInfoScanner
# AppInfoScanner 自研模块：dex/zip/axml 魔数检测与修复（置于 libs/core/，tools/ 只放第三方二进制）。
# 背景(issue #52/#44/#42)：脱壳产物的三类 dex 损坏会让 baksmali/apktool 失败或产出为空——
#   头 8 字节魔数被反调试抹除(应以 "dex\n035\0" 开头)；file_size(offset 32)与实际大小不符；
#   checksum(offset 8, adler32 对 offset 12 至文件尾)与 signature(offset 12, sha1 对 offset 32 至
#   文件尾)校验失败。dexlib2 默认会 verifyChecksumAndSignature，脱壳 dex 几乎必然命中。
#   signature 用 SHA-1 是 DEX 格式规范的强制要求，不是安全用途，无法换成别的算法。
#   apktool 侧则要求 zip 以 "PK\x03\x04" 开头。
# AXML 两类损坏：头 4 字节被抹(应为 03 00 08 00，即 RES_XML_TYPE + headerSize 8，对照 AOSP
#   ResourceTypes.h)；总大小字段(offset 4, uint32 LE)与实际不符。AXML 无 checksum/signature，
#   靠紧随其后的字符串池(type 0x0001 + headerSize 0x001C)佐证内容，避免误判任意文件。
# 用法：python3 libs/core/fix_magic.py detect <file>，或 fix dex|zip|axml <file>(xml 为别名)；
#   也可 from libs.core.fix_magic import detect, fix_dex, fix_axml。修复前自动备份 <file>.bak。
import os
import sys
import zlib
import shutil
import hashlib
import tempfile

DEX_MAGIC = b"dex\n035\x00"
ZIP_MAGIC = b"PK\x03\x04"
# dex 版本号(魔数 4-7 字节): 035~039 都是合法版本, 不能一律按 035 判损坏/回写降级
_DEX_VERSIONS = (b"035", b"036", b"037", b"038", b"039")
# ResChunk_header: type=RES_XML_TYPE(0x0003) + headerSize(0x0008)，均为 uint16 小端
AXML_MAGIC = b"\x03\x00\x08\x00"
# 文件头后紧跟的字符串池块头前 4 字节: type=RES_STRING_POOL_TYPE(0x0001) + headerSize(0x001C)
AXML_STRING_POOL_HEAD = b"\x01\x00\x1c\x00"
DEX_HEADER_SIZE = 112
AXML_HEADER_SIZE = 8


# 库调用路径的输出口: 走 cores.logp(json-only 时进 stderr, 不污染 stdout 的
# 纯 JSON 契约); 独立 CLI 运行时 libs 包不可导入, 回退 print
def _out(msg):
    try:
        import libs.core as cores
        cores.logp(msg)
    except ImportError:
        print(msg)


def detect_dex(path):
    """返回 dex 文件各字段的状态字典；非 dex 结构返回 None。"""
    size = os.path.getsize(path)
    if size < DEX_HEADER_SIZE:
        return None
    with open(path, "rb") as f:
        content = f.read()
    header = content[:DEX_HEADER_SIZE]
    # 结构佐证门: magic 前缀或 endian_tag 任一有效才视为 dex——
    # 否则任意 >=112 字节的文件都会被当 dex"修复"(头字段被覆写)
    endian_tag = int.from_bytes(header[40:44], "little")
    if not header.startswith(b"dex\n") and endian_tag not in (0x12345678, 0x78563412):
        return None
    status = {
        "type": "dex",
        # 035~039 都是合法版本, 仅前缀/版本号非法才判魔数损坏
        "magic_ok": header[:4] == b"dex\n" and header[4:7] in _DEX_VERSIONS,
        "magic_now": header[:8],
        "file_size_field": int.from_bytes(header[32:36], "little"),
        "file_size_real": size,
        "size_ok": int.from_bytes(header[32:36], "little") == size,
        "checksum": int.from_bytes(header[8:12], "little"),
        "signature": header[12:32].hex(),
        "checksum_ok": int.from_bytes(header[8:12], "little") == zlib.adler32(content[12:]),
        "signature_ok": header[12:32] == hashlib.sha1(content[32:]).digest(),
    }
    return status


# 检测AXML文件头状态; 需魔数完好或字符串池佐证, 否则返回None
def detect_axml(path):
    size = os.path.getsize(path)
    if size < AXML_HEADER_SIZE:
        return None
    with open(path, "rb") as f:
        content = f.read()
    magic_ok = content[:4] == AXML_MAGIC
    string_pool_follows = len(content) >= 12 and content[8:12] == AXML_STRING_POOL_HEAD
    if not magic_ok and not string_pool_follows:
        return None
    size_field = int.from_bytes(content[4:8], "little")
    return {
        "type": "axml",
        "magic_ok": magic_ok,
        "magic_now": content[:4],
        "file_size_field": size_field,
        "file_size_real": size,
        "size_ok": size_field == size,
    }


def detect_zip(path):
    with open(path, "rb") as f:
        magic = f.read(4)
    return {"type": "zip/apk", "magic_ok": magic == ZIP_MAGIC, "magic_now": magic}


def detect(path):
    # 识别顺序: axml(需内容佐证，最严格) -> dex(宽松) -> zip(兜底)。
    # axml 必须放在 dex 之前：完好的 AndroidManifest.xml 通常超过 112 字节，
    # 若先走 detect_dex 会被误报为魔数损坏的 dex。
    status = detect_axml(path)
    if status is None:
        status = detect_dex(path)
    if status is None:
        status = detect_zip(path)
    _out("[*] File: {}".format(path))
    for key, value in status.items():
        _out("    {:<16} {}".format(key, value))
    if status.get("type") in ("dex", "axml"):
        problems = [k for k in ("magic_ok", "size_ok", "checksum_ok", "signature_ok")
                    if k in status and not status[k]]
        if problems:
            _out("[-] Broken fields: {}".format(", ".join(problems)))
            _out("    run: python3 libs/core/fix_magic.py fix {} {}".format(
                status["type"], path))
        else:
            _out("[+] {} header is healthy".format(status["type"]))
    elif not status["magic_ok"]:
        _out("[-] Broken magic, run: python3 libs/core/fix_magic.py fix zip {}".format(path))
    return status


def backup(path):
    bak = path + ".bak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        _out("[*] Backup saved: {}".format(bak))


# 原子写回: 整包重写(dex/axml)若中途失败会留下半截文件, 下一次 detect/解码都读到损坏产物;
# 目标已存在时沿用原权限位(与 cores.write_text_atomic 同口径)
def atomic_write_bytes(path, data):
    mode = 0o644
    try:
        mode = os.stat(path).st_mode & 0o7777
    except OSError:
        pass
    fd, staged = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(staged, mode)
        os.replace(staged, path)
    except OSError:
        if os.path.exists(staged):
            os.unlink(staged)
        raise


def fix_dex(path):
    """按实际文件内容重写 dex 头的魔数、file_size、header_size、endian_tag、checksum、signature 六个字段。"""
    # 路径门: 拒绝含 .. 段的入参(CLI 与库调用同一口径, 库侧传 temp 路径不受影响)
    checked = resolve_path(path)
    if checked is None:
        return False
    path = checked
    with open(path, "rb") as f:
        content = bytearray(f.read())
    if len(content) < DEX_HEADER_SIZE:
        _out("[-] File too small to be a dex")
        return False
    backup(path)
    # 版本号(037/038/039)有效时保留, 不降级回 035
    version = bytes(content[4:7])
    if version not in _DEX_VERSIONS:
        version = b"035"
    content[0:8] = b"dex\n" + version + b"\x00"                      # 魔数
    content[32:36] = len(content).to_bytes(4, "little")               # file_size
    content[36:40] = (0x70).to_bytes(4, "little")                     # header_size
    content[40:44] = (0x12345678).to_bytes(4, "little")               # endian_tag (小端固定值)
    content[12:32] = hashlib.sha1(content[32:]).digest()              # signature
    content[8:12] = zlib.adler32(content[12:]).to_bytes(4, "little")  # checksum
    atomic_write_bytes(path, content)
    _out("[+] dex header rewritten: magic/file_size/header_size/endian_tag/signature/checksum")
    detect(path)
    return True


def fix_zip(path):
    # 路径门: 拒绝含 .. 段的入参(CLI 与库调用同一口径)
    checked = resolve_path(path)
    if checked is None:
        return False
    path = checked
    # EOCD 门(与 android_task.__repair_apk__ 同口径): 尾部无 zip 目录结束记录
    # 的不是 zip, 不修——防止把任意文件前 4 字节改写成 PK 魔数污染原文件
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(max(0, size - 65536))
        tail = f.read()
    if b"PK\x05\x06" not in tail:
        _out("[-] No zip EOCD record in tail, not a repairable zip: {}".format(path))
        return False
    backup(path)
    with open(path, "r+b") as f:
        f.seek(0)
        f.write(ZIP_MAGIC)
    _out("[+] zip magic rewritten: {} -> {}".format(head, ZIP_MAGIC))
    detect(path)
    return True


def fix_axml(path):
    """按实际文件内容重写 AXML 文件头的魔数与文件总大小两个字段。

    AXML 无 checksum/signature 字段；其余内部块 (字符串池/命名空间/元素) 不在
    修复范围内 —— 若这些块本身损坏，重写文件头也无法恢复。
    """
    # 路径门: 与 fix_dex/fix_zip 同口径, 缺这道门时 `fix axml ../../x` 会改写仓库外的文件
    checked = resolve_path(path)
    if checked is None:
        return False
    path = checked
    with open(path, "rb") as f:
        content = bytearray(f.read())
    if len(content) < AXML_HEADER_SIZE:
        _out("[-] File too small to be an Android binary XML")
        return False
    backup(path)
    content[0:4] = AXML_MAGIC                                   # type=0x0003 + headerSize=0x0008
    content[4:8] = len(content).to_bytes(4, "little")           # 文件总大小
    atomic_write_bytes(path, content)
    _out("[+] axml header rewritten: magic/file_size")
    detect(path)
    return True


def resolve_path(path):
    """规范化入参路径：转绝对路径并拒绝路径穿越片段。"""
    if ".." in path.replace("\\", "/").split("/"):
        _out("[-] Path traversal segments are not allowed: {}".format(path))
        return None
    return os.path.abspath(path)


def main(argv):
    if len(argv) < 3 or argv[1] not in ("detect", "fix"):
        _out(__doc__)
        return 1
    if argv[1] == "detect":
        path = resolve_path(argv[2])
        if path is None or not os.path.isfile(path):
            _out("[-] No such file: {}".format(argv[2]))
            return 1
        detect(path)
        return 0
    # fix 子命令：fix dex <file> / fix zip <file> / fix axml <file> (xml 为别名)
    if len(argv) < 4 or argv[2] not in ("dex", "zip", "axml", "xml"):
        _out(__doc__)
        return 1
    ftype, path = argv[2], resolve_path(argv[3])
    if path is None or not os.path.isfile(path):
        _out("[-] No such file: {}".format(argv[3]))
        return 1
    if ftype == "dex":
        if detect_dex(path) is None:
            _out("[-] Not a dex file: {}".format(path))
            return 1
        fix_dex(path)
    elif ftype in ("axml", "xml"):
        if detect_axml(path) is None:
            _out("[-] Not an Android binary XML (AXML) file: {}".format(path))
            return 1
        fix_axml(path)
    else:
        fix_zip(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
