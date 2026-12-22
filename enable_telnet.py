#!/usr/bin/env python3
"""
Enable or disable Telnet on FiberHome HG5585F CT (China Telecom) ONT via Web AJAX API.

Workflow:
  1. POST /login.cgi as Web superadmin (session bound to client IP; must log in on port 8080 first).
  2. GET /cgi-bin/ajax?ajaxmethod=web_get_brmad to read device MAC (uppercase).
  3. Derive AES-128-CBC parameters from SHA-256(MAC):
       iv  = sha256_hex[0:16]   (16 ASCII bytes)
       key = sha256_hex[32:48]  (16 ASCII bytes)
  4. GET /cgi-bin/ajax?ajaxmethod=web_get_refresh_sessionid to obtain a one-time sessionid.
  5. Encrypt `telnet=<1|0>&action=telnet&sessionid=<sid>&ajaxmethod=set_services`
     with AES-128-CBC + PKCS7, hex-encode (lowercase), and POST to /cgi-bin/ajax.
  6. Verify response (`"telnet":"1"` or `"0"`) and probe TCP port 23.
"""

import argparse
import binascii
import getpass
import hashlib
import http.cookiejar
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def _aes_cbc_encrypt_hex(plaintext: str, key: str, iv: str) -> str:
    data = plaintext.encode("utf-8")
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes([pad_len]) * pad_len
    key_bytes = key.encode("ascii")
    iv_bytes = iv.encode("ascii")

    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        enc = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).encryptor()
        cipher = enc.update(padded) + enc.finalize()
        return binascii.hexlify(cipher).decode("ascii")
    except ImportError:
        pass

    try:
        from Crypto.Cipher import AES  # type: ignore

        cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes).encrypt(padded)
        return binascii.hexlify(cipher).decode("ascii")
    except ImportError as exc:
        raise RuntimeError(
            "缺少 AES 加密库，请安装 cryptography (`pip install cryptography`) "
            "或 pycryptodome (`pip install pycryptodome`)；"
            "Windows 用户也可直接运行免依赖的 enable_telnet_win.ps1。"
        ) from exc


def _aes_cbc_decrypt_hex(hex_text: str, key: str, iv: str) -> str:
    raw = binascii.unhexlify(hex_text)
    key_bytes = key.encode("ascii")
    iv_bytes = iv.encode("ascii")

    plain = b""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        dec = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).decryptor()
        plain = dec.update(raw) + dec.finalize()
    except ImportError:
        from Crypto.Cipher import AES  # type: ignore

        plain = AES.new(key_bytes, AES.MODE_CBC, iv_bytes).decrypt(raw)

    if plain:
        pad_len = plain[-1]
        if 1 <= pad_len <= 16 and plain.endswith(bytes([pad_len]) * pad_len):
            plain = plain[:-pad_len]
    return plain.decode("utf-8", "replace")


class HG5585FClient:
    """HTTP client for HG5585F CT (8080 port /login.cgi + AES /cgi-bin/ajax)."""

    def __init__(self, host: str, port: int = 8080, timeout: float = 10.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.base_url = f"http://{host}" if port == 80 else f"http://{host}:{port}"
        cj = http.cookiejar.CookieJar()
        # Bypass system proxy to avoid routing LAN requests through a proxy
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(cj),
        )
        self.opener.addheaders = [("User-Agent", "Mozilla/5.0")]

    def _get(self, path: str) -> str:
        with self.opener.open(self.base_url + path, timeout=self.timeout) as resp:
            return resp.read().decode("utf-8", "replace")

    def _post(self, path: str, body: str) -> tuple[int, str]:
        req = urllib.request.Request(
            self.base_url + path,
            data=body.encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=self.timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")

    def login(self, username: str, password: str) -> bool:
        body = urllib.parse.urlencode({"username": username, "psd": password})
        status, content = self._post("/login.cgi", body)
        return status == 200 and bool(re.search(r"main(_[A-Za-z0-9]+)?\.html", content))

    def get_mac(self) -> str:
        data = json.loads(self._get("/cgi-bin/ajax?ajaxmethod=web_get_brmad"))
        mac = str(data.get("brmad", "")).strip().upper()
        if len(mac) < 6:
            raise RuntimeError(f"未能读取有效 MAC，返回内容: {data}")
        return mac

    def get_session_id(self) -> str:
        data = json.loads(
            self._get("/cgi-bin/ajax?ajaxmethod=web_get_refresh_sessionid")
        )
        sid = str(data.get("sessionid", "")).strip()
        if not sid:
            raise RuntimeError(f"未能获取 sessionid，返回内容: {data}")
        return sid

    def set_telnet(self, enabled: bool, key: str, iv: str, sid: str) -> str:
        flag = "1" if enabled else "0"
        plain = f"telnet={flag}&action=telnet&sessionid={sid}&ajaxmethod=set_services"
        enc_hex = _aes_cbc_encrypt_hex(plain, key, iv)
        _, resp_text = self._post("/cgi-bin/ajax", enc_hex)
        resp_text = resp_text.strip()
        # Handle both plaintext JSON and hex-encoded AES ciphertext responses
        if re.fullmatch(r"[0-9A-Fa-f]+", resp_text) and len(resp_text) % 32 == 0:
            try:
                resp_text = _aes_cbc_decrypt_hex(resp_text, key, iv).strip()
            except Exception:
                pass
        return resp_text


def derive_aes_key_iv(mac_upper: str) -> tuple[str, str]:
    digest = hashlib.sha256(mac_upper.encode("ascii")).hexdigest()
    iv = digest[:16]
    key = digest[32:48]
    return key, iv


def is_port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_port(
    host: str, port: int, expect_open: bool, retries: int = 5, interval: float = 0.5
) -> bool:
    for _ in range(retries):
        if is_port_open(host, port) == expect_open:
            return True
        time.sleep(interval)
    return is_port_open(host, port) == expect_open


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="开启或关闭中国电信版烽火 HG5585F CT 光猫的 Telnet 服务（AES-128-CBC 接口）。"
    )
    parser.add_argument(
        "-H", "--host", default="192.168.1.1", help="光猫 IP 地址（默认: 192.168.1.1）"
    )
    parser.add_argument(
        "-P", "--port", type=int, default=8080, help="光猫原厂 Web 管理端口（默认: 8080）"
    )
    parser.add_argument(
        "-u", "--user", default="telecomadmin", help="Web 超级管理员账号（默认: telecomadmin）"
    )
    parser.add_argument(
        "-p",
        "--password",
        default=None,
        help="Web 超级管理员密码（不指定时将通过终端安全交互输入）",
    )
    parser.add_argument(
        "--disable",
        action="store_true",
        help="关闭 Telnet（提交 telnet=0）",
    )
    parser.add_argument(
        "--telnet-port",
        type=int,
        default=23,
        help="要检测的 Telnet 端口（默认: 23）",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP 请求超时时间（秒，默认: 10）",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    password = args.password
    if password is None:
        password = getpass.getpass(
            f"请输入 {args.user}@{args.host}:{args.port} 的 Web 超密: "
        )

    client = HG5585FClient(host=args.host, port=args.port, timeout=args.timeout)
    target_val = "0" if args.disable else "1"
    action_name = "关闭" if args.disable else "开启"

    try:
        print(f"[1/5] 正在登录 {client.base_url}/login.cgi (账号: {args.user}) ...")
        if not client.login(args.user, password):
            print(
                "[错误] 登录失败：账号密码不正确，或光猫管理地址/端口不是 8080。",
                file=sys.stderr,
            )
            return 2
        print("      登录成功")

        print("[2/5] 正在读取设备 MAC (web_get_brmad) ...")
        mac = client.get_mac()
        last6 = re.sub(r"[^0-9A-Fa-f]", "", mac)[-6:].upper()
        print(f"      MAC = {mac} (后6位: {last6})")

        print("[3/5] 正在派生 AES-128-CBC 密钥与 IV ...")
        key, iv = derive_aes_key_iv(mac)
        print("      派生完成")

        print("[4/5] 正在获取一次性 sessionid (web_get_refresh_sessionid) ...")
        sid = client.get_session_id()
        print("      获取成功")

        print(f"[5/5] 正在加密提交 set_services (telnet={target_val}) ...")
        resp_text = client.set_telnet(not args.disable, key, iv, sid)
        print(f"      响应: {resp_text}")

        if not re.search(rf'"telnet"\s*:\s*"{target_val}"', resp_text):
            print(
                f"[失败] 响应中未包含 \"telnet\":\"{target_val}\"，{action_name}操作可能未生效。",
                file=sys.stderr,
            )
            return 1
    except urllib.error.URLError as exc:
        print(f"[错误] 无法连接到光猫 ({client.base_url}): {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[错误] 执行失败: {exc}", file=sys.stderr)
        return 1

    if args.disable:
        if wait_for_port(args.host, args.telnet_port, expect_open=False, retries=5, interval=0.5):
            print(f"[成功] {args.host}:{args.telnet_port} 已关闭。")
            return 0
        print(f"[提示] 响应已返回 telnet=0，但 {args.host}:{args.telnet_port} 暂未立即断开。", file=sys.stderr)
        return 0

    if wait_for_port(args.host, args.telnet_port, expect_open=True, retries=6, interval=0.5):
        print(f"\n[成功] {args.host}:{args.telnet_port} 已开启！")
        print(f"       连接命令: telnet {args.host}")
        print("       登录账号: telnetadmin")
        print(f"       默认密码: FH-nE7jA%5m{last6}")
        print(f"       默认 su : Fh@{last6}")
        print("       提示: 以上为默认派生值；登录失败请使用设备实际密码，勿连续重试。")
        return 0

    print(
        f"[提示] 响应已返回 telnet=1，但 {args.host}:{args.telnet_port} 暂时探测不通，请稍等几秒再试。",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
