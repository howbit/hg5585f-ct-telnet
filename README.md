# HG5585F CT（中国电信）Telnet 开启/关闭工具

用于通过原厂 `8080` 端口的加密 `/cgi-bin/ajax` 接口，免拆机一键开启或关闭中国电信定制版烽火 **HG5585F CT** 光猫的 Telnet 服务。

提供两个等价实现：
- **`enable_telnet_win.ps1`**：Windows PowerShell 版（纯 .NET `Aes` + `SHA256`，**零第三方依赖、无需安装 Python**）
- **`enable_telnet.py`**：跨平台 Python 版（需 Python 3.10+ 及 `cryptography` 或 `pycryptodome`）

## 账号与密码说明

1. **Web 超级管理员（本工具必需）**
   - 原厂 Web 管理入口默认在 `8080` 端口（如 `http://192.168.1.1:8080/html/login.html`；部分设备 `80` 端口也提供同一套管理页面与接口，可通过 `-Port` / `-P` 参数指定）。
   - 账号通常为 `telecomadmin`；出厂默认密码常见为 `nE7jA%5m`，注册上线后可能已被运营商修改或随机下发，请以当前设备实际超密为准。
2. **Telnet 登录与提权密码（按设备 MAC 派生）**
   - **普通登录账号**：`telnetadmin`
   - **默认登录密码**：`FH-nE7jA%5m` + **设备 MAC 后 6 位大写**（实测固件 `24FHW45000`，例如 MAC 为 `AA:BB:CC:DD:EE:FF` 时为 `FH-nE7jA%5mDDEEFF`）。
   - **提权到 root（`su`）**：`Fh@` + **设备 MAC 后 6 位大写**（实测固件 `24FHW45000`，例如 `Fh@DDEEFF`），提权后 `id` 应为 `uid=0(root)`。
   - **说明**：工具会自动从 `web_get_brmad` 读取 MAC 并输出上述默认派生密码；若曾手动修改过 Telnet 密码，或其它省份/批次固件存在差异，请以设备当前实际密码为准。登录失败时**请勿连续反复尝试**（避免触发锁定）。

## 快速使用

### 方式一：Windows PowerShell（免 Python，推荐 Windows 用户）

默认连接 `http://192.168.1.1:8080`，账号 `telecomadmin`，并在终端安全隐藏输入超密：

```powershell
powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1
```

指定自定义地址、端口或超密：

```powershell
powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1 -RouterIP 192.168.1.1 -Port 8080 -WebUser telecomadmin -WebPass "YOUR_SUPER_PASSWORD"
```

关闭 Telnet：

```powershell
powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1 -Disable
```

### 方式二：跨平台 Python（Linux / macOS / Windows）

安装依赖（二选一）：

```bash
pip install cryptography
# 或 pip install pycryptodome
```

开启 Telnet（交互输入超密）：

```bash
python enable_telnet.py --host 192.168.1.1 --port 8080
```

关闭 Telnet：

```bash
python enable_telnet.py --host 192.168.1.1 --port 8080 --disable
```

#### Python 参数说明

| 参数 | 简写 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--host` | `-H` | `192.168.1.1` | 光猫 IP 地址 |
| `--port` | `-P` | `8080` | 原厂 Web 管理端口 |
| `--user` | `-u` | `telecomadmin` | Web 超级管理员账号 |
| `--password` | `-p` | 交互式输入 | Web 超级管理员密码 |
| `--disable` | 无 | `False` | 关闭 Telnet（提交 `telnet=0`） |
| `--telnet-port` | 无 | `23` | 要检测的 Telnet 端口 |
| `--timeout` | 无 | `10.0` | HTTP 请求超时时间（秒） |

## 连接与提权

```bash
telnet 192.168.1.1
# 账号: telnetadmin
# 默认密码: FH-nE7jA%5m<MAC后6位大写>（若曾修改过密码请使用修改后的值）
su
# 默认密码: Fh@<MAC后6位大写>
id
```

## 工作原理

> **关键前提**：必须先通过 Web 管理端口（默认 `8080`）完成超管登录，否则后续所有 `POST /cgi-bin/ajax` 均会返回 `404`。

1. **Web 超管登录**：必须使用 **`POST /login.cgi`**（`GET` 会返回 `403`），表单提交 `username=telecomadmin&psd=<Web超密>`（会话按客户端 IP 绑定，响应成功会包含 `main*.html`）。
2. **读取设备 MAC**：请求 `GET /cgi-bin/ajax?ajaxmethod=web_get_brmad`，读取返回 JSON 中的 `brmad` 字段并转大写。（注：该接口未登录即可返回 `200` + JSON，MAC 可由接口或机身贴纸直接获得，因此基于 MAC 派生的密码保密性有限。）
3. **派生 AES-128-CBC 密钥与 IV**：对大写 MAC 计算 `SHA-256` 十六进制小写摘要 `h`：
   - `IV` = `h[0:16]`（16 字节 ASCII）
   - `Key` = `h[32:48]`（16 字节 ASCII）
4. **获取一次性 `sessionid`**：请求 `GET /cgi-bin/ajax?ajaxmethod=web_get_refresh_sessionid`。
5. **加密提交**：
   - 明文：`telnet=1&action=telnet&sessionid=<sid>&ajaxmethod=set_services`（关闭时为 `telnet=0`）
   - 使用 **AES-128-CBC + PKCS7 填充**加密，将密文转为**小写十六进制字符串**直接作为请求体 `POST` 到 `/cgi-bin/ajax`。
   - 响应可能为明文 JSON 或 AES 十六进制密文（脚本均已兼容解密）；出现 `"telnet":"1"` 即代表已生效。

### 常见问题排障

- **`POST /cgi-bin/ajax` 返回 `404`**：未先完成 Web 超管登录，或登录会话失效/不在同一客户端 IP。
- **`/login.cgi` 登录失败**：检查目标端口（`8080` 或 `80`）是否正确、超密是否已被运营商修改（注意部分密码首位可能含 `*` 等特殊字符，命令行传参请用引号包裹）。
- **本机开了代理导致访问异常**：两个脚本均已内置绕过系统代理设置；如仍有问题，请确认路由直达光猫 LAN 口。

## 注意事项与免责声明

- **仅限 LAN 内使用**：Telnet 为明文协议，切勿映射到公网。
- **重启行为**：
  - 光猫重启后 `23` 端口是否保持未作统一保证，如重启后不通可重新运行脚本。
  - 部分版本 `telnetd` 由 `init` 常驻、开机即监听 `23` 端口，因此即使手动关闭，重启后仍可能再次打开；使用完毕后请复查端口状态。
- **已实测版本与兼容性**：
  - 实测型号：中国电信烽火 `HG5585F CT`（固件 `24FHW45000`）
  - 上述 Telnet 密码规则与 `su` 提权路径仅在同固件验证，其它省份/批次固件差异较大，请勿直接套用。
  - 仅适用于采用 `/login.cgi` + AES-128-CBC 加密 `/cgi-bin/ajax` 的电信版固件；采用明文 `/cgi-bin/ajax`（`do_login` + `TelnetUrl`）的移动版光猫（如 `HG6145D2`）请使用对应的移动版工具。
- **合规声明**：本项目仅供学习研究及个人合法维护自有网络设备使用，请勿用于任何未经授权的设备访问。

## License

[MIT](LICENSE)
