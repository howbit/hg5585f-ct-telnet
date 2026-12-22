# HG5585F CT（中国电信）Telnet 开启/关闭工具

用于通过原厂 `8080` 端口的加密 `/cgi-bin/ajax` 接口，免拆机一键开启或关闭中国电信定制版烽火 **HG5585F CT** 光猫的 Telnet 服务。

提供两个等价实现：
- **`enable_telnet_win.ps1`**：Windows PowerShell 版（纯 .NET `Aes` + `SHA256`，**零第三方依赖、无需安装 Python**）
- **`enable_telnet.py`**：跨平台 Python 版（需 Python 3.10+ 及 `cryptography` 或 `pycryptodome`）

## 账号与密码说明

1. **Web 超级管理员（本工具必需）**
   - 原厂 Web 管理入口默认在 `8080` 端口（如 `http://192.168.1.1:8080/html/login.html`；部分设备 `80` 端口也提供同一套管理页面与接口，可通过 `-Port` / `-P` 参数指定）。
   - 账号通常为 `telecomadmin`；出厂默认密码常见为 `nE7jA%5m`，注册上线或手动修改后请以当前设备实际超密为准。
2. **Telnet 登录与提权密码（按设备 MAC 派生）**
   - **普通登录账号**：`telnetadmin`
   - **默认登录密码**：`FH-nE7jA%5m` + **设备 MAC 后 6 位大写**（实测固件 `24FHW45000`，例如 MAC 为 `AA:BB:CC:DD:EE:FF` 时为 `FH-nE7jA%5mDDEEFF`）。
   - **提权到 root（`su`）**：`Fh@` + **设备 MAC 后 6 位大写**（实测固件 `24FHW45000`，例如 `Fh@DDEEFF`），提权后 `id` 应为 `uid=0(root)`。
   - **说明**：工具会自动从 `web_get_brmad` 读取 MAC 并输出上述默认派生密码；若曾手动修改过 Telnet 密码，或其它省份/批次固件存在差异，请以设备当前实际密码为准。登录失败时**请勿连续反复尝试**（避免触发锁定）。

## 快速使用

> **登录说明**：新版固件的登录页已升级为加密签名接口（`/fh_api/sign/DO_WEB_LOGIN`，密钥由 `/plugins/polyfill` 混淆 JS 动态生成），旧版 `POST /login.cgi` 会直接返回「用户名或密码错误」。由于光猫登录后的会话**按客户端 IP 绑定、不依赖 Cookie**，本工具默认采用通用方案：**先检测 `get_login_user`，若未登录则自动拉起浏览器完成一次超管登录，回到终端按回车后继续自动完成 AES 加密提交**。

### 方式一：Windows PowerShell（免 Python，推荐 Windows 用户）

开启 Telnet（若本机尚未登录超管，会自动打开浏览器登录页，登录后回车继续）：

```powershell
powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1
```

指定自定义地址或端口：

```powershell
powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1 -RouterIP 192.168.1.1 -Port 8080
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

开启 Telnet：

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
| `--user` | `-u` | `telecomadmin` | Web 超级管理员账号提示 |
| `--password` | `-p` | 无 | 可选，仅用于兼容仍开放旧版 `/login.cgi` 的固件；新版留空即可 |
| `--disable` | 无 | `False` | 关闭 Telnet（提交 `telnet=0`） |
| `--no-browser` | 无 | `False` | 未登录时不自动打开浏览器，仅打印登录地址 |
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

> **关键前提**：必须先在本机 IP 上建立 Web 超管会话（`login_user == "2"`），否则后续 `POST /cgi-bin/ajax` 均会返回 `404`。

1. **检查 / 建立 Web 超管会话**：
   - 请求 `GET /cgi-bin/ajax?ajaxmethod=get_login_user`，若 `login_user == "2"` 则直接跳过登录。
   - **新版固件**：真实登录流程为 `GET /fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid`（获取 32 位 `sessionid`）+ `POST /fh_api/sign/DO_WEB_LOGIN?_<rand>`（密钥与 IV 由 `/plugins/polyfill` 混淆 JS 动态生成）；由于登录会话按客户端 IP 绑定且不依赖 Cookie，工具直接拉起浏览器由操作者登录一次，再复查 `login_user == "2"` 即可。
   - **旧版固件**：若显式传入了密码参数，工具会先兼容尝试 `POST /login.cgi`（`GET` 返回 `403`）。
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

- **`POST /cgi-bin/ajax` 返回 `404`**：未先在本机 IP 完成 Web 超管登录，或登录会话已超时失效。
- **在浏览器登录后按回车仍提示 `login_user != "2"`**：请确认浏览器与运行脚本的是同一台主机（同客户端 IP），且登录的是超级管理员账号（普通用户为 `login_user="1"`）。
- **本机开了代理导致访问异常**：两个脚本均已内置绕过系统代理设置；浏览器端如开启了全局代理，请将光猫网段加入直连白名单。

## 注意事项与免责声明

- **仅限 LAN 内使用**：Telnet 为明文协议，切勿映射到公网。
- **重启行为**：
  - 光猫重启后 `23` 端口是否保持未作统一保证，如重启后不通可重新运行脚本。
  - 部分版本 `telnetd` 由 `init` 常驻、开机即监听 `23` 端口，因此即使手动关闭，重启后仍可能再次打开；使用完毕后请复查端口状态。
- **已实测版本与兼容性**：
  - 实测型号：中国电信烽火 `HG5585F CT`（固件 `24FHW45000`）
  - 上述 Telnet 密码规则与 `su` 提权路径仅在同固件验证，其它省份/批次固件差异较大，请勿直接套用。
  - 仅适用于采用 AES-128-CBC 加密 `/cgi-bin/ajax` 的电信版固件；采用明文接口或其它认证机制的型号均不适用。
- **合规声明**：本项目仅供学习研究及个人合法维护自有网络设备使用，请勿用于任何未经授权的设备访问。

## License

[MIT](LICENSE)
