#requires -version 5.1
<#
  HG5585F CT（烽火 / 中国电信）Telnet 开启/关闭脚本 —— Windows PowerShell 版
  纯 .NET HTTP + AES-128-CBC 实现，无需安装 Python 或任何第三方依赖。

  原理:
    1. GET /cgi-bin/ajax?ajaxmethod=get_login_user 检查当前客户端 IP 是否已有超管会话 (login_user == "2")
       - 若未登录：传入 -WebPass 时先兼容尝试旧版 POST /login.cgi；若不适用（如新版 DO_WEB_LOGIN 固件）
         或未传密码，则自动拉起系统浏览器打开 /html/login.html，人工完成一次超密登录即可（会话按 IP 绑定，不依赖 Cookie）
    2. GET /cgi-bin/ajax?ajaxmethod=web_get_brmad 读取设备 MAC（大写）
    3. 派生 AES-128-CBC 参数:
         sha256(MAC大写) 十六进制串中，iv = 前 16 位，key = 第 32~48 位
    4. GET /cgi-bin/ajax?ajaxmethod=web_get_refresh_sessionid 获取一次性 sessionid
    5. 将 set_services 请求用 AES-128-CBC + PKCS7 加密并转为小写 hex，POST 到 /cgi-bin/ajax

  用法:
    开启 Telnet（自动检测会话，未登录时弹出浏览器登录）:
      powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1
    指定地址/端口:
      powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1 -RouterIP 192.168.1.1 -Port 8080
    关闭 Telnet:
      powershell -ExecutionPolicy Bypass -File .\enable_telnet_win.ps1 -Disable
#>
param(
    [string]$RouterIP = "192.168.1.1",
    [int]$Port = 8080,
    [string]$WebUser = "telecomadmin",
    [string]$WebPass = "",
    [switch]$Disable,
    [switch]$NoBrowser,
    [int]$TelnetPort = 23
)

$ErrorActionPreference = "Stop"
# 避免系统代理 / Expect: 100-continue 影响访问光猫
try { [System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy } catch { }
try { [System.Net.ServicePointManager]::Expect100Continue = $false } catch { }
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

$BaseUrl = if ($Port -eq 80) { "http://${RouterIP}" } else { "http://${RouterIP}:${Port}" }
$UA = "Mozilla/5.0"
$TargetVal = if ($Disable) { "0" } else { "1" }
$ActionLabel = if ($Disable) { "关闭" } else { "开启" }

function Write-Step([string]$Text) { Write-Host $Text -ForegroundColor Cyan }
function Write-Ok([string]$Text)   { Write-Host $Text -ForegroundColor Green }
function Write-Err([string]$Text)  { Write-Host $Text -ForegroundColor Red }

function Get-LoginUserRole {
    param([string]$Url)
    try {
        $resp = Invoke-RestMethod -Uri "$Url/cgi-bin/ajax?ajaxmethod=get_login_user" `
            -Method Get -UseBasicParsing -UserAgent $UA -TimeoutSec 8
        return ([string]$resp.login_user).Trim()
    }
    catch {
        return ""
    }
}

function Get-AesHex {
    param([string]$PlainText, [string]$Key, [string]$IV)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key     = [Text.Encoding]::ASCII.GetBytes($Key)
        $aes.IV      = [Text.Encoding]::ASCII.GetBytes($IV)
        $encryptor   = $aes.CreateEncryptor()
        $data   = [Text.Encoding]::UTF8.GetBytes($PlainText)
        $cipher = $encryptor.TransformFinalBlock($data, 0, $data.Length)
        $encryptor.Dispose()
        return ([BitConverter]::ToString($cipher) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $aes.Dispose()
    }
}

function ConvertFrom-AesHex {
    param([string]$Hex, [string]$Key, [string]$IV)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key     = [Text.Encoding]::ASCII.GetBytes($Key)
        $aes.IV      = [Text.Encoding]::ASCII.GetBytes($IV)

        $bytes = New-Object byte[] ($Hex.Length / 2)
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
        }

        $decryptor = $aes.CreateDecryptor()
        $plain = $decryptor.TransformFinalBlock($bytes, 0, $bytes.Length)
        $decryptor.Dispose()
        return [Text.Encoding]::UTF8.GetString($plain)
    }
    finally {
        $aes.Dispose()
    }
}

function Test-TcpPort {
    param([string]$Target, [int]$TcpPort, [int]$TimeoutMs = 1500)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($Target, $TcpPort, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($ar)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

Write-Host ""
Write-Host "=== HG5585F CT ${ActionLabel} Telnet (Windows PowerShell 版) ===" -ForegroundColor White
Write-Host "光猫地址: $BaseUrl"
Write-Host ""

try {
    # ---------- [1/5] 检查或建立超管会话 ----------
    Write-Step "[1/5] 检查 Web 超管登录状态 (get_login_user) ..."
    $role = Get-LoginUserRole -Url $BaseUrl

    if ($role -eq "2") {
        Write-Host "      当前客户端 IP 已有超管会话 (login_user=2)，跳过登录。" -ForegroundColor Green
    }
    else {
        # 若显式传入了 -WebPass，先尝试兼容旧版 /login.cgi
        if (-not [string]::IsNullOrEmpty($WebPass)) {
            Write-Host "      尝试旧版 /login.cgi 登录 ($WebUser) ..." -ForegroundColor DarkGray
            try {
                $loginBody = @{ username = $WebUser; psd = $WebPass }
                $null = Invoke-WebRequest -Uri "$BaseUrl/login.cgi" -Method Post -Body $loginBody `
                    -UseBasicParsing -UserAgent $UA -TimeoutSec 10
                $role = Get-LoginUserRole -Url $BaseUrl
            }
            catch {
                $role = ""
            }
        }

        if ($role -ne "2") {
            $loginUrl = "$BaseUrl/html/login.html"
            Write-Host ""
            Write-Host "      当前未处于超管登录状态 (login_user=$role)。" -ForegroundColor Yellow
            Write-Host "      请用浏览器打开 $loginUrl 并使用超管账号 ($WebUser) 登录。" -ForegroundColor Yellow
            if (-not $NoBrowser) {
                try { Start-Process $loginUrl } catch { }
            }
            $null = Read-Host "      在浏览器登录成功后，回到此窗口按回车继续"
            $role = Get-LoginUserRole -Url $BaseUrl
            if ($role -ne "2") {
                Write-Err "[1/5] 仍未检测到超管会话 (login_user=$role)。请确认已在同主机浏览器完成超管登录。"
                exit 2
            }
        }
        Write-Host "      超管会话已就绪 (login_user=2)" -ForegroundColor Green
    }

    # ---------- [2/5] 读取 MAC ----------
    Write-Step "[2/5] 读取设备 MAC (web_get_brmad) ..."
    $macResp = Invoke-RestMethod -Uri "$BaseUrl/cgi-bin/ajax?ajaxmethod=web_get_brmad" `
        -Method Get -UseBasicParsing -UserAgent $UA -TimeoutSec 10
    $mac = ([string]$macResp.brmad).Trim().ToUpperInvariant()
    if ($mac.Length -lt 6) {
        Write-Err "[2/5] 读取 MAC 失败。"
        exit 3
    }
    $cleanMac = ($mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $last6 = $cleanMac.Substring($cleanMac.Length - 6)
    Write-Host "      MAC = $mac  (后6位: $last6)" -ForegroundColor Green

    # ---------- [3/5] 派生密钥 ----------
    Write-Step "[3/5] 派生 AES-128-CBC 密钥与 IV ..."
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($mac))
    }
    finally {
        $sha.Dispose()
    }
    $hashHex = ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    $iv  = $hashHex.Substring(0, 16)
    $key = $hashHex.Substring(32, 16)
    Write-Host "      派生完成" -ForegroundColor Green

    # ---------- [4/5] 取 sessionid ----------
    Write-Step "[4/5] 获取一次性 sessionid (web_get_refresh_sessionid) ..."
    $sidResp = Invoke-RestMethod -Uri "$BaseUrl/cgi-bin/ajax?ajaxmethod=web_get_refresh_sessionid" `
        -Method Get -UseBasicParsing -UserAgent $UA -TimeoutSec 10
    $sid = ([string]$sidResp.sessionid).Trim()
    if (-not $sid) {
        Write-Err "[4/5] 取 sessionid 失败。"
        exit 4
    }
    Write-Host "      获取成功" -ForegroundColor Green

    # ---------- [5/5] 加密并提交 ----------
    Write-Step "[5/5] 加密提交 set_services (telnet=$TargetVal) ..."
    $plainReq = "telnet=$TargetVal&action=telnet&sessionid=$sid&ajaxmethod=set_services"
    $encHex   = Get-AesHex -PlainText $plainReq -Key $key -IV $iv

    $resp = Invoke-WebRequest -Uri "$BaseUrl/cgi-bin/ajax" -Method Post -Body $encHex `
        -ContentType "application/x-www-form-urlencoded" `
        -UseBasicParsing -UserAgent $UA -TimeoutSec 10
    $respText = ([string]$resp.Content).Trim()

    # 兼容两种返回：明文 JSON 或十六进制密文
    if (($respText -match '^[0-9A-Fa-f]+$') -and (($respText.Length % 32) -eq 0)) {
        try { $respText = (ConvertFrom-AesHex -Hex $respText -Key $key -IV $iv).Trim() } catch { }
    }
    Write-Host "      响应: $respText"

    if ($respText -notmatch ('"telnet"\s*:\s*"' + $TargetVal + '"')) {
        Write-Err "[FAIL] 响应中没有 `"telnet`":`"$TargetVal`"，${ActionLabel}可能未生效。"
        exit 1
    }

    # ---------- 结果 ----------
    Write-Host ""
    if ($Disable) {
        Write-Ok "[OK] 已提交关闭 Telnet"
        Start-Sleep -Milliseconds 800
        if (-not (Test-TcpPort -Target $RouterIP -TcpPort $TelnetPort)) {
            Write-Ok "  端口 $TelnetPort 已关闭。"
        }
        else {
            Write-Host "  提示: 端口 $TelnetPort 暂未立即断开，请稍后再探测。" -ForegroundColor Yellow
        }
        Write-Host ""
        exit 0
    }

    Write-Ok "[OK] Telnet 已开启"
    Write-Host ""
    Write-Host "  连接命令: telnet $RouterIP"
    Write-Host "  登录账号: telnetadmin"
    Write-Host "  默认密码: FH-nE7jA%5m$last6"
    Write-Host "  默认 su : Fh@$last6"
    Write-Host "  提示: 以上为默认派生值；登录失败请使用设备实际密码，勿连续重试。" -ForegroundColor Yellow
    Write-Host ""

    if (Test-TcpPort -Target $RouterIP -TcpPort $TelnetPort) {
        Write-Ok "  端口 $TelnetPort 已开放，现在就可以连接。"
    }
    else {
        Write-Host "  提示: 端口 $TelnetPort 暂时探测不通，请等几秒再试。" -ForegroundColor Yellow
    }
    Write-Host ""
    exit 0
}
catch {
    Write-Err ""
    Write-Err "出错了: $($_.Exception.Message)"
    Write-Host "请检查: 1) 电脑能打开 $BaseUrl  2) 是否已完成超管登录" -ForegroundColor Yellow
    Write-Host ""
    exit 9
}
