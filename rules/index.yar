// Tags drive severity in the worker: "malicious" blocks, anything else quarantines.

rule EICAR_Test_File : malicious
{
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar at 0
}

rule Telegram_Session_Stealer : malicious
{
  meta:
    description = "Steals Telegram Desktop tdata / session files"
  strings:
    $tdata = "tdata" ascii wide nocase
    $key = "key_datas" ascii wide
    $map = "D877F783D5D3EF8C" ascii wide
    $upload1 = "api.telegram.org/bot" ascii wide
    $upload2 = "sendDocument" ascii wide
  condition:
    $tdata and ($key or $map) and any of ($upload*)
}

rule Browser_Credential_Stealer : malicious
{
  strings:
    $l1 = "Login Data" ascii wide
    $l2 = "Local State" ascii wide
    $l3 = "encrypted_key" ascii wide
    $c1 = "Cookies" ascii wide
    $w1 = "wallet.dat" ascii wide nocase
    $x1 = "api.telegram.org/bot" ascii wide
    $x2 = "discord.com/api/webhooks" ascii wide
  condition:
    uint16(0) == 0x5A4D and 3 of ($l*, $c1, $w1) and any of ($x*)
}

rule Android_SMS_Interceptor : malicious
{
  meta:
    description = "APK that reads incoming SMS (bank OTP theft) and exfiltrates to Telegram"
  strings:
    $p1 = "android.permission.RECEIVE_SMS" ascii wide
    $p2 = "android.permission.READ_SMS" ascii wide
    $x1 = "api.telegram.org/bot" ascii wide
    $x2 = "sendMessage?chat_id=" ascii wide
  condition:
    any of ($p*) and any of ($x*)
}

rule PowerShell_Download_Cradle : suspicious
{
  strings:
    $a = "IEX" ascii wide nocase
    $b = "Invoke-Expression" ascii wide nocase
    $c = "DownloadString" ascii wide nocase
    $d = "FromBase64String" ascii wide nocase
    $e = "-EncodedCommand" ascii wide nocase
    $f = "-enc " ascii wide nocase
  condition:
    filesize < 5MB and 2 of them
}

rule Script_Dropper : suspicious
{
  strings:
    $s1 = "WScript.Shell" ascii wide nocase
    $s2 = "ActiveXObject" ascii wide nocase
    $s3 = "ADODB.Stream" ascii wide nocase
    $s4 = "MSXML2.XMLHTTP" ascii wide nocase
    $s5 = "certutil -urlcache" ascii wide nocase
    $s6 = "mshta http" ascii wide nocase
  condition:
    filesize < 5MB and 2 of them
}

rule Office_AutoExec_Macro : suspicious
{
  strings:
    $a1 = "AutoOpen" ascii wide nocase
    $a2 = "Document_Open" ascii wide nocase
    $a3 = "Workbook_Open" ascii wide nocase
    $x1 = "Shell" ascii wide
    $x2 = "CreateObject" ascii wide
    $x3 = "URLDownloadToFile" ascii wide
  condition:
    any of ($a*) and any of ($x*)
}

rule UPX_Packed_Executable : suspicious
{
  strings:
    $upx0 = "UPX0" ascii
    $upx1 = "UPX1" ascii
  condition:
    uint16(0) == 0x5A4D and all of them
}
