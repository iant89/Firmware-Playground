/*
  Firmware Playground built-in YARA rules (spec section 22).

  Each rule's meta gives the finding it becomes (spec section 42):
    severity    INFORMATION | NOTICE | WARNING | CRITICAL
    title       Finding title
    description One sentence for the findings list
  Custom rules without these fields become NOTICE findings titled with the rule name.
*/

rule FP_Private_Key
{
    meta:
        severity = "CRITICAL"
        title = "Embedded private key"
        description = "PEM private key material. Every device with this firmware shares the key."
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $ec = "-----BEGIN EC PRIVATE KEY-----"
        $dsa = "-----BEGIN DSA PRIVATE KEY-----"
        $pkcs8 = "-----BEGIN PRIVATE KEY-----"
        $enc = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
        $ssh = "-----BEGIN OPENSSH PRIVATE KEY-----"
    condition:
        any of them
}

rule FP_SSH_Authorized_Key
{
    meta:
        severity = "NOTICE"
        title = "SSH public key"
        description = "An SSH public key, often a vendor key in authorized_keys that grants remote access."
    strings:
        $rsa = /ssh-rsa AAAA[0-9A-Za-z+\/]{60,}/
        $ed = /ssh-ed25519 AAAA[0-9A-Za-z+\/]{40,}/
        $ecdsa = /ecdsa-sha2-nistp(256|384|521) AAAA[0-9A-Za-z+\/]{60,}/
    condition:
        any of them
}

rule FP_Unix_Password_Hash
{
    meta:
        severity = "WARNING"
        title = "Possible hardcoded credential"
        description = "A crypt(3) password hash (MD5, SHA-256, SHA-512 or bcrypt)."
    strings:
        $h = /:\$(1|5|6|2[aby])\$[.\/A-Za-z0-9]{1,16}\$[.\/A-Za-z0-9]{20,86}:/
    condition:
        $h
}

rule FP_Credential_Assignment
{
    meta:
        severity = "WARNING"
        title = "Possible hardcoded credential"
        description = "A password or secret assigned a fixed value."
    strings:
        $a = /(admin_?pass(word|wd)?|root_?pass(word|wd)?|http_?passwd|login_?password|default_?password|super_?password)\s*[=:]\s*["']?[^\s"'<>;&]{4,64}/ nocase
    condition:
        $a
}

rule FP_Telnet_Service
{
    meta:
        severity = "WARNING"
        title = "Telnet service"
        description = "A Telnet daemon is started; Telnet sends credentials in clear text."
    strings:
        $a = /\bu?telnetd\b/
    condition:
        // Scripts and configuration only: the BusyBox binary names every applet it has.
        uint32(0) != 0x464c457f and $a
}

rule FP_Telnet_Shell_Without_Login
{
    meta:
        severity = "CRITICAL"
        title = "Suspicious shell command"
        description = "Telnet is started with a shell as its login program, so it asks for no password."
    strings:
        $a = /telnetd[^\n\x00]{0,40}-l ?\/bin\/(sh|ash|bash)/
    condition:
        $a
}

rule FP_Bind_Shell
{
    meta:
        severity = "CRITICAL"
        title = "Suspicious shell command"
        description = "A network listener that runs a shell for every connection."
    strings:
        $nc = /\b(nc|netcat|busybox nc)\b[^\n\x00]{0,60}-l[^\n\x00]{0,60}-e ?\/bin\/(sh|ash|bash)/
        $nc2 = /\b(nc|netcat|busybox nc)\b[^\n\x00]{0,60}-e ?\/bin\/(sh|ash|bash)[^\n\x00]{0,60}-l/
        $socat = /socat[^\n\x00]{0,80}(TCP|tcp)-LISTEN[^\n\x00]{0,80}EXEC:\/bin\/(sh|ash|bash)/
    condition:
        any of them
}

rule FP_Serial_Console_Shell
{
    meta:
        severity = "NOTICE"
        title = "Debug interface"
        description = "A shell or login on a serial console, usually reachable through the UART header."
    strings:
        $a = /tty(S|AMA|MSM|HS|O)?[0-9]?::(respawn|askfirst):-?\/bin\/(sh|ash|bash|login)/
        $b = /console::(respawn|askfirst):-?\/bin\/(sh|ash|bash)/
        $c = /console=tty(S|AMA|MSM|HS|O|mxc)[0-9],[0-9]{4,6}/
    condition:
        any of them
}

rule FP_Debug_Tools
{
    meta:
        severity = "NOTICE"
        title = "Debug interface"
        description = "Remote debugging or a hidden debug command is present."
    strings:
        $gdb = "gdbserver" fullword
        $tel_en = /telnet_?enable(d)?/ nocase
        $dbg = /(debug_?shell|hidden_?shell|backdoor)/ nocase
        $goform = /\/goform\/(telnet|shell|debug|cmd|exec|system)\w*/ nocase
    condition:
        any of them
}

rule FP_Weak_TLS_Or_Ciphers
{
    meta:
        severity = "NOTICE"
        title = "Weak cryptographic configuration"
        description = "Old protocol versions or weak ciphers are named, such as SSLv2/SSLv3, RC4, DES or export ciphers."
    strings:
        $sslv2 = "SSLv2_method"
        $sslv3 = "SSLv3_method"
        $exp = /EXP-(RC4|DES|RC2)-[A-Z0-9-]+/
        $des = /DES-CBC-(MD5|SHA)\b/
        $rc4 = /\bRC4-(MD5|SHA)\b/
        $nulls = /NULL-(MD5|SHA)\b/
    condition:
        any of them
}

rule FP_Cloud_Credentials
{
    meta:
        severity = "WARNING"
        title = "Possible API key or token"
        description = "Looks like a cloud or service credential (AWS key ID, Google API key, Slack token, GitHub token)."
    strings:
        $aws = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/
        $gcp = /\bAIza[0-9A-Za-z_\-]{35}\b/
        $slack = /\bxox[abpr]-[0-9A-Za-z\-]{10,48}\b/
        $gh = /\bgh[pousr]_[0-9A-Za-z]{36}\b/
    condition:
        any of them
}

rule FP_Remote_Management
{
    meta:
        severity = "INFORMATION"
        title = "Remote management (TR-069)"
        description = "A CWMP/TR-069 client, which lets the provider configure the device remotely."
    strings:
        $a = "cwmp:Inform" nocase
        $b = "urn:dslforum-org:cwmp-1-" nocase
        $c = "InternetGatewayDevice.ManagementServer.URL"
    condition:
        any of them
}

rule FP_Embedded_Certificate
{
    meta:
        severity = "INFORMATION"
        title = "Certificate"
        description = "A PEM certificate."
    strings:
        $a = "-----BEGIN CERTIFICATE-----"
    condition:
        $a
}

rule FP_UPX_Packed
{
    meta:
        severity = "NOTICE"
        title = "Packed executable"
        description = "The executable is compressed with UPX, which hides its code from static analysis."
    strings:
        $magic = "UPX!"
        $id = "$Id: UPX"
    condition:
        uint32(0) == 0x464c457f and any of them
}
