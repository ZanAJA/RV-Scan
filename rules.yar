/*
 * YARA rules for rust-virus-scanner
 *
 * These are illustrative — real rule sets live in places like
 * https://github.com/Yara-Rules/rules. Add your own here.
 */

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file"
        severity    = "test"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded
{
    meta:
        description = "PowerShell with encoded command (often used to obfuscate payloads)"
        severity    = "medium"

    strings:
        $ps   = "powershell"      nocase
        $enc1 = "-encodedcommand" nocase
        $enc2 = "-enc "           nocase
        $enc3 = "FromBase64String" nocase

    condition:
        $ps and any of ($enc1, $enc2, $enc3)
}

rule Suspicious_JS_Eval_Base64
{
    meta:
        description = "JavaScript that decodes and evals base64 — common obfuscation pattern"
        severity    = "medium"

    strings:
        $eval = "eval("
        $atob = "atob("

    condition:
        $eval and $atob
}

rule Suspicious_Reverse_Shell_Hint
{
    meta:
        description = "Strings that commonly appear in reverse-shell payloads"
        severity    = "high"

    strings:
        $a = "/bin/sh -i"
        $b = "/bin/bash -i"
        $c = "nc -e /bin/"
        $d = "socket.SOCK_STREAM"
        $e = "subprocess.call"

    condition:
        2 of them
}
