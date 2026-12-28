/*
 * Sample detection rules for sentinel-memory-parser, loaded with --yara-rules
 * (requires a build with --features yara, which uses the pure-Rust yara-x engine).
 *
 * This is a small, illustrative set. For real coverage point --yara-rules at a
 * full corpus such as the YARA-Rules project (github.com/Yara-Rules/rules) or the
 * Volatility community rules — any directory of .yar files concatenated together.
 */

rule SUSP_UPX_Packer
{
    meta:
        description = "UPX-packed code present in memory"
    strings:
        $a = "UPX!"
        $b = "UPX0"
        $c = "UPX1"
    condition:
        2 of them
}

rule SUSP_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download/exec cradle"
    strings:
        $a = "DownloadString" nocase
        $b = "Net.WebClient" nocase
        $c = "FromBase64String" nocase
        $d = "IEX" nocase
    condition:
        2 of them
}

rule HACKTOOL_Mimikatz_Strings
{
    meta:
        description = "Mimikatz credential-dumping tool"
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "privilege::debug" nocase
        $c = "gentilkiwi"
    condition:
        any of them
}

rule MALW_Generic_Reverse_Shell
{
    meta:
        description = "Common reverse-shell command strings"
    strings:
        $a = "/bin/sh -i"
        $b = "cmd.exe /c"
        $c = "bash -i >& /dev/tcp/"
    condition:
        any of them
}
