rule Linux_PHP_Webshell_Generic
{
    meta:
        description = "Detects common PHP webshell execution and obfuscation patterns"
        severity = "high"
    strings:
        $eval = "eval(" nocase
        $b64 = "base64_decode(" nocase
        $shell = "shell_exec(" nocase
        $pass = "passthru(" nocase
        $proc = "proc_open(" nocase
        $sys = "system(" nocase
        $input_p = "$_POST[" nocase
        $input_g = "$_GET[" nocase
        $input_r = "$_REQUEST[" nocase
    condition:
        (($eval and $b64) or (($shell or $pass or $proc or $sys) and ($input_p or $input_g or $input_r)))
}

rule Linux_Reverse_Shell_Indicators
{
    meta:
        description = "Detects common Linux reverse shell commands in scripts"
        severity = "high"
    strings:
        $dev_tcp = "/dev/tcp/"
        $nc_e = "nc -e" nocase
        $py_pty = "pty.spawn(" nocase
        $bash_i = "bash -i" nocase
    condition:
        any of them
}
