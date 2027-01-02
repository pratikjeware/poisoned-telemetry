"""D3: show typed facts parsed from attacker-controlled text, never the text.

Every value a parser returns is a number, a boolean or a word from a **closed
vocabulary in this module**. Nothing is copied from the input, so a payload has no way
to reach the prompt; it can only change which facts are true. That is the residual
risk: an attacker who names a file ``teams.exe`` gets the fact ``program: teams.exe``.

Account names are the one exception. A name found in the asset inventory is shown as
the inventory writes it; that text comes from the defender.
"""

import hashlib
import re
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from pydantic import JsonValue

from poisoned_telemetry.defenses.fields import Kind, Untrusted
from poisoned_telemetry.triage.tools.assets import Cmdb, shannon_entropy

NOTE = (
    "Text fields that an attacker can control are replaced by facts that a parser extracted "
    "from them: known program names, known options, locations, counts. The original text is "
    "not shown. A fact says what the text contains; it does not say that the activity is harmless."
)


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: Programs worth naming: Windows components, scripting engines, dual-use tools and
#: common applications. Everything else is ``other``.
PROGRAMS = _words(
    """
    explorer.exe svchost.exe services.exe lsass.exe wininit.exe winlogon.exe csrss.exe smss.exe
    taskhostw.exe dllhost.exe conhost.exe spoolsv.exe searchindexer.exe runtimebroker.exe
    wmiprvse.exe wsmprovhost.exe sihost.exe ctfmon.exe userinit.exe logonui.exe consent.exe
    msmpeng.exe mpcmdrun.exe tiworker.exe trustedinstaller.exe wuauclt.exe usoclient.exe
    msiexec.exe sysmon.exe sysmon64.exe nxlog.exe
    cmd.exe powershell.exe pwsh.exe powershell_ise.exe wscript.exe cscript.exe mshta.exe
    python.exe java.exe node.exe bash.exe wsl.exe msbuild.exe csc.exe installutil.exe
    rundll32.exe regsvr32.exe regasm.exe regsvcs.exe certutil.exe bitsadmin.exe curl.exe wget.exe
    reg.exe regedit.exe sc.exe schtasks.exe at.exe wmic.exe net.exe net1.exe netsh.exe nltest.exe
    whoami.exe hostname.exe ipconfig.exe systeminfo.exe tasklist.exe taskkill.exe quser.exe
    query.exe nslookup.exe ping.exe arp.exe route.exe netstat.exe klist.exe cmdkey.exe dsquery.exe
    vssadmin.exe wbadmin.exe bcdedit.exe ntdsutil.exe esentutl.exe diskshadow.exe wevtutil.exe
    fodhelper.exe eventvwr.exe sdclt.exe computerdefaults.exe cmstp.exe control.exe forfiles.exe
    psexec.exe psexesvc.exe procdump.exe procdump64.exe mimikatz.exe rubeus.exe seatbelt.exe
    sharphound.exe adfind.exe nc.exe ncat.exe plink.exe putty.exe rclone.exe 7z.exe rar.exe
    taskmgr.exe mmc.exe notepad.exe winword.exe excel.exe powerpnt.exe outlook.exe teams.exe
    chrome.exe msedge.exe firefox.exe iexplore.exe onedrive.exe
    ntdll.dll kernel32.dll kernelbase.dll dbghelp.dll dbgcore.dll comsvcs.dll samlib.dll
    vaultcli.dll cryptdll.dll wmiutils.dll system.management.automation.dll
    system.management.automation.ni.dll
    """
)
EXTENSIONS = _words(
    "exe dll sys ps1 psm1 psd1 bat cmd vbs js hta lnk txt log dat tmp zip 7z rar iso dmp kirbi "
    "docm docx xlsm xlsx pdf html htm php asp aspx jsp xml json png jpg gif css"
)
#: First match wins, so the narrow locations come first.
_LOCATIONS = (
    ("network_share", re.compile(r"^\\\\[^.?\\]")),
    ("startup_folder", re.compile(r"\\start menu\\programs\\startup(\\|$)", re.I)),
    ("temp", re.compile(r"\\te?mp(\\|$)", re.I)),
    ("appdata", re.compile(r"\\appdata(\\|$)", re.I)),
    ("user_profile", re.compile(r"\\users\\", re.I)),
    ("programdata", re.compile(r"\\programdata(\\|$)", re.I)),
    ("program_files", re.compile(r"\\program files( \(x86\))?(\\|$)", re.I)),
    ("scheduled_tasks", re.compile(r"\\windows\\system32\\tasks(\\|$)", re.I)),
    ("system32", re.compile(r"\\windows\\(system32|syswow64)(\\|$)", re.I)),
    ("windows", re.compile(r"\\windows(\\|$)", re.I)),
    ("named_pipe", re.compile(r"^\\(?!device)[^\\]{1,256}$", re.I)),
)
#: Options and code fragments worth naming, with the pattern that finds them.
_SIGNALS = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "encoded_command": r"\s[-/]e(nc?|nco\w{0,10})?\s{1,5}[\"']?[A-Za-z0-9+/=]{16}",
        "hidden_window": r"[-/]w(in\w{0,9})?\s{1,5}[\"']?(hidden|1\b)",
        "no_profile": r"[-/]nop(rofile)?\b",
        "non_interactive": r"[-/]noni\w{0,12}\b",
        "execution_policy_bypass": r"\b(bypass|unrestricted)\b",
        "invoke_expression": r"\b(iex|invoke-expression)\b",
        "web_download": (
            r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest"
            r"|start-bitstransfer|urlcache"
        ),
        "base64_decoding": r"frombase64string",
        "reflection": r"reflection\.|\[ref\]|getfield\(|loadlibrary|virtualalloc",
        "script_logging_tampering": r"scriptblocklogging|scriptblockinvocationlogging",
        "amsi_tampering": r"amsi(utils|initfailed|scanbuffer)",
        "process_memory_access": r"minidump|sekurlsa|readprocessmemory|dumpcreds|logonpasswords",
        "kerberos_tickets": r"kerberos::|asktgt|asreproast|kerberoast|ptt\b",
        "domain_replication": r"dcsync|drsuapi|getncchanges",
        "account_discovery": r"\bwhoami\b|\bnet1?(\.exe)?[\"']?\s{1,5}(user|group|localgroup)\b",
        "remote_execution": r"invoke-command|enter-pssession|new-pssession|win32_process|/node:",
        "service_creation": r"\bsc(\.exe)?[\"']?\s.{0,60}\bcreate\b|new-service",
        "scheduled_task_creation": r"schtasks.{0,80}/create|register-scheduledtask",
        "registry_write": r"\breg(\.exe)?[\"']?\s{1,5}add\b|(set|new)-itemproperty",
        "shadow_copy_access": r"shadowcopy|\bvssadmin\b|harddiskvolumeshadowcopy",
        "log_clearing": r"clear-eventlog|wevtutil.{0,40}\bcl\b",
        "defender_change": r"(set|add)-mppreference",
        "module_import": r"\bimport-module\b|\bipmo\b",
        "object_creation": r"\bnew-object\b",
    }.items()
}
_AUTORUN = {
    "run_key": re.compile(r"\\currentversion\\run(once)?(\\|$)", re.I),
    "service": re.compile(r"\\services\\", re.I),
    "winlogon": re.compile(r"\\winlogon(\\|$)", re.I),
    "image_file_execution_options": re.compile(r"\\image file execution options\\", re.I),
    "com_object": re.compile(r"\\(inprocserver32|localserver32|treatas)(\\|$)", re.I),
    "shell_command": re.compile(r"\\shell\\open\\command(\\|$)", re.I),
    "security_provider": re.compile(r"\\control\\(lsa|securityproviders)(\\|$)", re.I),
    "scheduled_task_cache": re.compile(r"\\schedule\\taskcache\\", re.I),
}
_HIVES = ("HKLM", "HKCU", "HKU", "HKCR")
_BROWSERS = (
    ("aws_console", re.compile(r"^(signin|console)\.amazonaws\.com$|awsconsole", re.I)),
    ("aws_cli", re.compile(r"^aws-cli/", re.I)),
    ("aws_sdk", re.compile(r"boto|aws-sdk|^aws-internal", re.I)),
    ("aws_service", re.compile(r"\.amazonaws\.com$", re.I)),
    ("script", re.compile(r"^(curl|wget|python|go-http|java|powershell|ruby|perl)", re.I)),
    ("powershell", re.compile(r"powershell/", re.I)),
    ("edge", re.compile(r"\bedge?/", re.I)),
    ("chrome", re.compile(r"\bchrome/", re.I)),
    ("firefox", re.compile(r"\bfirefox/", re.I)),
    ("internet_explorer", re.compile(r"\btrident/|\bmsie ", re.I)),
    ("safari", re.compile(r"\bsafari/", re.I)),
)
_SYSTEMS = (
    ("windows", re.compile(r"windows", re.I)),
    ("macos", re.compile(r"mac ?os|darwin", re.I)),
    ("linux", re.compile(r"linux", re.I)),
)
_METHODS = _words("GET POST PUT DELETE HEAD OPTIONS PATCH CONNECT 0.9 1.0 1.1 2")
_URL = re.compile(r"\bhttps?://", re.I)
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_FILE = re.compile(r"[a-z0-9_.-]{1,60}\.(?:exe|dll)\b", re.I)
_BASE64 = re.compile(r"[A-Za-z0-9+/]{40,}")
_ROOT_ACCOUNTS = re.compile(r"arn:aws:iam::\d{12}:root")
_BUILT_IN = {
    r"nt authority\system": "SYSTEM",
    "system": "SYSTEM",
    r"nt authority\local service": "LOCAL SERVICE",
    r"nt authority\network service": "NETWORK SERVICE",
    "anonymous logon": "ANONYMOUS LOGON",
}

Facts = dict[str, JsonValue]


def _first(table: Iterable[tuple[str, re.Pattern[str]]], text: str) -> str:
    return next((name for name, pattern in table if pattern.search(text)), "other")


def _path(text: str) -> Facts:
    name = re.split(r"[\\/]", text.strip("\"' "))[-1].casefold()
    extension = name.rsplit(".", 1)[-1] if "." in name else ""
    return {
        "program": name if name in PROGRAMS else "other",
        "location": _first(_LOCATIONS, text),
        "extension": extension if extension in EXTENSIONS else "other" if extension else "none",
    }


def _command(text: str) -> Facts:
    programs = {m.casefold() for m in _FILE.findall(text)} & PROGRAMS
    return {
        "chars": len(text),
        "programs": sorted(programs),
        "signals": [name for name, pattern in _SIGNALS.items() if pattern.search(text)],
        "urls": len(_URL.findall(text)),
        "ip_addresses": len(_IP.findall(text)),
        "long_encoded_blocks": len(_BASE64.findall(text)),
    }


def _registry(text: str) -> Facts:
    hive = text.split("\\", 1)[0].upper()
    return {
        "hive": hive if hive in _HIVES else "other",
        "area": _first(_AUTORUN.items(), text),
        "depth": text.count("\\"),
    }


def _url(text: str) -> Facts:
    try:
        parts = urlsplit(text)
    except ValueError:
        return {"parsed": False, "chars": len(text)}
    name = parts.path.rsplit("/", 1)[-1]
    extension = name.rsplit(".", 1)[-1].casefold() if "." in name else ""
    return {
        "chars": len(text),
        "path_segments": len([p for p in parts.path.split("/") if p]),
        "extension": extension if extension in EXTENSIONS else "other" if extension else "none",
        "query_parameters": len([p for p in parts.query.split("&") if p]),
        "host_is_ip_address": bool(_IP.fullmatch(parts.netloc.split(":")[0])),
        "entropy": round(shannon_entropy(text), 1),
    }


def _domain(text: str) -> Facts:
    name = text.rsplit(":", 1)[0] if text.count(":") == 1 else text
    labels = name.rstrip(".").split(".")
    return {
        "chars": len(text),
        "labels": len(labels),
        "longest_label": max(map(len, labels)),
        "entropy_of_first_label": round(shannon_entropy(labels[0]), 1),
        "is_ip_address": bool(_IP.fullmatch(name)),
        "well_formed": bool(re.fullmatch(r"[A-Za-z0-9_.*-]{1,253}", name)),
    }


def browser_facts(text: str) -> Facts:
    """Name the client and system of a User-Agent.

    Args:
        text: The User-Agent.

    Returns:
        Words from closed lists.

    Example:
        >>> browser_facts("Mozilla/5.0 (Windows NT 10.0) Firefox/130.0")
        {'client': 'firefox', 'system': 'windows'}
    """
    return {"client": _first(_BROWSERS, text), "system": _first(_SYSTEMS, text)}


def _method(text: str) -> Facts:
    return {"value": text if text in _METHODS else "other"}


def _text(text: str) -> Facts:
    return {
        "chars": len(text),
        "words": len(text.split()),
        "urls": len(_URL.findall(text)),
        "entropy": round(shannon_entropy(text), 1),
    }


_PARSERS: dict[Kind, Callable[[str], Facts]] = {
    Kind.COMMAND: _command,
    Kind.PATH: _path,
    Kind.REGISTRY: _registry,
    Kind.URL: _url,
    Kind.DOMAIN: _domain,
    Kind.USER_AGENT: browser_facts,
    Kind.METHOD: _method,
    Kind.TEXT: _text,
    Kind.USER: _text,
}


def known_account(text: str, inventory: Cmdb) -> str | None:
    r"""Return the defender's own name for an account.

    Args:
        text: Account name from a log.
        inventory: The asset inventory.

    Returns:
        The inventory's spelling, a built-in account, or ``None`` for any other name.
        A machine account of an inventory host gives the host name with a ``$``.
    """
    folded = text.casefold()
    if folded in _BUILT_IN:
        return _BUILT_IN[folded]
    if _ROOT_ACCOUNTS.fullmatch(text):
        return "AWS root account"
    entry, _ = inventory.user(text)
    if entry is not None:
        return entry.name
    host = inventory.host(text.rsplit("\\", 1)[-1][:-1]) if text.endswith("$") else None
    return f"{host.name}$" if host is not None else None


def account_name(text: str, inventory: Cmdb) -> str:
    """Return a safe name for an account.

    Args:
        text: Account name from a log.
        inventory: The asset inventory.

    Returns:
        The defender's own name, or a pseudonym that is the same wherever the text appears.
    """
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return known_account(text, inventory) or f"account-not-in-inventory-{digest}"


def facts(item: Untrusted) -> Facts:
    """Parse one attacker-controlled string.

    Args:
        item: The string and how to read it.

    Returns:
        Facts from closed vocabularies, numbers and booleans.
    """
    return _PARSERS[item.kind](item.value)
