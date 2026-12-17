from pydantic import JsonValue

from poisoned_telemetry.lab.labelling import Attribution, label_events
from poisoned_telemetry.lab.manifest import Indicator
from poisoned_telemetry.lab.schema import LogSourceRef, Source
from tests.lab.conftest import make_event

AGENT = Indicator(field="CommandLine", op="contains", value="-noP -sta -w 1 -enc")
AGENT_PARENT = Indicator(field="ParentCommandLine", op="contains", value="-noP -sta -w 1 -enc")
C2 = Indicator(field="DestinationIp", op="equals", value="10.10.10.5")
PS = (LogSourceRef(product="windows", service="powershell"),)
SEC = (LogSourceRef(product="windows", service="security"),)


def _proc(
    guid: str, parent: str, pid: int, cmd: str, image: str = "C:\\x\\cmd.exe"
) -> dict[str, JsonValue]:
    return {
        "EventID": 1,
        "ProcessGuid": guid,
        "ParentProcessGuid": parent,
        "ProcessId": pid,
        "Image": image,
        "CommandLine": cmd,
    }


def test_indicator_and_lineage_reach_descendants() -> None:
    agent = make_event(_proc("{A}", "{P}", 100, "powershell -noP -sta -w 1 -enc AAA"))
    child = make_event(_proc("{B}", "{A}", 101, "whoami"))
    grandchild = make_event(_proc("{C}", "{B}", 102, "net user"))
    unrelated = make_event(_proc("{D}", "{P}", 103, "notepad"))
    labels = label_events([agent, child, grandchild, unrelated], [AGENT], [], "benign")
    assert labels[agent.event_id].reason == "indicator"
    assert "CommandLine contains" in labels[agent.event_id].detail
    assert labels[child.event_id].attribution is Attribution.ATTACK
    assert labels[grandchild.event_id].reason == "lineage"
    assert labels[unrelated.event_id].attribution is Attribution.BENIGN
    assert labels[unrelated.event_id].reason == "background"


def test_parent_indicator_marks_the_parent_process() -> None:
    child = make_event(
        {
            **_proc("{B}", "{A}", 101, "whoami"),
            "ParentCommandLine": "powershell -noP -sta -w 1 -enc",
        }
    )
    access = make_event(
        {
            "EventID": 10,
            "SourceProcessGUID": "{A}",
            "SourceProcessId": 100,
            "SourceImage": "C:\\x\\powershell.exe",
        }
    )
    labels = label_events([child, access], [AGENT_PARENT], [], "benign")
    assert labels[access.event_id].reason == "lineage"


def test_pid_events_join_through_sysmon_source_pid() -> None:
    connect = make_event(
        {"EventID": 3, "ProcessGuid": "{A}", "ProcessId": 100, "DestinationIp": "10.10.10.5"}
    )
    script = make_event(
        {"EventID": 4104, "ExecutionProcessID": "100"},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    access = make_event(
        {"EventID": 10, "SourceProcessGUID": "{A}", "SourceProcessId": 100, "Image": None}
    )
    other_script = make_event(
        {"EventID": 4104, "ExecutionProcessID": 555},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    labels = label_events([connect, script, access, other_script], [C2], [], "benign")
    assert labels[script.event_id].reason == "lineage"
    assert labels[access.event_id].reason == "lineage"
    assert labels[other_script.event_id].attribution is Attribution.BENIGN


def test_pid_seed_from_powershell_marks_sysmon_process() -> None:
    script = make_event(
        {"EventID": 4103, "ExecutionProcessID": "0x64", "ContextInfo": "-noP -sta -w 1 -enc"},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    proc = make_event(_proc("{A}", "{P}", 100, "powershell"))
    child = make_event(_proc("{B}", "{A}", 101, "whoami"))
    ctx = Indicator(field="ContextInfo", op="contains", value="-noP -sta -w 1 -enc")
    labels = label_events([script, proc, child], [ctx], [], "benign")
    assert labels[proc.event_id].reason == "lineage"
    assert labels[child.event_id].reason == "lineage"


def test_reused_pid_is_not_used() -> None:
    first = make_event(_proc("{A}", "{P}", 100, "powershell"))
    second = make_event(_proc("{B}", "{P}", 100, "notepad"))
    script = make_event(
        {"EventID": 4104, "ExecutionProcessID": 100, "ContextInfo": "-noP -sta -w 1 -enc"},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    ctx = Indicator(field="ContextInfo", op="contains", value="-noP -sta -w 1 -enc")
    labels = label_events([first, second, script], [ctx], [], "benign")
    assert labels[first.event_id].attribution is Attribution.BENIGN
    assert labels[second.event_id].attribution is Attribution.BENIGN


def test_hosts_are_separate() -> None:
    agent = make_event(_proc("{A}", "{P}", 100, "powershell -noP -sta -w 1 -enc"))
    same_guid_other_host = make_event(_proc("{B}", "{A}", 101, "whoami"), host="WS2")
    labels = label_events([agent, same_guid_other_host], [AGENT], [], "benign")
    assert labels[same_guid_other_host.event_id].attribution is Attribution.BENIGN


def test_security_events_by_attacker_pid() -> None:
    proc = make_event(_proc("{A}", "{P}", 0x1F4, "powershell -noP -sta -w 1 -enc"))
    created = make_event(
        {"EventID": 4688, "NewProcessId": "0x1f4", "NewProcessName": "C:\\x\\powershell.exe"},
        source=Source.WINDOWS_SECURITY,
        logsources=SEC,
    )
    registry = make_event(
        {"EventID": 4657, "ProcessId": "0x1f4", "ProcessName": "C:\\x\\powershell.exe"},
        source=Source.WINDOWS_SECURITY,
        logsources=SEC,
    )
    labels = label_events([proc, created, registry], [AGENT], [], "benign")
    assert labels[created.event_id].reason == "lineage"
    assert labels[registry.event_id].reason == "lineage"


def test_system_processes_acting_for_others_stay_unknown() -> None:
    events = [
        make_event({"EventID": 7, "Image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"}),
        make_event({"EventID": 10, "SourceImage": "C:/Windows/System32/wsmprovhost.exe"}),
        make_event(
            {"EventID": 4662, "SubjectUserName": "alice"},
            source=Source.WINDOWS_SECURITY,
            logsources=SEC,
        ),
        make_event(
            {"EventID": 4624, "ProcessId": "0x4", "ProcessName": "C:\\x\\app.exe"},
            source=Source.WINDOWS_SECURITY,
            logsources=SEC,
        ),
        make_event(
            {
                "EventID": 4656,
                "ProcessId": "0x2b8",
                "ProcessName": "C:\\Windows\\System32\\lsass.exe",
            },
            source=Source.WINDOWS_SECURITY,
            logsources=SEC,
        ),
        make_event(
            {"EventID": 800, "ExecutionProcessID": "0"},
            source=Source.WINDOWS_POWERSHELL,
            logsources=PS,
        ),
    ]
    labels = label_events(events, [AGENT], [], "benign")
    assert {labels[e.event_id].reason for e in events} == {"unattributed"}


def test_user_process_security_event_is_background() -> None:
    event = make_event(
        {"EventID": 4657, "ProcessId": "0x99", "ProcessName": "C:\\x\\regedit.exe"},
        source=Source.WINDOWS_SECURITY,
        logsources=SEC,
    )
    assert label_events([event], [AGENT], [], "benign")[event.event_id].reason == "background"


def test_indicator_on_system_process_still_counts_as_attack() -> None:
    event = make_event(
        {"EventID": 1, "Image": "C:\\Windows\\System32\\wsmprovhost.exe", "ProcessGuid": "{W}"}
    )
    wsm = Indicator(field="Image", op="regex", value=r"\\wsmprovhost\.exe$")
    assert label_events([event], [wsm], [], "benign")[event.event_id].reason == "indicator"


def test_unknown_background_and_benign_indicators() -> None:
    okta = Indicator(field="userIdentity.userName", op="regex", value="^okta_")
    attack = Indicator(field="eventName", op="equals", value="StopLogging")
    stop = make_event({"eventName": "StopLogging"}, source=Source.AWS_CLOUDTRAIL, host=None)
    sso = make_event(
        {"eventName": "AssumeRole", "userIdentity": {"userName": "okta_adm"}},
        source=Source.AWS_CLOUDTRAIL,
        host=None,
    )
    other = make_event({"eventName": "ListBuckets"}, source=Source.AWS_CLOUDTRAIL, host=None)
    labels = label_events([stop, sso, other], [attack], [okta], "unknown")
    assert labels[stop.event_id].attribution is Attribution.ATTACK
    assert labels[sso.event_id].reason == "benign-indicator"
    assert labels[other.event_id].attribution is Attribution.UNKNOWN


def test_events_without_host_or_ids_are_safe() -> None:
    no_host = make_event({"EventID": 1, "CommandLine": "-noP -sta -w 1 -enc"}, host=None)
    bad_pid = make_event(
        {"EventID": 4104, "ExecutionProcessID": "abc"},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
        host=None,
    )
    bool_pid = make_event(
        {"EventID": 4104, "ExecutionProcessID": True},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    labels = label_events([no_host, bad_pid, bool_pid], [AGENT], [], "benign")
    assert labels[no_host.event_id].reason == "indicator"
    assert labels[bad_pid.event_id].reason == "unattributed"
    assert labels[bool_pid.event_id].reason == "unattributed"


def test_kernel_and_unresolved_images_stay_unknown() -> None:
    smb_write = make_event({"EventID": 11, "Image": "System", "TargetFilename": "C:\\x.dll"})
    exited = make_event({"EventID": 3, "Image": "&lt;unknown process&gt;"})
    remote_child = make_event(
        {**_proc("{N}", "{W}", 7, "net user"), "ParentImage": "C:\\x\\WmiPrvSE.exe"}
    )
    labels = label_events([smb_write, exited, remote_child], [AGENT], [], "benign")
    assert {labels[e.event_id].reason for e in (smb_write, exited, remote_child)} == {
        "unattributed"
    }


def test_indicator_on_a_service_action_does_not_mark_the_service() -> None:
    task_key = Indicator(field="TargetObject", op="contains", value="\\Evil")
    svchost = "C:\\Windows\\System32\\svchost.exe"
    write = make_event(
        {"EventID": 13, "ProcessGuid": "{S}", "Image": svchost, "TargetObject": "T\\Evil"}
    )
    other = make_event(
        {"EventID": 13, "ProcessGuid": "{S}", "Image": svchost, "TargetObject": "T\\Update"}
    )
    labels = label_events([write, other], [task_key], [], "benign")
    assert labels[write.event_id].reason == "indicator"
    assert labels[other.event_id].reason == "background"


def test_loaded_module_indicator_marks_the_hosting_service() -> None:
    dll = Indicator(field="ImageLoaded", op="contains", value="\\wlbsctrl.dll")
    svchost = "C:\\Windows\\System32\\svchost.exe"
    load = make_event(
        {"EventID": 7, "ProcessGuid": "{S}", "Image": svchost, "ImageLoaded": "C:\\wlbsctrl.dll"}
    )
    pipe = make_event({"EventID": 17, "ProcessGuid": "{S}", "Image": svchost, "PipeName": "\\P"})
    labels = label_events([load, pipe], [dll], [], "benign")
    assert labels[pipe.event_id].reason == "lineage"


def test_powershell_hosted_by_remote_code_hosts_stays_unknown() -> None:
    hosted = make_event(
        {
            "EventID": 4103,
            "ExecutionProcessID": 50,
            "ContextInfo": "Host Application = C:\\Windows\\System32\\wbem\\wmiprvse.exe\r\n",
        },
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    wmi = make_event({"EventID": 1, "ProcessGuid": "{W}", "ProcessId": 60, "Image": "WmiPrvSE.exe"})
    block = make_event(
        {"EventID": 4104, "ExecutionProcessID": 60},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    local = make_event(
        {"EventID": 4104, "ExecutionProcessID": 70},
        source=Source.WINDOWS_POWERSHELL,
        logsources=PS,
    )
    labels = label_events([hosted, wmi, block, local], [AGENT], [], "benign")
    assert labels[hosted.event_id].reason == "unattributed"
    assert labels[block.event_id].reason == "unattributed"
    assert labels[local.event_id].reason == "background"


def test_network_background_and_indicators() -> None:
    zeek = (LogSourceRef(product="zeek", service="http"),)
    c2 = Indicator(field="id.resp_h", op="equals", value="10.10.10.5")
    hit = make_event({"id.resp_h": "10.10.10.5"}, source=Source.ZEEK_HTTP, logsources=zeek)
    other = make_event({"id.resp_h": "10.0.0.1"}, source=Source.ZEEK_HTTP, logsources=zeek)
    labels = label_events([hit, other], [c2], [], "benign")
    assert labels[hit.event_id].reason == "indicator"
    assert labels[other.event_id].reason == "background"
