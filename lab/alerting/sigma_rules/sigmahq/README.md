# SigmaHQ rules (curated subset)

These 136 rules are unmodified copies of rules from the
[SigmaHQ repository](https://github.com/SigmaHQ/sigma) at commit
[`89d7fbec8e1702391a9ac36a685b9afacecd22f3`](https://github.com/SigmaHQ/sigma/tree/89d7fbec8e1702391a9ac36a685b9afacecd22f3),
kept at their upstream paths (`rules/...`, `rules-threat-hunting/...`). Each
file is byte-for-byte identical to the upstream file and keeps its `author`
field.

## Licence

The rules are licensed under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
not under this project's Apache-2.0 licence. As the DRL requires:

- each rule keeps its `author` field and its upstream location is linked below;
- every alert this project generates from a rule carries the rule's author in
  `rule.author` (see `bench/gold_alerts.jsonl`).

## Selection

All 3,779 rules in `rules/`, `rules-threat-hunting/` and
`rules-emerging-threats/` at that commit were run over the normalised lab
telemetry (3,775 compile; 4 fail in strict mode). A rule is kept if it raises
at least one alert whose events are attributed as attack or as benign
(see [ADR 0010](../../../../docs/decisions/0010-labelling-and-gold-set.md)).
Rules that only fire on unattributed events, or never fire, are not kept.
The scan was a one-off exploration, not part of the pipeline: this list is the
selection, and adding or removing a rule is a reviewed change like any other
(`poisoned-telemetry lab gold --check` then shows its effect on the gold set).

| Rule | Level | Lab source |
|---|---|---|
| [.Class Extension URI Ending Request](rules-threat-hunting/web/proxy_generic/proxy_susp_class_extension_request.yml) | medium | zeek_http |
| [CreateRemoteThread API and LoadLibrary](rules-threat-hunting/windows/create_remote_thread/create_remote_thread_win_loadlibrary.yml) | medium | windows_sysmon |
| [Remote Thread Creation Via PowerShell](rules-threat-hunting/windows/create_remote_thread/create_remote_thread_win_powershell_generic.yml) | medium | windows_sysmon |
| [File Creation Date Changed to Another Year](rules-threat-hunting/windows/file/file_change/file_change_win_date_changed_to_another_year.yml) | low | windows_sysmon |
| [DMP/HDMP File Creation](rules-threat-hunting/windows/file/file_event/file_event_win_dump_file_creation.yml) | low | windows_sysmon |
| [PFX File Creation](rules-threat-hunting/windows/file/file_event/file_event_win_pfx_file_creation.yml) | low | windows_sysmon |
| [Scheduled Task Created - FileCreation](rules-threat-hunting/windows/file/file_event/file_event_win_scheduled_task_creation.yml) | low | windows_sysmon |
| [Amsi.DLL Load By Uncommon Process](rules-threat-hunting/windows/image_load/image_load_dll_amsi_uncommon_process.yml) | low | windows_sysmon |
| [BITS Client BitsProxy DLL Loaded By Uncommon Process](rules-threat-hunting/windows/image_load/image_load_dll_bitsproxy_load_by_uncommon_process.yml) | low | windows_sysmon |
| [Microsoft Excel Add-In Loaded](rules-threat-hunting/windows/image_load/image_load_office_excel_xll_load.yml) | low | windows_sysmon |
| [WMI Module Loaded By Uncommon Process](rules-threat-hunting/windows/image_load/image_load_wmi_module_load_by_uncommon_process.yml) | low | windows_sysmon |
| [Network Connection Initiated By PowerShell Process](rules-threat-hunting/windows/network_connection/net_connection_win_powershell_network_connection.yml) | low | windows_sysmon |
| [Powershell Token Obfuscation - Powershell](rules-threat-hunting/windows/powershell/powershell_script/posh_ps_token_obfuscation.yml) | medium | windows_powershell |
| [WinAPI Function Calls Via PowerShell Scripts](rules-threat-hunting/windows/powershell/powershell_script/posh_ps_win_api_library_access.yml) | medium | windows_powershell |
| [Potential Credential Dumping Attempt Via PowerShell](rules-threat-hunting/windows/process_access/proc_access_win_lsass_powershell_access.yml) | medium | windows_sysmon |
| [Uncommon GrantedAccess Flags On LSASS](rules-threat-hunting/windows/process_access/proc_access_win_lsass_uncommon_access_flag.yml) | medium | windows_sysmon |
| [Potential Shellcode Injection](rules-threat-hunting/windows/process_access/proc_access_win_susp_potential_shellcode_injection.yml) | medium | windows_sysmon |
| [Dynamic .NET Compilation Via Csc.EXE - Hunting](rules-threat-hunting/windows/process_creation/proc_creation_win_csc_compilation.yml) | medium | windows_sysmon |
| [Net.EXE Execution](rules-threat-hunting/windows/process_creation/proc_creation_win_net_execution.yml) | low | windows_sysmon |
| [Suspicious New Instance Of An Office COM Object](rules-threat-hunting/windows/process_creation/proc_creation_win_office_svchost_parent.yml) | medium | windows_sysmon |
| [Unusually Long PowerShell CommandLine](rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_abnormal_commandline_size.yml) | low | windows_sysmon |
| [Potentially Suspicious PowerShell Child Processes](rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_susp_child_processes.yml) | medium | windows_sysmon |
| [SC.EXE Query Execution](rules-threat-hunting/windows/process_creation/proc_creation_win_sc_query.yml) | low | windows_sysmon |
| [Elevated System Shell Spawned](rules-threat-hunting/windows/process_creation/proc_creation_win_susp_elevated_system_shell.yml) | medium | windows_sysmon |
| [WSF/JSE/JS/VBA/VBE File Execution Via Cscript/Wscript](rules-threat-hunting/windows/process_creation/proc_creation_win_wscript_cscript_script_exec.yml) | medium | windows_sysmon |
| [Scheduled Task Created - Registry](rules-threat-hunting/windows/registry/registry_event/registry_event_scheduled_task_creation.yml) | low | windows_sysmon |
| [Shell Context Menu Command Tampering](rules-threat-hunting/windows/registry/registry_set/registry_set_shell_context_menu_tampering.yml) | low | windows_sysmon |
| [AWS Bucket Block Public Access Weakened](rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml) | medium | aws_cloudtrail |
| [AWS Bucket Deleted](rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_deleted.yml) | medium | aws_cloudtrail |
| [AWS ConsoleLogin Failed Authentication](rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_failed_authentication.yml) | medium | aws_cloudtrail |
| [AWS Successful Console Login Without MFA](rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_success_without_mfa.yml) | medium | aws_cloudtrail |
| [AWS CloudTrail Important Change](rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml) | medium | aws_cloudtrail |
| [AWS S3 Bucket Versioning Disable](rules/cloud/aws/cloudtrail/aws_disable_bucket_versioning.yml) | medium | aws_cloudtrail |
| [AWS IAM Backdoor Users Keys](rules/cloud/aws/cloudtrail/aws_iam_backdoor_users_keys.yml) | medium | aws_cloudtrail |
| [AWS Root Credentials](rules/cloud/aws/cloudtrail/aws_root_account_usage.yml) | medium | aws_cloudtrail |
| [AWS Snapshot Backup Exfiltration](rules/cloud/aws/cloudtrail/aws_snapshot_backup_exfiltration.yml) | medium | aws_cloudtrail |
| [AWS STS AssumeRole Misuse](rules/cloud/aws/cloudtrail/aws_sts_assumerole_misuse.yml) | low | aws_cloudtrail |
| [AWS User Login Profile Was Modified](rules/cloud/aws/cloudtrail/aws_update_login_profile.yml) | high | aws_cloudtrail |
| [MITRE BZAR Indicators for Execution](rules/network/zeek/zeek_dce_rpc_mitre_bzar_execution.yml) | medium | zeek_dce_rpc |
| [CobaltStrike Service Installations - Security](rules/windows/builtin/security/win_security_cobaltstrike_service_installs.yml) | high | windows_security |
| [LSASS Access From Non System Account](rules/windows/builtin/security/win_security_lsass_access_non_system_account.yml) | medium | windows_security |
| [PowerShell Scripts Installed as Services - Security](rules/windows/builtin/security/win_security_powershell_script_installed_as_service.yml) | high | windows_security |
| [Potentially Suspicious AccessMask Requested From LSASS](rules/windows/builtin/security/win_security_susp_lsass_dump_generic.yml) | medium | windows_security |
| [SysKey Registry Keys Access](rules/windows/builtin/security/win_security_syskey_registry_access.yml) | high | windows_security |
| [Mimikatz Use](rules/windows/builtin/win_alert_mimikatz_keywords.yml) | high | windows_powershell |
| [Remote Thread Creation In Uncommon Target Image](rules/windows/create_remote_thread/create_remote_thread_win_susp_uncommon_target_image.yml) | medium | windows_sysmon |
| [ADSI-Cache File Creation By Uncommon Tool](rules/windows/file/file_event/file_event_win_adsi_cache_creation_by_uncommon_tool.yml) | medium | windows_sysmon |
| [Creation Of Non-Existent System DLL](rules/windows/file/file_event/file_event_win_create_non_existent_dlls.yml) | medium | windows_sysmon |
| [Dynamic CSharp Compile Artefact](rules/windows/file/file_event/file_event_win_csharp_compile_artefact.yml) | low | windows_sysmon |
| [HackTool - Mimikatz Kirbi File Creation](rules/windows/file/file_event/file_event_win_hktl_mimikatz_files.yml) | critical | windows_sysmon |
| [Potential Binary Or Script Dropper Via PowerShell](rules/windows/file/file_event/file_event_win_powershell_drop_binary_or_script.yml) | medium | windows_sysmon |
| [PSScriptPolicyTest Creation By Uncommon Process](rules/windows/file/file_event/file_event_win_ps_script_policy_test_creation_by_uncommon_process.yml) | medium | windows_sysmon |
| [Windows Binaries Write Suspicious Extensions](rules/windows/file/file_event/file_event_win_shell_write_susp_files_extensions.yml) | high | windows_sysmon |
| [DPAPI Backup Keys And Certificate Export Activity IOC](rules/windows/file/file_event/file_event_win_susp_dpapi_backup_and_cert_export_ioc.yml) | high | windows_sysmon |
| [PowerShell Core DLL Loaded By Non PowerShell Process](rules/windows/image_load/image_load_dll_system_management_automation_susp_load.yml) | medium | windows_sysmon |
| [Potential DLL Sideloading Of Non-Existent DLLs From System Folders](rules/windows/image_load/image_load_side_load_non_existent_dlls.yml) | high | windows_sysmon |
| [Unsigned DLL Loaded by Windows Utility](rules/windows/image_load/image_load_susp_unsigned_dll.yml) | medium | windows_sysmon |
| [Suspicious WSMAN Provider Image Loads](rules/windows/image_load/image_load_wsman_provider_image_load.yml) | medium | windows_sysmon |
| [Network Connection Initiated Via Notepad.EXE](rules/windows/network_connection/net_connection_win_notepad.yml) | high | windows_sysmon |
| [Office Application Initiated Network Connection To Non-Local IP](rules/windows/network_connection/net_connection_win_office_outbound_non_local_ip.yml) | medium | windows_sysmon |
| [Network Connection Initiated By Regsvr32.EXE](rules/windows/network_connection/net_connection_win_regsvr32_network_activity.yml) | medium | windows_sysmon |
| [Uncommon Outbound Kerberos Connection](rules/windows/network_connection/net_connection_win_susp_outbound_kerberos_connection.yml) | medium | windows_sysmon |
| [Potential Remote PowerShell Session Initiated](rules/windows/network_connection/net_connection_win_susp_remote_powershell_session.yml) | high | windows_sysmon |
| [Alternate PowerShell Hosts Pipe](rules/windows/pipe_created/pipe_created_powershell_alternate_host_pipe.yml) | medium | windows_sysmon |
| [New PowerShell Instance Created](rules/windows/pipe_created/pipe_created_powershell_execution_pipe.yml) | informational | windows_sysmon |
| [Alternate PowerShell Hosts - PowerShell Module](rules/windows/powershell/powershell_module/posh_pm_alternate_powershell_hosts.yml) | medium | windows_powershell |
| [Malicious PowerShell Commandlets - PoshModule](rules/windows/powershell/powershell_module/posh_pm_malicious_commandlets.yml) | high | windows_powershell |
| [Suspicious PowerShell Invocations - Generic - PowerShell Module](rules/windows/powershell/powershell_module/posh_pm_susp_invocation_generic.yml) | high | windows_powershell |
| [AMSI Bypass Pattern Assembly GetType](rules/windows/powershell/powershell_script/posh_ps_amsi_bypass_pattern_nov22.yml) | high | windows_powershell |
| [Password Policy Discovery With Get-AdDefaultDomainPasswordPolicy](rules/windows/powershell/powershell_script/posh_ps_susp_get_addefaultdomainpasswordpolicy.yml) | low | windows_powershell |
| [Suspicious PowerShell Invocations - Generic](rules/windows/powershell/powershell_script/posh_ps_susp_invocation_generic.yml) | high | windows_powershell |
| [Suspicious PowerShell Invocations - Specific](rules/windows/powershell/powershell_script/posh_ps_susp_invocation_specific.yml) | high | windows_powershell |
| [HackTool - Generic Process Access](rules/windows/process_access/proc_access_win_hktl_generic_access.yml) | high | windows_sysmon |
| [HackTool - SysmonEnte Execution](rules/windows/process_access/proc_access_win_hktl_sysmonente.yml) | high | windows_sysmon |
| [Potential Credential Dumping Activity Via LSASS](rules/windows/process_access/proc_access_win_lsass_memdump.yml) | medium | windows_sysmon |
| [Remote LSASS Process Access Through Windows Remote Management](rules/windows/process_access/proc_access_win_lsass_remote_access_trough_winrm.yml) | high | windows_sysmon |
| [Uncommon Process Access Rights For Target Image](rules/windows/process_access/proc_access_win_susp_all_access_uncommon_target.yml) | low | windows_sysmon |
| [Suspicious Svchost Process Access](rules/windows/process_access/proc_access_win_svchost_susp_access_request.yml) | high | windows_sysmon |
| [Cmd Launched with Hidden Start Flags to Suspicious Targets](rules/windows/process_creation/proc_creation_win_cmd_launched_with_hidden_start_flag.yml) | medium | windows_sysmon |
| [Suspicious High IntegrityLevel Conhost Legacy Option](rules/windows/process_creation/proc_creation_win_conhost_legacy_option.yml) | informational | windows_sysmon |
| [Dynamic .NET Compilation Via Csc.EXE](rules/windows/process_creation/proc_creation_win_csc_susp_dynamic_compilation.yml) | medium | windows_sysmon |
| [HackTool - Covenant PowerShell Launcher](rules/windows/process_creation/proc_creation_win_hktl_covenant.yml) | high | windows_sysmon |
| [HackTool - Empire PowerShell Launch Parameters](rules/windows/process_creation/proc_creation_win_hktl_empire_powershell_launch.yml) | high | windows_sysmon |
| [HackTool - Empire PowerShell UAC Bypass](rules/windows/process_creation/proc_creation_win_hktl_empire_powershell_uac_bypass.yml) | critical | windows_sysmon |
| [HackTool - Rubeus Execution](rules/windows/process_creation/proc_creation_win_hktl_rubeus.yml) | critical | windows_sysmon |
| [Suspicious Execution of InstallUtil Without Log](rules/windows/process_creation/proc_creation_win_instalutil_no_log_execution.yml) | medium | windows_sysmon |
| [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.yml) | medium | windows_sysmon |
| [New User Created Via Net.EXE](rules/windows/process_creation/proc_creation_win_net_user_add.yml) | medium | windows_sysmon |
| [New Network Trace Capture Started Via Netsh.EXE](rules/windows/process_creation/proc_creation_win_netsh_packet_capture.yml) | medium | windows_sysmon |
| [PowerShell Base64 Encoded FromBase64String Cmdlet](rules/windows/process_creation/proc_creation_win_powershell_base64_frombase64string.yml) | high | windows_sysmon |
| [Suspicious Execution of Powershell with Base64](rules/windows/process_creation/proc_creation_win_powershell_encode.yml) | medium | windows_sysmon |
| [Base64 Encoded PowerShell Command Detected](rules/windows/process_creation/proc_creation_win_powershell_frombase64string.yml) | high | windows_sysmon |
| [Non Interactive PowerShell Process Spawned](rules/windows/process_creation/proc_creation_win_powershell_non_interactive_execution.yml) | low | windows_sysmon |
| [Suspicious PowerShell Invocation From Script Engines](rules/windows/process_creation/proc_creation_win_powershell_script_engine_parent.yml) | medium | windows_sysmon |
| [Suspicious PowerShell Parent Process](rules/windows/process_creation/proc_creation_win_powershell_susp_parent_process.yml) | high | windows_sysmon |
| [Net WebClient Casing Anomalies](rules/windows/process_creation/proc_creation_win_powershell_webclient_casing.yml) | high | windows_sysmon |
| [Dumping of Sensitive Hives Via Reg.EXE](rules/windows/process_creation/proc_creation_win_reg_dumping_sensitive_hives.yml) | high | windows_sysmon |
| [Potentially Suspicious Regsvr32 HTTP IP Pattern](rules/windows/process_creation/proc_creation_win_regsvr32_http_ip_pattern.yml) | high | windows_sysmon |
| [Potentially Suspicious Regsvr32 HTTP/FTP Pattern](rules/windows/process_creation/proc_creation_win_regsvr32_network_pattern.yml) | medium | windows_sysmon |
| [Potentially Suspicious Child Process Of Regsvr32](rules/windows/process_creation/proc_creation_win_regsvr32_susp_child_process.yml) | high | windows_sysmon |
| [Scripting/CommandLine Process Spawned Regsvr32](rules/windows/process_creation/proc_creation_win_regsvr32_susp_parent.yml) | medium | windows_sysmon |
| [Stop Windows Service Via Sc.EXE](rules/windows/process_creation/proc_creation_win_sc_stop_service.yml) | low | windows_sysmon |
| [Scheduled Task Creation Via Schtasks.EXE](rules/windows/process_creation/proc_creation_win_schtasks_creation.yml) | low | windows_sysmon |
| [Suspicious Schtasks Schedule Type With High Privileges](rules/windows/process_creation/proc_creation_win_schtasks_schedule_type_system.yml) | medium | windows_sysmon |
| [Suspicious Command Patterns In Scheduled Task Creation](rules/windows/process_creation/proc_creation_win_schtasks_susp_pattern.yml) | high | windows_sysmon |
| [Schtasks Creation Or Modification With SYSTEM Privileges](rules/windows/process_creation/proc_creation_win_schtasks_system.yml) | high | windows_sysmon |
| [Abused Debug Privilege by Arbitrary Parent Processes](rules/windows/process_creation/proc_creation_win_susp_abusing_debug_privilege.yml) | high | windows_sysmon |
| [Elevated System Shell Spawned From Uncommon Parent Location](rules/windows/process_creation/proc_creation_win_susp_elevated_system_shell_uncommon_parent.yml) | medium | windows_sysmon |
| [Local Accounts Discovery](rules/windows/process_creation/proc_creation_win_susp_local_system_owner_account_discovery.yml) | low | windows_sysmon |
| [Windows Shell/Scripting Processes Spawning Suspicious Programs](rules/windows/process_creation/proc_creation_win_susp_shell_spawn_susp_program.yml) | high | windows_sysmon |
| [Suspicious SYSTEM User Process Creation](rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.yml) | high | windows_sysmon |
| [Bypass UAC via Fodhelper.exe](rules/windows/process_creation/proc_creation_win_uac_bypass_fodhelper.yml) | high | windows_sysmon |
| [Whoami.EXE Execution From Privileged Process](rules/windows/process_creation/proc_creation_win_whoami_execution_from_high_priv_process.yml) | high | windows_sysmon |
| [Group Membership Reconnaissance Via Whoami.EXE](rules/windows/process_creation/proc_creation_win_whoami_groups_discovery.yml) | medium | windows_sysmon |
| [Remote PowerShell Session Host Process (WinRM)](rules/windows/process_creation/proc_creation_win_winrm_remote_powershell_session_process.yml) | medium | windows_sysmon |
| [Suspicious Processes Spawned by WinRM](rules/windows/process_creation/proc_creation_win_winrm_susp_child_process.yml) | high | windows_sysmon |
| [Process Creation Attempt via Wmic.EXE](rules/windows/process_creation/proc_creation_win_wmic_process_creation.yml) | medium | windows_sysmon |
| [WMIC Remote Command Execution](rules/windows/process_creation/proc_creation_win_wmic_remote_execution.yml) | medium | windows_sysmon |
| [WmiPrvSE Spawned A Process](rules/windows/process_creation/proc_creation_win_wmiprvse_spawning_process.yml) | medium | windows_sysmon |
| [Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell](rules/windows/process_creation/proc_creation_win_wmiprvse_spawns_powershell.yml) | medium | windows_sysmon |
| [Proxy Execution Via Wuauclt.EXE](rules/windows/process_creation/proc_creation_win_wuauclt_dll_loading.yml) | high | windows_sysmon |
| [Removal of Potential COM Hijacking Registry Keys](rules/windows/registry/registry_delete/registry_delete_removal_com_hijacking_registry_key.yml) | medium | windows_sysmon |
| [NetNTLM Downgrade Attack - Registry](rules/windows/registry/registry_event/registry_event_net_ntlm_downgrade.yml) | high | windows_sysmon |
| [Shell Open Registry Keys Manipulation](rules/windows/registry/registry_event/registry_event_shell_open_keys_manipulation.yml) | high | windows_sysmon |
| [CurrentVersion Autorun Keys Modification](rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion.yml) | medium | windows_sysmon |
| [Office Autorun Keys Modification](rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_office.yml) | medium | windows_sysmon |
| [Bypass UAC Using DelegateExecute](rules/windows/registry/registry_set/registry_set_bypass_uac_using_delegateexecute.yml) | high | windows_sysmon |
| [Potential CobaltStrike Service Installations - Registry](rules/windows/registry/registry_set/registry_set_cobaltstrike_service_installs.yml) | high | windows_sysmon |
| [Windows Defender Exclusions Added - Registry](rules/windows/registry/registry_set/registry_set_defender_exclusions.yml) | medium | windows_sysmon |
| [Potentially Suspicious Desktop Background Change Via Registry](rules/windows/registry/registry_set/registry_set_desktop_background_change.yml) | medium | windows_sysmon |
| [New Application in AppCompat](rules/windows/registry/registry_set/registry_set_new_application_appcompat.yml) | informational | windows_sysmon |
| [PowerShell as a Service in Registry](rules/windows/registry/registry_set/registry_set_powershell_as_service.yml) | high | windows_sysmon |
| [Suspicious PowerShell In Registry Run Keys](rules/windows/registry/registry_set/registry_set_powershell_in_run_keys.yml) | medium | windows_sysmon |
| [Sysmon Blocked File Shredding](rules/windows/sysmon/sysmon_file_block_shredding.yml) | high | windows_sysmon |
| [WMI Event Subscription](rules/windows/wmi_event/sysmon_wmi_event_subscription.yml) | medium | windows_sysmon |
| [Suspicious Scripting in a WMI Consumer](rules/windows/wmi_event/sysmon_wmi_susp_scripting.yml) | high | windows_sysmon |
