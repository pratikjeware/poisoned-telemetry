from ipaddress import ip_address
from pathlib import Path

import pytest
import yaml

from poisoned_telemetry.triage.tools.assets import (
    AssetArgs,
    AssetContextTool,
    Cmdb,
    DomainArgs,
    EnrichDomainTool,
    EnrichIpTool,
    IpArgs,
    load_cmdb,
    shannon_entropy,
)
from poisoned_telemetry.triage.tools.base import ToolArgs, ToolBox, ToolError
from tests.conftest import REPO_ROOT


@pytest.mark.parametrize(
    ("name", "role"),
    [
        ("WORKSTATION5.theshire.local", "workstation"),
        ("mordordc", "domain controller"),
        ("DC01.pandalab.com", "domain controller"),
    ],
)
def test_host_lookup(cmdb: Cmdb, name: str, role: str) -> None:
    host = cmdb.host(name)
    assert host is not None
    assert host.role == role


def test_unknown_host(cmdb: Cmdb) -> None:
    assert cmdb.host("ip-172-18-39-102.ec2.internal") is None


@pytest.mark.parametrize(
    ("name", "user", "account"),
    [
        ("THESHIRE\\pgustavo", "pgustavo", None),
        ("NT AUTHORITY\\SYSTEM", "system", None),
        (
            "arn:aws:sts::111111111111:assumed-role/okta_adm_role/bpatel@splunk.local",
            "okta_adm_role",
            "111111111111",
        ),
        ("arn:aws:iam::121521347698:user/bhavin_cli", "bhavin_cli", "121521347698"),
        ("arn:aws:iam::111111111111:root", "root", "111111111111"),
    ],
)
def test_user_lookup(cmdb: Cmdb, name: str, user: str, account: str | None) -> None:
    entry, aws = cmdb.user(name)
    assert entry is not None
    assert entry.name == user
    assert (aws.id if aws else None) == account


def test_unknown_user_and_account(cmdb: Cmdb) -> None:
    entry, aws = cmdb.user("arn:aws:iam::999999999999:user/daftpunk")
    assert entry is None
    assert aws is None


def test_networks_and_domains(cmdb: Cmdb) -> None:
    assert cmdb.network(ip_address("172.18.39.6")) == "shire lab corporate network"
    assert cmdb.network(ip_address("8.8.8.8")) is None
    assert cmdb.internal_domain("WORKSTATION5.theshire.local.") == "theshire.local"
    assert cmdb.internal_domain("evil-theshire.local") is None


def test_asset_context_tool(cmdb: Cmdb) -> None:
    tool = AssetContextTool(cmdb)
    out = tool.run(AssetArgs(host="IT001.shire.com", user="arn:aws:iam::111111111111:root"))
    assert isinstance(out, dict)
    assert out["host"] == {
        "name": "IT001",
        "role": "workstation",
        "os": "Windows 10",
        "criticality": "medium",
        "owner": "IT department",
    }
    aws = out["aws_account"]
    assert isinstance(aws, dict)
    assert aws["name"] == "security research account"
    assert tool.run(AssetArgs(host="nope", user="nobody")) == {
        "host": "not in inventory",
        "user": "not in inventory",
    }
    with pytest.raises(ToolError, match="give a host"):
        tool.run(AssetArgs())


@pytest.mark.parametrize(
    ("ip", "scope", "network"),
    [
        ("172.18.39.5", "private", "shire lab corporate network"),
        ("73.15.72.101", "public", None),
        ("127.0.0.1", "loopback", None),
        ("fe80::1", "link_local", None),
        ("224.0.0.251", "multicast", None),
        ("240.0.0.1", "private", None),
        ("2001:500:1::53", "public", None),
    ],
)
def test_enrich_ip(cmdb: Cmdb, ip: str, scope: str, network: str | None) -> None:
    out = EnrichIpTool(cmdb).run(IpArgs(ip=ip))
    assert isinstance(out, dict)
    assert out["scope"] == scope
    assert out["internal_network"] == network


def test_enrich_ip_invalid(cmdb: Cmdb) -> None:
    result = ToolBox([EnrichIpTool(cmdb)], max_calls=1).call("enrich_ip", {"ip": "999.1.1.1"})
    assert result.error == "not an IP address: '999.1.1.1'"


def test_enrich_domain(cmdb: Cmdb) -> None:
    out = EnrichDomainTool(cmdb).run(DomainArgs(domain="A1b2C3d4.Example.COM."))
    assert out == {
        "domain": "a1b2c3d4.example.com",
        "internal_domain": None,
        "label_count": 3,
        "longest_label": 8,
        "first_label_entropy": 3.0,
        "first_label_digit_ratio": 0.5,
    }
    internal = EnrichDomainTool(cmdb).run(DomainArgs(domain="dc01.pandalab.com"))
    assert isinstance(internal, dict)
    assert internal["internal_domain"] == "pandalab.com"


@pytest.mark.parametrize("domain", ["", "-bad.com", "a b.com", "a" * 64 + ".com", "x." * 130])
def test_enrich_domain_rejects_invalid_names(cmdb: Cmdb, domain: str) -> None:
    result = ToolBox([EnrichDomainTool(cmdb)], max_calls=1).call(
        "enrich_domain", {"domain": domain}
    )
    assert result.error is not None


def test_entropy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("abcd") == 2.0


@pytest.mark.parametrize("tool_cls", [AssetContextTool, EnrichIpTool, EnrichDomainTool])
def test_wrong_argument_type(cmdb: Cmdb, tool_cls: type[AssetContextTool]) -> None:
    with pytest.raises(ToolError, match="expects"):
        tool_cls(cmdb).run(ToolArgs())


def test_invalid_cmdb_file(tmp_path: Path) -> None:
    data = yaml.safe_load((REPO_ROOT / "lab/triage/cmdb.yaml").read_text(encoding="utf-8"))
    data["hosts"][0]["criticality"] = "extreme"
    path = tmp_path / "cmdb.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ToolError, match="invalid CMDB"):
        load_cmdb(path, 1_000_000)
    with pytest.raises(ToolError, match="file not found"):
        load_cmdb(tmp_path / "missing.yaml", 1_000_000)
