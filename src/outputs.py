# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions

from pydantic import ConfigDict
from soar_sdk.action_results import ActionOutput, OutputField


class InsightVMOutput(ActionOutput):
    # Keep vendor response keys beyond the documented datapaths available to existing playbooks.
    model_config = ConfigDict(extra="allow")


class SiteLink(InsightVMOutput):
    href: str | None = OutputField(
        example_values=["https://help.rapid7.com/api/3/sites/1"]
    )
    rel: str | None = OutputField(example_values=["self"])


class SiteVulnerabilityCounts(InsightVMOutput):
    critical: int | None = OutputField(example_values=[360])
    moderate: int | None = OutputField(example_values=[617])
    severe: int | None = OutputField(example_values=[3060])
    total: int | None = OutputField(example_values=[4037])


class SiteOutput(InsightVMOutput):
    id: int | None = OutputField(example_values=[1], column_name="ID")
    name: str | None = OutputField(example_values=["Test"], column_name="Name")
    risk_score: float | None = OutputField(
        alias="riskScore", example_values=[1199460], column_name="Risk Score"
    )
    assets: int | None = OutputField(example_values=[10])
    description: str | None = OutputField(example_values=["test purpose"])
    importance: str | None = OutputField(example_values=["normal"])
    last_scan_time: str | None = OutputField(
        alias="lastScanTime", example_values=["2022-03-10T11:25:57.910Z"]
    )
    links: list[SiteLink] | None = None
    scan_engine: int | None = OutputField(alias="scanEngine", example_values=[3])
    scan_template: str | None = OutputField(
        alias="scanTemplate", example_values=["full-audit-without-web-spider"]
    )
    type: str | None = OutputField(example_values=["static"])
    vulnerabilities: SiteVulnerabilityCounts | None = None


class AssetAddress(InsightVMOutput):
    ip: str | None = OutputField(example_values=["10.1.10.10"])
    mac: str | None = OutputField(example_values=["00:00:00:AA:BB:CC"])


class AssetHistory(InsightVMOutput):
    date: str | None = OutputField(example_values=["2021-07-13T06:45:21.183Z"])
    scan_id: int | None = OutputField(alias="scanId", example_values=[1])
    type: str | None = OutputField(example_values=["SCAN"])
    version: int | None = OutputField(example_values=[1])


class AssetHostName(InsightVMOutput):
    name: str | None = OutputField(example_values=["10sh01"])
    source: str | None = OutputField(example_values=["other"])


class AssetIdentifier(InsightVMOutput):
    id: str | None = OutputField(
        example_values=["422A85E2-2FC6-B3A7-E71E-595E7AAAAAAA"]
    )
    source: str | None = OutputField(example_values=["dmidecode"])


class AssetLink(InsightVMOutput):
    href: str | None = OutputField(
        example_values=["https://help.rapid7.com/api/3/assets/1"]
    )
    rel: str | None = OutputField(example_values=["self"])


class OSFingerprint(InsightVMOutput):
    architecture: str | None = OutputField(example_values=["x86_64"])
    description: str | None = OutputField(example_values=["CentOS Linux 7.6.1810"])
    family: str | None = OutputField(example_values=["Linux"])
    id: int | None = OutputField(example_values=[1])
    product: str | None = OutputField(example_values=["Linux"])
    system_name: str | None = OutputField(
        alias="systemName", example_values=["CentOS Linux"]
    )
    type: str | None = OutputField(example_values=["General"])
    vendor: str | None = OutputField(example_values=["CentOS"])
    version: str | None = OutputField(example_values=["7.6.1810"])


class ServiceConfiguration(InsightVMOutput):
    name: str | None = OutputField(example_values=["ssh.algorithms.compression"])
    value: str | None = OutputField(example_values=["none,zlib@openssh.com"])


class ServiceLink(InsightVMOutput):
    href: str | None = OutputField(
        example_values=["https://help.rapid7.com/api/3/assets/1/services/tcp/22"]
    )
    rel: str | None = OutputField(example_values=["self"])


class Service(InsightVMOutput):
    configurations: list[ServiceConfiguration] | None = None
    family: str | None = OutputField(example_values=["OpenSSH"])
    links: list[ServiceLink] | None = None
    name: str | None = OutputField(example_values=["SSH"])
    port: int | None = OutputField(example_values=[22])
    product: str | None = OutputField(example_values=["OpenSSH"])
    protocol: str | None = OutputField(example_values=["tcp"])
    vendor: str | None = OutputField(example_values=["OpenBSD"])
    version: str | None = OutputField(example_values=["7.4"])


class Software(InsightVMOutput):
    description: str | None = OutputField(example_values=["Apache Log4j 1.2.17"])
    family: str | None = OutputField(example_values=["Java"])
    id: int | None = OutputField(example_values=[496])
    product: str | None = OutputField(example_values=["Log4j"])
    type: str | None = OutputField(example_values=["Middleware"])
    vendor: str | None = OutputField(example_values=["Apache"])
    version: str | None = OutputField(example_values=["1.2.17"])


class AssetUserGroup(InsightVMOutput):
    id: int | None = OutputField(example_values=[173])
    name: str | None = OutputField(example_values=["abrt"])


class AssetUser(InsightVMOutput):
    full_name: str | None = OutputField(alias="fullName", example_values=["adm"])
    id: int | None = OutputField(example_values=[173])
    name: str | None = OutputField(example_values=["abrt"])


class AssetVulnerabilityCounts(InsightVMOutput):
    critical: int | None = OutputField(example_values=[36])
    exploits: int | None = OutputField(example_values=[20])
    malware_kits: int | None = OutputField(alias="malwareKits", example_values=[0])
    moderate: int | None = OutputField(example_values=[62])
    severe: int | None = OutputField(example_values=[306])
    total: int | None = OutputField(example_values=[404])


class AssetOutput(InsightVMOutput):
    id: int | None = OutputField(
        example_values=[1], cef_types=["insightvm asset id"], column_name="ID"
    )
    host_name: str | None = OutputField(
        alias="hostName", example_values=["10sh01"], column_name="Host Name"
    )
    ip: str | None = OutputField(example_values=["10.1.10.10"], column_name="IP")
    mac: str | None = OutputField(
        example_values=["00:00:00:AA:AB:AA"], column_name="MAC"
    )
    risk_score: float | None = OutputField(
        alias="riskScore", example_values=[119945.9921875], column_name="Risk Score"
    )
    addresses: list[AssetAddress] | None = None
    assessed_for_policies: bool | None = OutputField(
        alias="assessedForPolicies", example_values=[False]
    )
    assessed_for_vulnerabilities: bool | None = OutputField(
        alias="assessedForVulnerabilities", example_values=[True]
    )
    history: list[AssetHistory] | None = None
    host_names: list[AssetHostName] | None = OutputField(alias="hostNames")
    ids: list[AssetIdentifier] | None = None
    links: list[AssetLink] | None = None
    os: str | None = OutputField(example_values=["CentOS Linux 7.6.1810"])
    os_fingerprint: OSFingerprint | None = OutputField(alias="osFingerprint")
    raw_risk_score: float | None = OutputField(
        alias="rawRiskScore", example_values=[119945.9921875]
    )
    services: list[Service] | None = None
    software: list[Software] | None = None
    type: str | None = OutputField(example_values=["guest"])
    user_groups: list[AssetUserGroup] | None = OutputField(alias="userGroups")
    users: list[AssetUser] | None = None
    vulnerabilities: AssetVulnerabilityCounts | None = None


class VulnerabilityLink(InsightVMOutput):
    href: str | None = None
    id: str | None = OutputField(example_values=["test-vulnerability"])
    rel: str | None = OutputField(example_values=["self"])


class VulnerabilityResult(InsightVMOutput):
    check_id: str | None = OutputField(alias="checkId")
    key: str | None = OutputField(example_values=["/lib/log4j-1.2.17.jar"])
    port: int | None = OutputField(example_values=[22])
    proof: str | None = OutputField(
        example_values=[
            "<p><p>Vulnerable software installed: Apache Log4j 1.2.17 (/lib/log4j-1.2.17.jar)</p></p>"
        ]
    )
    protocol: str | None = OutputField(example_values=["tcp"])
    since: str | None = OutputField(example_values=["2022-03-10T11:25:22.979Z"])
    status: str | None = OutputField(example_values=["vulnerable-version"])


class VulnerabilityOutput(InsightVMOutput):
    asset_id: int | None = OutputField(
        example_values=[1], cef_types=["insightvm asset id"], column_name="Asset ID"
    )
    id: str | None = OutputField(column_name="Vulnerability ID")
    instances: int | None = OutputField(example_values=[2], column_name="Instances")
    status: str | None = OutputField(
        example_values=["vulnerable"], column_name="Status"
    )
    links: list[VulnerabilityLink] | None = None
    results: list[VulnerabilityResult] | None = None
    since: str | None = OutputField(example_values=["2022-03-10T11:25:22.979Z"])
