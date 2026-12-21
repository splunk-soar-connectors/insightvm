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

import json

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_resources, insightvm_client
from ._common import InsightVMOutput, failed_investigation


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


class FindAssetsParams(Params):
    filters: str = Param(description="Filters used to match assets")
    match: str = Param(
        description="Operator to determine how to match filters",
        default="all",
        required=True,
        value_list=["all", "any"],
    )


class FindAssetsSummary(ActionOutput):
    num_assets: int = OutputField(example_values=[2])


def find_assets(
    params: FindAssetsParams, soar: SOARClient[FindAssetsSummary], asset: Asset
):
    """Find assets on the InsightVM instance."""
    try:
        filters = json.loads(params.filters)
    except ValueError as error:
        return failed_investigation(
            "find assets", params, f"Error parsing filters: {error}"
        )
    if params.match not in {"all", "any"}:
        return failed_investigation(
            "find assets", params, "Select all or any for the match parameter."
        )

    payload = {"filters": filters, "match": params.match}
    try:
        with insightvm_client(asset) as client:
            assets = [
                AssetOutput.model_validate(item)
                for item in get_resources(
                    client, "/assets/search", method="POST", json=payload
                )
            ]
    except ActionFailure as error:
        return failed_investigation("find assets", params, error.message)
    soar.set_summary(FindAssetsSummary(num_assets=len(assets)))
    soar.set_message(f"Num assets: {len(assets)}")
    return assets
