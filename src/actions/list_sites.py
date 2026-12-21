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

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.params import Params

from ..asset import Asset
from ..client import get_resources, insightvm_client
from ._common import InsightVMOutput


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


class ListSitesSummary(ActionOutput):
    num_sites: int = OutputField(example_values=[2])


def list_sites(
    params: Params, soar: SOARClient[ListSitesSummary], asset: Asset
) -> list[SiteOutput]:
    """List all sites found on the InsightVM instance."""
    with insightvm_client(asset) as client:
        sites = [
            SiteOutput.model_validate(site) for site in get_resources(client, "/sites")
        ]
    soar.set_summary(ListSitesSummary(num_sites=len(sites)))
    soar.set_message(f"Num sites: {len(sites)}")
    return sites
