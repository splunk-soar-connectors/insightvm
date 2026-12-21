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
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import get_resources, insightvm_client
from ._common import InsightVMOutput, failed_investigation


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


class AssetVulnerabilitiesParams(Params):
    asset_id: int = Param(
        description="The identifier of the asset",
        cef_types=["insightvm asset id"],
        primary=True,
    )


class AssetVulnerabilitiesSummary(ActionOutput):
    number_of_vulnerabilities: int = OutputField(example_values=[403])


def get_asset_vulnerabilities(
    params: AssetVulnerabilitiesParams,
    soar: SOARClient[AssetVulnerabilitiesSummary],
    asset: Asset,
):
    """Retrieve all vulnerability findings on an asset."""
    if params.asset_id <= 0:
        return failed_investigation(
            "get asset vulnerabilities",
            params,
            "Provide a positive integer for the asset ID.",
        )
    try:
        with insightvm_client(asset) as client:
            vulnerabilities = [
                VulnerabilityOutput.model_validate(item | {"asset_id": params.asset_id})
                for item in get_resources(
                    client, f"/assets/{params.asset_id}/vulnerabilities"
                )
            ]
    except ActionFailure as error:
        return failed_investigation("get asset vulnerabilities", params, error.message)
    soar.set_summary(
        AssetVulnerabilitiesSummary(number_of_vulnerabilities=len(vulnerabilities))
    )
    soar.set_message(f"Number of vulnerabilities: {len(vulnerabilities)}")
    return vulnerabilities
