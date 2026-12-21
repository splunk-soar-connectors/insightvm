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
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from .asset import Asset
from .client import get_object, get_resources, insightvm_client, require_site
from .make_request import make_request
from .outputs import AssetOutput, SiteOutput, VulnerabilityOutput
from .poll import on_poll


app = App(
    name="InsightVM",
    app_type="information",
    logo="logo_rapid1.svg",
    logo_dark="logo_rapid1_dark.svg",
    product_vendor="Rapid7",
    product_name="InsightVM",
    publisher="Splunk",
    appid="07ed44af-5de5-480a-90f5-5ea09a8077fb",
    fips_compliant=True,
    asset_cls=Asset,
)

app.on_poll()(on_poll)
app.make_request()(make_request)


@app.test_connectivity()
def test_connectivity(asset: Asset) -> None:
    """Check authentication with the InsightVM instance."""
    with insightvm_client(asset) as client:
        info = get_object(client, "/administration/info", method="GET")
        getLogger().progress(
            "Detected InsightVM version %s",
            info.get("version", {}).get("semantic", "Unknown"),
        )
        require_site(client, asset.site)


class ListSitesSummary(ActionOutput):
    num_sites: int = OutputField(example_values=[2])


@app.action(
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=ListSitesSummary,
)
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


@app.action(
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=FindAssetsSummary,
)
def find_assets(
    params: FindAssetsParams, soar: SOARClient[FindAssetsSummary], asset: Asset
) -> list[AssetOutput]:
    """Find assets on the InsightVM instance."""
    try:
        filters = json.loads(params.filters)
    except ValueError as error:
        raise ActionFailure(f"Error parsing filters: {error}") from error
    if params.match not in {"all", "any"}:
        raise ActionFailure("Select all or any for the match parameter.")
    payload = {"filters": filters, "match": params.match}
    with insightvm_client(asset) as client:
        assets = [
            AssetOutput.model_validate(item)
            for item in get_resources(
                client, "/assets/search", method="POST", json=payload
            )
        ]
    soar.set_summary(FindAssetsSummary(num_assets=len(assets)))
    soar.set_message(f"Num assets: {len(assets)}")
    return assets


class AssetVulnerabilitiesParams(Params):
    asset_id: int = Param(
        description="The identifier of the asset",
        cef_types=["insightvm asset id"],
        primary=True,
    )


class AssetVulnerabilitiesSummary(ActionOutput):
    number_of_vulnerabilities: int = OutputField(example_values=[403])


@app.action(
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=AssetVulnerabilitiesSummary,
)
def get_asset_vulnerabilities(
    params: AssetVulnerabilitiesParams,
    soar: SOARClient[AssetVulnerabilitiesSummary],
    asset: Asset,
) -> list[VulnerabilityOutput]:
    """Retrieve all vulnerability findings on an asset."""
    if params.asset_id <= 0:
        raise ActionFailure("Provide a positive integer for the asset ID.")
    with insightvm_client(asset) as client:
        vulnerabilities = [
            VulnerabilityOutput.model_validate(item | {"asset_id": params.asset_id})
            for item in get_resources(
                client, f"/assets/{params.asset_id}/vulnerabilities"
            )
        ]
    soar.set_summary(
        AssetVulnerabilitiesSummary(number_of_vulnerabilities=len(vulnerabilities))
    )
    soar.set_message(f"Number of vulnerabilities: {len(vulnerabilities)}")
    return vulnerabilities


if __name__ == "__main__":
    app.cli()
