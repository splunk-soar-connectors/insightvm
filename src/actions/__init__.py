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

from soar_sdk.app import App

from . import (
    find_assets,
    get_asset_vulnerabilities,
    list_sites,
    make_request,
    on_poll,
    test_connectivity,
)


def register_actions(app: App) -> None:
    app.on_poll()(on_poll.on_poll)
    app.make_request()(make_request.make_request)
    app.test_connectivity()(test_connectivity.run_test_connectivity)
    app.register_action(
        action=list_sites.list_sites,
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=list_sites.ListSitesSummary,
    )
    # These handlers return ActionResult on failure. Their successful output models define the schema.
    app.register_action(
        action=find_assets.find_assets,
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=find_assets.FindAssetsSummary,
        output_class=find_assets.AssetOutput,
    )
    app.register_action(
        action=get_asset_vulnerabilities.get_asset_vulnerabilities,
        action_type="investigate",
        read_only=True,
        render_as="table",
        summary_type=get_asset_vulnerabilities.AssetVulnerabilitiesSummary,
        output_class=get_asset_vulnerabilities.VulnerabilityOutput,
    )
