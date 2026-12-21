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

from contextlib import nullcontext
from copy import deepcopy
import json
from unittest.mock import Mock


import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src.app import app
from src.asset import Asset
from src.client import get_resources
from src.actions.make_request import InsightVMMakeRequestParams, _endpoint
from src.actions.find_assets import AssetOutput
from src.actions.get_asset_vulnerabilities import VulnerabilityOutput


def test_output_models_keep_playbook_keys_and_extra_vendor_fields():
    payload = {
        "id": 3,
        "hostName": "asset",
        "services": [{"port": 22, "vendorExtra": "value"}],
    }
    output = AssetOutput.model_validate(deepcopy(payload)).model_dump(
        by_alias=True, exclude_none=True
    )
    assert output == payload
    assert VulnerabilityOutput(asset_id=3).model_dump(by_alias=True)["asset_id"] == 3


def test_pagination_returns_last_page_and_forwards_the_search_payload():
    accessed = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/3/assets/search"
        assert request.content == b'{"match":"all"}'
        page = int(request.url.params["page"])
        accessed.append(page)
        start = page * 10
        return httpx2.Response(
            200,
            json={
                "resources": [{"id": i} for i in range(start, start + 10)],
                "page": {"totalPages": 2},
            },
        )

    with httpx2.Client(
        base_url="https://insightvm.example",
        transport=httpx2.MockTransport(handle_request),
    ) as client:
        assets = list(
            get_resources(
                client, "/assets/search", method="POST", json={"match": "all"}
            )
        )

    assert [asset["id"] for asset in assets] == list(range(20))
    assert accessed == [0, 1]


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://other.example/api/3/sites",
        "//other.example/api/3/sites",
        "/../administration",
        "/%2e%2e/administration",
        "/%252e%252e/administration",
        "/scan_engines#fragment",
    ],
)
def test_make_request_rejects_paths_that_can_escape_the_api(endpoint):
    with pytest.raises(ActionFailure, match="Provide an InsightVM API path"):
        _endpoint(endpoint)


@pytest.mark.parametrize(
    "endpoint", ["/scan_engines?page=1", "/api/3/scan_engines?page=1"]
)
def test_make_request_resolves_paths_within_api_v3(endpoint):
    assert _endpoint(endpoint) == ("/api/3/scan_engines", "page=1")


def test_pagination_honors_legacy_total_resources_on_full_last_page():
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        assert request.url.params["page"] == "0"
        return httpx2.Response(
            200,
            json={
                "resources": [{"id": i} for i in range(10)],
                "page": {"totalResources": 10},
            },
        )

    with httpx2.Client(
        base_url="https://console.example",
        transport=httpx2.MockTransport(handle_request),
    ) as client:
        assert len(list(get_resources(client, "/sites"))) == 10


@pytest.mark.parametrize(
    "headers",
    [{"X-Test": "snowman ☃"}, {"Invalid Name": "value"}, {"X-Test": "line\nline"}],
)
def test_make_request_reports_invalid_headers_before_transport(monkeypatch, headers):
    connect = Mock()
    add_result = Mock()
    monkeypatch.setattr("src.actions.make_request.insightvm_client", connect)
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)
    asset = Asset(device="console.example", username="user", password="", site=1)
    params = InsightVMMakeRequestParams(
        http_method="GET", endpoint="/sites", headers=json.dumps(headers)
    )

    assert not app.get_actions()["make_request"](params, asset=asset)
    connect.assert_not_called()
    assert (
        "Provide valid HTTP header names" in add_result.call_args.args[0].get_message()
    )


@pytest.mark.parametrize(
    ("action", "inputs", "failure_message", "calls_vendor"),
    [
        (
            "find_assets",
            {"filters": "broken JSON", "match": "any"},
            "Error parsing filters",
            False,
        ),
        (
            "find_assets",
            {"filters": "[]", "match": "any"},
            "Vendor request failed",
            True,
        ),
        (
            "get_asset_vulnerabilities",
            {"asset_id": 0},
            "Provide a positive integer",
            False,
        ),
        ("get_asset_vulnerabilities", {"asset_id": 8}, "Vendor request failed", True),
    ],
)
def test_investigation_failure_preserves_parameters(
    monkeypatch, action, inputs, failure_message, calls_vendor
):
    add_result = Mock()
    request = Mock(side_effect=ActionFailure("Vendor request failed"))
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)
    monkeypatch.setattr(
        f"src.actions.{action}.insightvm_client", Mock(return_value=nullcontext())
    )
    monkeypatch.setattr(f"src.actions.{action}.get_resources", request)
    asset = Asset(device="console.example", username="user", password="", site=1)
    handler = app.get_actions()[action]

    assert not handler(handler.params_class.model_validate(inputs), asset=asset)
    assert request.called == calls_vendor
    result = add_result.call_args.args[0]
    assert failure_message in result.get_message()
    assert result.get_param() == inputs
    assert result.get_data() == []
