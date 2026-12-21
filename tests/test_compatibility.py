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

from copy import deepcopy


import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src.client import get_resources
from src.make_request import _endpoint
from src.outputs import AssetOutput, VulnerabilityOutput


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
