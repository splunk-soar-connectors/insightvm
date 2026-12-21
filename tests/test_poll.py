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

from contextlib import contextmanager
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.asset_state import AssetState
from soar_sdk.params import OnPollParams

from src.app import app
from src.asset import Asset


@pytest.fixture
def poll_run(monkeypatch):
    backend = Mock(load_state=Mock(return_value={"last_time": 25}))
    asset = Asset(device="console.example", username="user", password="", site=1)
    asset._ingest_state = AssetState(backend, "ingest", "1", encrypted=False)
    monkeypatch.setattr(app, "_asset", asset, raising=False)

    save_container = Mock(return_value=(True, "Saved", 42))
    save_artifacts = Mock(return_value=(True, "Saved", []))
    add_result = Mock()
    monkeypatch.setattr(app.actions_manager, "save_container", save_container)
    monkeypatch.setattr(app.actions_manager, "save_artifacts", save_artifacts)
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)

    pages = {
        0: [{"id": 7, "status": "finished", "endTime": "1970-01-01T00:00:20Z"}],
        1: [
            {
                "id": 8,
                "status": "finished",
                "endTime": "1970-01-01T00:00:40Z",
                "vulnerabilities": {"total": 2},
            }
        ],
    }
    requested_pages = []

    def vendor(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/3/sites":
            return httpx2.Response(200, json={"resources": [{"id": 1}]})
        assert request.url.path == "/api/3/sites/1/scans"
        page = int(request.url.params["page"])
        requested_pages.append(page)
        if pages[page] is None:
            return httpx2.Response(503, json={"message": "Try later"})
        return httpx2.Response(
            200, json={"resources": pages[page], "page": {"totalPages": 2}}
        )

    @contextmanager
    def client(_asset):
        with httpx2.Client(
            base_url="https://console.example", transport=httpx2.MockTransport(vendor)
        ) as session:
            yield session

    monkeypatch.setattr("src.actions.on_poll.insightvm_client", client)

    def run(params):
        return app.get_actions()["on_poll"](params)

    return (
        run,
        pages,
        requested_pages,
        backend,
        save_container,
        save_artifacts,
        add_result,
    )


def test_scheduled_poll_paginates_after_legacy_checkpoint(poll_run):
    run, _, requested_pages, backend, save_container, save_artifacts, _ = poll_run

    assert run(OnPollParams())
    assert requested_pages == [0, 1]
    assert save_container.call_args.args[0]["source_data_identifier"] == "8"
    assert save_artifacts.call_args.args[0][0]["cef"] == {"total": 2}
    assert save_artifacts.call_args.args[0][0]["container_id"] == 42
    assert backend.save_state.call_args.args[0]["ingest"]["last_time"] == 40


def test_manual_poll_limit_stops_before_another_page(poll_run):
    run, _, requested_pages, backend, save_container, _, _ = poll_run

    assert run(OnPollParams(container_count=1))
    assert requested_pages == [0]
    assert save_container.call_args.args[0]["source_data_identifier"] == "7"
    assert backend.save_state.call_args.args[0]["ingest"] == {}


@pytest.mark.parametrize(
    ("second_page", "expected_message"),
    [
        ([{"id": 9, "status": "finished", "endTime": None}], "Invalid scan 9"),
        (None, "InsightVM returned HTTP 503"),
    ],
)
def test_later_scan_failure_leaves_checkpoint_and_container_store_intact(
    poll_run, second_page, expected_message
):
    run, pages, requested_pages, backend, save_container, save_artifacts, add_result = (
        poll_run
    )
    pages[0][0]["endTime"] = "1970-01-01T00:00:30Z"
    pages[1] = second_page

    assert not run(OnPollParams())
    assert requested_pages == [0, 1]
    backend.save_state.assert_not_called()
    save_container.assert_not_called()
    save_artifacts.assert_not_called()
    assert expected_message in add_result.call_args.args[0].get_message()


def test_artifact_save_failure_does_not_advance_checkpoint(poll_run):
    run, _, requested_pages, backend, save_container, save_artifacts, add_result = (
        poll_run
    )
    save_artifacts.return_value = (False, "Save failed", [])

    assert not run(OnPollParams())
    assert requested_pages == [0, 1]
    save_container.assert_called_once()
    backend.save_state.assert_not_called()
    assert "Failed to save artifacts" in add_result.call_args.args[0].get_message()
