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

from collections.abc import Iterator
from datetime import datetime

from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.models.artifact import Artifact
from soar_sdk.models.container import Container
from soar_sdk.params import OnPollParams

from ..asset import Asset
from ..client import get_resources, insightvm_client, require_site


def on_poll(params: OnPollParams, asset: Asset) -> Iterator[Container | Artifact]:
    """Ingest scan data from the InsightVM site configured on the asset."""
    manual_limit = params.container_count if params.is_manual_poll() else None
    if manual_limit is not None and manual_limit < 0:
        raise ActionFailure("Container count must be non-negative.")
    manual = manual_limit is not None
    last_time = 0
    if not manual:
        state = asset.ingest_state
        if "last_time" not in state:
            legacy = state.backend.load_state()
            if isinstance(legacy, dict) and "last_time" in legacy:
                state["last_time"] = legacy["last_time"]
        last_time = state.get("last_time", 0)

    pending: list[tuple[Container, Artifact]] = []
    latest = None
    with insightvm_client(asset) as client:
        require_site(client, asset.site)
        for scan in get_resources(
            client, f"/sites/{asset.site}/scans", allow_single_resource=True
        ):
            try:
                if scan["status"] != "finished":
                    continue
                if scan["id"] is None or scan["id"] == "":
                    raise ValueError("Missing scan ID")
                scan_id = str(scan["id"])
                if not isinstance(scan["endTime"], str):
                    raise ValueError("Missing scan end time")
                finished_at = datetime.fromisoformat(
                    scan["endTime"].replace("Z", "+00:00")
                )
                if finished_at.tzinfo is None:
                    raise ValueError("Scan end time has no time zone")
                end_time = finished_at.timestamp()
                if not manual and end_time < last_time:
                    continue
                container = Container(
                    name=f"Scan ID {scan_id}",
                    source_data_identifier=scan_id,
                    description=f"Scan {scan_id} for Site {asset.site}",
                )
                artifact = Artifact(
                    name="Scan Artifact",
                    cef=scan.get("vulnerabilities"),
                    type="scan",
                    label="scan",
                    source_data_identifier=scan_id,
                    cef_types={"scanId": ["insightvm scan id"]},
                )
            except (KeyError, TypeError, ValueError) as error:
                raise ActionFailure(
                    f"Invalid scan {scan.get('id', 'unknown')}; checkpoint preserved for retry."
                ) from error

            pending.append((container, artifact))
            latest = end_time if latest is None else max(latest, end_time)
            if manual_limit is not None and len(pending) >= manual_limit:
                break

    # Validate the selected scans before emitting containers. An exception
    # while yielding would discard the SDK's pending artifact for the last container.
    for container, artifact in pending:
        getLogger().progress("Ingesting %s", container.name)
        yield container
        yield artifact

    if not manual and latest is not None:
        # The SDK commits only after it has saved all yielded records.
        asset.ingest_state["last_time"] = latest
