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

from .asset import Asset
from .client import get_object, insightvm_client, require_site


def on_poll(params: OnPollParams, asset: Asset) -> Iterator[Container | Artifact]:
    """Ingest scan data from the InsightVM site configured on the asset."""
    with insightvm_client(asset) as client:
        require_site(client, asset.site)
        response = get_object(client, f"/sites/{asset.site}/scans", method="GET")

    manual = params.is_manual_poll()
    last_time = 0
    if not manual:
        state = asset.ingest_state
        if "last_time" not in state:
            legacy = state.backend.load_state()
            if isinstance(legacy, dict) and "last_time" in legacy:
                state["last_time"] = legacy["last_time"]
        last_time = state.get("last_time", 0)

    scans = response.get("resources", [])
    if isinstance(scans, dict):
        scans = [scans]
    count = 0
    latest = None
    for scan in scans:
        if manual and count >= params.container_count:
            break
        if scan.get("status") != "finished":
            continue
        try:
            scan_id = str(scan["id"])
            end_time = datetime.fromisoformat(
                scan["endTime"].replace("Z", "+00:00")
            ).timestamp()
        except (KeyError, TypeError, ValueError) as error:
            raise ActionFailure(
                f"Invalid scan {scan.get('id', 'unknown')}; checkpoint preserved for retry."
            ) from error
        if not manual and end_time < last_time:
            continue

        getLogger().progress("Ingesting scan %s", scan_id)
        yield Container(
            name=f"Scan ID {scan_id}",
            source_data_identifier=scan_id,
            description=f"Scan {scan_id} for Site {asset.site}",
        )
        yield Artifact(
            name="Scan Artifact",
            cef=scan.get("vulnerabilities"),
            type="scan",
            label="scan",
            source_data_identifier=scan_id,
            cef_types={"scanId": ["insightvm scan id"]},
        )
        count += 1
        latest = end_time if latest is None else max(latest, end_time)

    if not manual and latest is not None:
        # The SDK commits only after it has saved all yielded records.
        asset.ingest_state["last_time"] = latest
