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

from soar_sdk.logging import getLogger

from ..asset import Asset
from ..client import get_object, insightvm_client, require_site


def run_test_connectivity(asset: Asset) -> None:
    """Check authentication with the InsightVM instance."""
    with insightvm_client(asset) as client:
        info = get_object(client, "/administration/info", method="GET")
        getLogger().progress(
            "Detected InsightVM version %s",
            info.get("version", {}).get("semantic", "Unknown"),
        )
        require_site(client, asset.site)
