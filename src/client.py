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
from contextlib import contextmanager
from typing import Any

import httpx2
from soar_sdk.exceptions import ActionFailure

from .asset import Asset


API_PREFIX = "/api/3"
DEFAULT_TIMEOUT = 30
PAGE_SIZE = 10
MAX_PAGES = 1000
BAD_SITE = "The given site could not be found on the InsightVM server"


@contextmanager
def insightvm_client(
    asset: Asset, timeout: int = DEFAULT_TIMEOUT
) -> Iterator[httpx2.Client]:
    host = asset.device.removeprefix("[").removesuffix("]")
    try:
        base_url = httpx2.URL(scheme="https", host=host, port=asset.port)
        if (
            not host
            or base_url.host.casefold() != host.casefold()
            or not base_url.is_absolute_url
        ):
            raise ValueError("Invalid host")
    except (httpx2.InvalidURL, ValueError) as error:
        raise ActionFailure(
            "Configure a valid InsightVM hostname or IP address and port."
        ) from error
    try:
        with httpx2.Client(
            base_url=base_url,
            auth=httpx2.BasicAuth(asset.username, asset.password),
            verify=asset.verify_server_cert,
            timeout=timeout,
            follow_redirects=False,
        ) as client:
            yield client
    except httpx2.RequestError as error:
        raise ActionFailure(f"Error connecting to InsightVM: {error}") from error


def get_object(client: httpx2.Client, endpoint: str, **kwargs: Any) -> dict[str, Any]:
    response = client.request(url=API_PREFIX + endpoint, **kwargs)
    if not response.is_success:
        try:
            error = response.json()
        except ValueError:
            error = None
        detail = error.get("message") if isinstance(error, dict) else None
        raise ActionFailure(
            f"InsightVM returned HTTP {response.status_code}: {detail or response.reason_phrase}"
        )
    try:
        data = response.json()
    except ValueError as error:
        raise ActionFailure("Unable to parse the InsightVM JSON response.") from error
    if not isinstance(data, dict):
        raise ActionFailure("Expected a JSON object in the InsightVM response.")
    return data


def get_resources(
    client: httpx2.Client,
    endpoint: str,
    method: str = "GET",
    *,
    allow_single_resource: bool = False,
    **kwargs: Any,
) -> Iterator[dict[str, Any]]:
    seen = 0
    for page in range(MAX_PAGES):
        response = get_object(
            client,
            endpoint,
            method=method,
            params={"page": page, "size": PAGE_SIZE},
            **kwargs,
        )
        resources = response.get("resources", [])
        if allow_single_resource and isinstance(resources, dict):
            resources = [resources]
        if not isinstance(resources, list) or any(
            not isinstance(item, dict) for item in resources
        ):
            raise ActionFailure(
                "Expected a list of resources in the InsightVM response."
            )
        yield from resources
        seen += len(resources)
        pagination = response.get("page") or {}
        if not isinstance(pagination, dict):
            raise ActionFailure("Expected pagination metadata from InsightVM.")
        total_pages = pagination.get("totalPages")
        total_resources = pagination.get("totalResources")
        if isinstance(total_pages, int):
            if page + 1 >= total_pages:
                return
        elif isinstance(total_resources, int):
            if seen >= total_resources:
                return
        elif len(resources) < PAGE_SIZE:
            return
    raise ActionFailure(f"Stopped pagination after the maximum of {MAX_PAGES} pages")


def require_site(client: httpx2.Client, site_id: int) -> None:
    if not any(site.get("id") == site_id for site in get_resources(client, "/sites")):
        raise ActionFailure(BAD_SITE)
