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
import re
from typing import ClassVar
from urllib.parse import unquote, urlsplit

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from ..asset import Asset
from ..client import API_PREFIX, DEFAULT_TIMEOUT, insightvm_client


HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
PROTECTED_HEADERS = {
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "host",
    "proxy-authorization",
    "transfer-encoding",
}


class InsightVMMakeRequestParams(MakeRequestParams):
    # TLS verification is controlled by the asset's verify_server_cert setting.
    verify_ssl: ClassVar[None] = None


def _endpoint(value: str) -> tuple[str, str]:
    try:
        url = urlsplit(value)
        path = unquote(url.path)
    except ValueError as error:
        raise ActionFailure(
            "Provide an InsightVM API path such as /scan_engines."
        ) from error
    if (
        url.scheme
        or url.netloc
        or "#" in value
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
        or any(char in path for char in ("\\", "%", "?", "#"))
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
        or not path.startswith("/")
        or "//" in path
        or any(part in {".", ".."} for part in path.split("/"))
    ):
        raise ActionFailure("Provide an InsightVM API path such as /scan_engines.")
    endpoint = (
        url.path if url.path.startswith(API_PREFIX + "/") else API_PREFIX + url.path
    )
    return endpoint, url.query


def _headers(value: str | None) -> httpx2.Headers:
    headers = httpx2.Headers({"Accept": "application/json"})
    if not value:
        return headers
    try:
        supplied = json.loads(value)
    except ValueError as error:
        raise ActionFailure(
            "Headers must be a JSON object of header names and string values."
        ) from error
    if not isinstance(supplied, dict) or any(
        not isinstance(item, str) for item in supplied.values()
    ):
        raise ActionFailure(
            "Headers must be a JSON object of header names and string values."
        )
    if PROTECTED_HEADERS.intersection(name.lower() for name in supplied):
        raise ActionFailure(
            "The connector manages authentication, routing, and framing headers."
        )
    if any(
        not HEADER_NAME.fullmatch(name)
        or header_value != header_value.strip(" \t")
        or any(char != "\t" and not " " <= char <= "~" for char in header_value)
        for name, header_value in supplied.items()
    ):
        raise ActionFailure(
            "Provide valid HTTP header names and ASCII values without control characters."
        )
    headers.update(supplied)
    return headers


def make_request(params: InsightVMMakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Call a relative InsightVM Security Console API v3 path and return the vendor HTTP status and body."""
    endpoint, endpoint_query = _endpoint(params.endpoint)
    method = params.http_method.upper()
    if method not in METHODS:
        raise ActionFailure("Select a supported HTTP method.")
    timeout = DEFAULT_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be greater than zero.")
    headers = _headers(params.headers)
    query = httpx2.QueryParams(endpoint_query).multi_items()
    if supplied_query := params.query_parameters:
        if supplied_query.lstrip().startswith(("{", "[")):
            try:
                supplied_query = json.loads(supplied_query)
            except ValueError as error:
                raise ActionFailure(
                    "Query parameters must be a JSON object or URL query string."
                ) from error
            if not isinstance(supplied_query, dict):
                raise ActionFailure(
                    "Query parameters must be a JSON object or URL query string."
                )
        query.extend(httpx2.QueryParams(supplied_query).multi_items())

    if params.body is not None:
        headers.setdefault("Content-Type", "application/json")
    with insightvm_client(asset, timeout=timeout) as client:
        response = client.request(
            method, endpoint, params=query, headers=headers, content=params.body
        )
    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )
