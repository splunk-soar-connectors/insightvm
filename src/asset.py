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

from soar_sdk.asset import AssetField, BaseAsset, FieldCategory


class Asset(BaseAsset):
    device: str = AssetField(
        description="IP or hostname", category=FieldCategory.CONNECTIVITY
    )
    port: int = AssetField(
        description="Port",
        default=3780,
        required=True,
        category=FieldCategory.CONNECTIVITY,
    )
    username: str = AssetField(
        description="Username", category=FieldCategory.CONNECTIVITY
    )
    password: str = AssetField(
        description="Password", sensitive=True, category=FieldCategory.CONNECTIVITY
    )
    site: int = AssetField(
        description="ID of site to ingest from", category=FieldCategory.INGEST
    )
    verify_server_cert: bool = AssetField(
        description="Verify server certificate",
        default=True,
        required=False,
        category=FieldCategory.CONNECTIVITY,
    )
