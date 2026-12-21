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

from .actions import register_actions
from .asset import Asset


app = App(
    name="InsightVM",
    app_type="information",
    logo="logo_rapid1.svg",
    logo_dark="logo_rapid1_dark.svg",
    product_vendor="Rapid7",
    product_name="InsightVM",
    publisher="Splunk",
    appid="07ed44af-5de5-480a-90f5-5ea09a8077fb",
    fips_compliant=True,
    asset_cls=Asset,
)

register_actions(app)


if __name__ == "__main__":
    app.cli()
