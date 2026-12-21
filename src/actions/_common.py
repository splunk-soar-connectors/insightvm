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

from pydantic import ConfigDict
from soar_sdk.action_results import ActionOutput, ActionResult
from soar_sdk.params import Params


class InsightVMOutput(ActionOutput):
    # Keep vendor response keys beyond the documented datapaths available to existing playbooks.
    model_config = ConfigDict(extra="allow")


def failed_investigation(
    action_name: str, params: Params, message: str
) -> ActionResult:
    return ActionResult(
        status=False,
        message=f"Action failure in {action_name}: {message}",
        param=params.model_dump(),
    )
