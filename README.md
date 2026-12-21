# InsightVM

Publisher: Splunk <br>
Connector Version: 4.0.1 <br>
Product Vendor: Rapid7 <br>
Product Name: InsightVM <br>
Minimum Product Version: 7.0.0

This app integrates with Rapid7 InsightVM (formerly Nexpose) to ingest scan data and perform investigative actions

### Note:

- For version 3.0.0: artifacts ingested during 'on poll' have changed and data paths for the 'list
  sites' action have also changed due to underlying API changes. Thus, It is recommended that
  users update their playbooks accordingly.

### Configuration variables

This table lists the configuration variables required to operate InsightVM. These variables are specified when configuring a InsightVM asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**device** | required | string | IP or hostname |
**port** | required | numeric | Port |
**username** | required | string | Username |
**password** | required | password | Password |
**site** | required | numeric | ID of site to ingest from |
**verify_server_cert** | optional | boolean | Verify server certificate |

### Supported Actions

[on poll](#action-on-poll) - Ingest scan data from the InsightVM site configured on the asset. <br>
[make request](#action-make-request) - Call a relative InsightVM Security Console API v3 endpoint, for example /scan_engines. <br>
[test connectivity](#action-test-connectivity) - Check authentication with the InsightVM instance. <br>
[list sites](#action-list-sites) - List all sites found on the InsightVM instance. <br>
[find assets](#action-find-assets) - Find assets on the InsightVM instance. <br>
[get asset vulnerabilities](#action-get-asset-vulnerabilities) - Retrieve all vulnerability findings on an asset.

## action: 'on poll'

Ingest scan data from the InsightVM site configured on the asset.

Type: **ingest** <br>
Read only: **True**

Callback action for the on_poll ingest functionality

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**start_time** | optional | Start of time range, in epoch time (milliseconds). | numeric | |
**end_time** | optional | End of time range, in epoch time (milliseconds). | numeric | |
**container_count** | optional | Maximum number of container records to query for. | numeric | |
**artifact_count** | optional | Maximum number of artifact records to query for. | numeric | |
**container_id** | optional | Comma-separated list of container IDs to limit the ingestion to. | string | |

#### Action Output

No Output

## action: 'make request'

Call a relative InsightVM Security Console API v3 endpoint, for example /scan_engines.

Type: **generic** <br>
Read only: **False**

'make request' action for the app. Used to handle arbitrary HTTP requests with the app's asset

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | The HTTP method to use for the request. | string | |
**endpoint** | required | The endpoint to send the request to. | string | |
**headers** | optional | The headers to send with the request (JSON object). An example is {'Content-Type': 'application/json'} | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | The body to send with the request (JSON object). An example is {'key': 'value', 'key2': 'value2'} | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Inherited from the InsightVM asset configuration. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'test connectivity'

Check authentication with the InsightVM instance.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'list sites'

List all sites found on the InsightVM instance.

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.data.\*.id | numeric | | 1 |
action_result.data.\*.name | string | | Test |
action_result.data.\*.riskScore | numeric | | 1199460 |
action_result.data.\*.assets | numeric | | 10 |
action_result.data.\*.description | string | | test purpose |
action_result.data.\*.importance | string | | normal |
action_result.data.\*.lastScanTime | string | | 2022-03-10T11:25:57.910Z |
action_result.data.\*.links.\*.href | string | | https://help.rapid7.com/api/3/sites/1 |
action_result.data.\*.links.\*.rel | string | | self |
action_result.data.\*.scanEngine | numeric | | 3 |
action_result.data.\*.scanTemplate | string | | full-audit-without-web-spider |
action_result.data.\*.type | string | | static |
action_result.data.\*.vulnerabilities.critical | numeric | | 360 |
action_result.data.\*.vulnerabilities.moderate | numeric | | 617 |
action_result.data.\*.vulnerabilities.severe | numeric | | 3060 |
action_result.data.\*.vulnerabilities.total | numeric | | 4037 |
action_result.summary.num_sites | numeric | | 2 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'find assets'

Find assets on the InsightVM instance.

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**filters** | required | Filters used to match assets | string | |
**match** | required | Operator to determine how to match filters | string | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.filters | string | | |
action_result.parameter.match | string | | |
action_result.data.\*.id | numeric | `insightvm asset id` | 1 |
action_result.data.\*.hostName | string | | 10sh01 |
action_result.data.\*.ip | string | | 10.1.10.10 |
action_result.data.\*.mac | string | | 00:00:00:AA:AB:AA |
action_result.data.\*.riskScore | numeric | | 119945.9921875 |
action_result.data.\*.addresses.\*.ip | string | | 10.1.10.10 |
action_result.data.\*.addresses.\*.mac | string | | 00:00:00:AA:BB:CC |
action_result.data.\*.assessedForPolicies | boolean | | True False |
action_result.data.\*.assessedForVulnerabilities | boolean | | True False |
action_result.data.\*.history.\*.date | string | | 2021-07-13T06:45:21.183Z |
action_result.data.\*.history.\*.scanId | numeric | | 1 |
action_result.data.\*.history.\*.type | string | | SCAN |
action_result.data.\*.history.\*.version | numeric | | 1 |
action_result.data.\*.hostNames.\*.name | string | | 10sh01 |
action_result.data.\*.hostNames.\*.source | string | | other |
action_result.data.\*.ids.\*.id | string | | 422A85E2-2FC6-B3A7-E71E-595E7AAAAAAA |
action_result.data.\*.ids.\*.source | string | | dmidecode |
action_result.data.\*.links.\*.href | string | | https://help.rapid7.com/api/3/assets/1 |
action_result.data.\*.links.\*.rel | string | | self |
action_result.data.\*.os | string | | CentOS Linux 7.6.1810 |
action_result.data.\*.osFingerprint.architecture | string | | x86_64 |
action_result.data.\*.osFingerprint.description | string | | CentOS Linux 7.6.1810 |
action_result.data.\*.osFingerprint.family | string | | Linux |
action_result.data.\*.osFingerprint.id | numeric | | 1 |
action_result.data.\*.osFingerprint.product | string | | Linux |
action_result.data.\*.osFingerprint.systemName | string | | CentOS Linux |
action_result.data.\*.osFingerprint.type | string | | General |
action_result.data.\*.osFingerprint.vendor | string | | CentOS |
action_result.data.\*.osFingerprint.version | string | | 7.6.1810 |
action_result.data.\*.rawRiskScore | numeric | | 119945.9921875 |
action_result.data.\*.services.\*.configurations.\*.name | string | | ssh.algorithms.compression |
action_result.data.\*.services.\*.configurations.\*.value | string | | none,zlib@openssh.com |
action_result.data.\*.services.\*.family | string | | OpenSSH |
action_result.data.\*.services.\*.links.\*.href | string | | https://help.rapid7.com/api/3/assets/1/services/tcp/22 |
action_result.data.\*.services.\*.links.\*.rel | string | | self |
action_result.data.\*.services.\*.name | string | | SSH |
action_result.data.\*.services.\*.port | numeric | | 22 |
action_result.data.\*.services.\*.product | string | | OpenSSH |
action_result.data.\*.services.\*.protocol | string | | tcp |
action_result.data.\*.services.\*.vendor | string | | OpenBSD |
action_result.data.\*.services.\*.version | string | | 7.4 |
action_result.data.\*.software.\*.description | string | | Apache Log4j 1.2.17 |
action_result.data.\*.software.\*.family | string | | Java |
action_result.data.\*.software.\*.id | numeric | | 496 |
action_result.data.\*.software.\*.product | string | | Log4j |
action_result.data.\*.software.\*.type | string | | Middleware |
action_result.data.\*.software.\*.vendor | string | | Apache |
action_result.data.\*.software.\*.version | string | | 1.2.17 |
action_result.data.\*.type | string | | guest |
action_result.data.\*.userGroups.\*.id | numeric | | 173 |
action_result.data.\*.userGroups.\*.name | string | | abrt |
action_result.data.\*.users.\*.fullName | string | | adm |
action_result.data.\*.users.\*.id | numeric | | 173 |
action_result.data.\*.users.\*.name | string | | abrt |
action_result.data.\*.vulnerabilities.critical | numeric | | 36 |
action_result.data.\*.vulnerabilities.exploits | numeric | | 20 |
action_result.data.\*.vulnerabilities.malwareKits | numeric | | 0 |
action_result.data.\*.vulnerabilities.moderate | numeric | | 62 |
action_result.data.\*.vulnerabilities.severe | numeric | | 306 |
action_result.data.\*.vulnerabilities.total | numeric | | 404 |
action_result.summary.num_assets | numeric | | 2 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'get asset vulnerabilities'

Retrieve all vulnerability findings on an asset.

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**asset_id** | required | The identifier of the asset | numeric | `insightvm asset id` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.asset_id | numeric | `insightvm asset id` | |
action_result.data.\*.asset_id | numeric | `insightvm asset id` | 1 |
action_result.data.\*.id | string | | |
action_result.data.\*.instances | numeric | | 2 |
action_result.data.\*.status | string | | vulnerable |
action_result.data.\*.links.\*.href | string | | |
action_result.data.\*.links.\*.id | string | | test-vulnerability |
action_result.data.\*.links.\*.rel | string | | self |
action_result.data.\*.results.\*.checkId | string | | |
action_result.data.\*.results.\*.key | string | | /lib/log4j-1.2.17.jar |
action_result.data.\*.results.\*.port | numeric | | 22 |
action_result.data.\*.results.\*.proof | string | | <p><p>Vulnerable software installed: Apache Log4j 1.2.17 (/lib/log4j-1.2.17.jar)</p></p> |
action_result.data.\*.results.\*.protocol | string | | tcp |
action_result.data.\*.results.\*.since | string | | 2022-03-10T11:25:22.979Z |
action_result.data.\*.results.\*.status | string | | vulnerable-version |
action_result.data.\*.since | string | | 2022-03-10T11:25:22.979Z |
action_result.summary.number_of_vulnerabilities | numeric | | 403 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
