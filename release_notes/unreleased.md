**Unreleased**

* Migrated InsightVM to Splunk SOAR SDK 10. The app now requires Splunk SOAR 7.0.0 or later and supports Python 3.13 and 3.15.
* Preserved the existing action identifiers, investigation parameters, and vendor result datapaths. Undeclared vendor fields are passed through. Modeled fields absent from a vendor response may appear as null.
* Added the `make request` action for relative Security Console API v3 paths such as `/scan_engines` and `/scan_templates`. It uses the asset's Basic authentication and TLS settings.
* The vulnerability results table now reads the Asset ID from `action_result.data.*.asset_id`. Existing playbooks can still use `action_result.parameter.asset_id`. Site and asset tables use SDK-generated display metadata. The legacy `find assets` Type column declaration had an invalid order key. Its `action_result.data.*.type` datapath is still declared.
* The SDK generates the polling parameters, standard status and boolean examples, and table metadata. The manifest no longer declares the summary object as a string or includes examples for the echoed parameters and action messages. Successful investigation results still include the individual summary fields, input echoes, and action messages.
* Polling now reads all pages of scan history. If it encounters an invalid scan or a page request fails, it preserves the ingestion checkpoint for retry.
