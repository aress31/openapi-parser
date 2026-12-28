# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

OpenAPI Parser turns an API document into a searchable list of HTTP requests in **Burp Suite**. Inspect each operation and its parameters, then send a request to **Repeater** to edit it.

Supports **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** in JSON or YAML.

## Install

- **Published release** — In Burp, go to **Extensions → BApp Store** and install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c).
- **Version 5.0** — [Build from source](#build-from-source) to use the features described below. Requires **Burp Suite 2026.7 or later** (Community Edition or Professional).

## Explore an API

1. Open **OpenAPI Parser → Parser** and choose **Try a sample**, open a file or paste a URL. You can also right-click a document in Burp's site map and choose **Send to OpenAPI Parser**.
2. Filter by HTTP method, content type or regex, then select a row to preview the request.
3. Choose **Open in Parameters** to inspect its values, or right-click the row and choose **Send to Repeater** to edit the full request.

Each supported request format gets its own row. In the sample, filter by `POST` and compare the JSON and URL-encoded versions of `/v1/products`.

For a single host, the document bar shows its address. When requests span multiple hosts, use the **Host** column and **All hosts** filter to tell them apart. CSV exports always include the host.

Select **Update order status** in the [Atlas Store sample](src/main/resources/examples/store.yaml). The request `PATCH /v1/orders/1001?notify=false` shows how the three parameter filters work together.

| Name | Location | Parameter Type | Data Type | Preview Value |
| --- | --- | --- | --- | --- |
| orderId | path | — | integer | 1001 |
| notify | query | URL | boolean | false |

**Location** tells you where the value appears. **Parameter Type** is Burp's classification, and **Data Type** comes from the OpenAPI schema.

An em dash (—) marks unavailable values. Choose **N/A** in a filter to find them. In **Replacement Value**, a dash means read-only and a blank cell is ready to edit.

## Automatic replacement

**Off by default.** In **Parameters**, double-click a blank **Replacement Value** cell, enter a value and select the Burp tools that should use it. Clear the cell to remove the rule.

**Only values that still match the preview are replaced.** Suppose **Preview Value** is `25` for the query parameter `limit` and you enter `100` as its replacement.

| Before sending | Sent by a selected tool |
| --- | --- |
| `limit=25` | `limit=100` |
| `limit=10` | `limit=10` |
| `limit=25&limit=10` | `limit=25&limit=10` |

Rules run when a selected tool sends a request. The preview and new Repeater tabs stay unchanged. Missing or repeated parameters and headers are skipped, even if the repeated values are identical. This includes repeated JSON field names in nested objects or arrays. Header names are case-insensitive.

Rows with the same name, location and parameter type share a rule. Each endpoint uses its own preview, matched by server, HTTP method, path and content type. If loaded documents disagree on the preview value for that endpoint, the rule skips that parameter there.

Burp inserts JSON replacements literally. For strings, omit the surrounding quotes and escape embedded quotes as `\"`.

**Filtering only changes what you see.** Deselect all tools to pause replacement. Adding or removing requests clears all rules.

If automatic replacement fails, Burp sends the original request unchanged. The extension reports these failures in the **Event log** at most once per minute.

## Build from source

With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root. In PowerShell, run `.\gradlew.bat shadowJar`.

In Burp, go to **Extensions → Installed → Add extension**, select **Java** and load `build/libs/openapi-parser-all.jar`.

## Support

In Burp, open **Extensions → Installed → OpenAPI Parser**. Check **Output** for import summaries and **Errors** for diagnostics.

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
