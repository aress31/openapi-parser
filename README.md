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

| Name | Location | Parameter Type | Data Type | Original Value |
| --- | --- | --- | --- | --- |
| orderId | path | — | integer | 1001 |
| notify | query | URL | boolean | false |

**Location** tells you where the value appears. **Parameter Type** is Burp's classification, and **Data Type** comes from the OpenAPI schema.

An em dash (—) marks unavailable values. Choose **N/A** in a filter to find them. In **Replacement Value**, a dash means read-only and a blank cell is ready to edit.

## Automatic replacement

**Off by default.** In **Parameters**, double-click a blank **Replacement Value** cell, enter a value and select the Burp tools that should use it. Clear the cell to remove the rule.

Rules run only when a selected tool sends a request. Previews and new Repeater tabs show the original values. The endpoint, HTTP method and content type must match a loaded request.

**Headers.** Rules only change existing headers. Names are case-insensitive, but every value must match exactly. Try changing `Accept-Language` from `en-GB` to `fr-FR` in the sample's **Get order details** request.

- If two `Accept-Language` headers both contain `en-GB`, both change to `fr-FR`.
- If one contains `en-GB` and the other contains `de-DE`, both stay unchanged.

**Parameters.** For `URL`, `BODY`, `COOKIE` and `JSON`, the name, type and original value must match the rule.

**Repeated JSON fields.** Only the first field with a given name can change, even inside nested objects or arrays. If the first `quantity` is `5`, a rule for `quantity=2` skips every `quantity` field, even if a later one is `2`.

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
