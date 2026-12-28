# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

**Map and test APIs in Burp Suite before you capture a single request.**

Load **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** definitions in JSON or YAML. Search across multiple APIs and preview a separate request for each server and supported content type.

- **Find endpoints** by host, method, content type or regular expression.
- **Send requests in bulk** to Repeater, Intruder, Comparer, Decoder or Organizer. Add endpoints to scope or the site map, or run scans in Burp Suite Professional.
- **Automate parameter replacement** across selected Burp tools, down to a single field in a nested JSON array.
- **Highlight rows** as you review them and export selected requests or parameters to CSV.

## Install

This guide covers **OpenAPI Parser 5.0** for **Burp Suite 2026.7 or later** (Community Edition or Professional).

Install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c) from **Extensions → BApp Store**. If the store lists an earlier version, [build 5.0 from source](#build-from-source).

## Try the sample

In **OpenAPI Parser → Parser**, choose **Try a sample**. The [Atlas Store API](src/main/resources/examples/store.yaml) defines **13 operations** on `api.atlas.invalid`. One accepts two body formats, so you’ll see **14 requests**.

| Select | What to look for |
| --- | --- |
| `POST /v1/products` | Compare `"name":"Travel pouch"` in JSON with `name=Travel+pouch` in the form body. |
| `POST /v1/inventory/import` | Inspect the multipart upload of `stock.csv`. |
| `POST /v1/orders` | Choose **Open in Parameters** to find the first item’s quantity, `items[0].quantity`. |
| `PUT /v1/orders/1001/shipment` | Find the carrier attribute and tracking code in the XML body. |

## Import your own API

Open a file or paste a URL in **Parser**. From Burp, right-click one or more messages and choose **Extensions → OpenAPI Parser → Send to OpenAPI Parser**. The extension reuses captured responses and fetches a URL only when the response is missing.

The default shortcut is **Ctrl+P** (**Cmd+P** on macOS) in Proxy HTTP history, the site map’s Contents table, Organizer, Intruder attack results and HTTP message editors.

Select a request to inspect its headers, body and parameters. Right-click selected rows to send them to a Burp tool. **Add to site map** asks for confirmation because Burp overwrites matching entries, including captured responses.

## Automatic replacement

**Off by default.** In **Parameters**, double-click a blank **Replacement Value** cell, enter a value and select tools under **Apply rules in**. Rules change outgoing requests from those tools, including requests created outside the extension. Previews stay unchanged.

In the sample, set `limit` to `100` and select **Repeater**. The rule changes `limit=25` to `limit=100` on both `GET /v1/products` and `GET /v1/orders`. **Filtering the table doesn’t limit where rules apply.**

Rules match the field name or JSON path, location and parameter type. Two checks apply to every rule.

| Option | On by default | When turned off |
| --- | --- | --- |
| **Match preview endpoint** | Requires the same server, method, exact path and content type. `/v1/products/42` won’t match `/v1/products/99`. | Rules can apply on **any host** or path. |
| **Match preview value** | Requires the same value. The example rule leaves `limit=50` alone. In JSON, `25` and `"25"` are distinct. | Rules can overwrite values changed by you or another tool. |

With only **Match preview value** enabled, any eligible preview value for the field can match.

- **Editable fields** include query parameters, form fields, cookies, headers and JSON values. Hover over a dash in **Replacement Value** to see why a field is read-only.
- **JSON rules** use the full path. Enter strings without quotes. For other values, enter a JSON scalar such as `42`, `false` or `null`. Rules skip duplicate keys in the same object.
- **Clear a cell** to remove its rule. Adding or removing requests clears all rules.

## Build from source

1. With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root (`.\gradlew.bat shadowJar` in PowerShell).
2. In Burp, open **Extensions → Installed → Add extension**, select `build/libs/openapi-parser-all.jar` and click **Load**.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
