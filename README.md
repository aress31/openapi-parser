# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

**Map and test APIs in Burp Suite before you capture a single request.**

Load multiple **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** definitions in JSON or YAML. OpenAPI Parser brings their endpoints and parameters together in Burp and builds HTTP requests for each supported content type.

- **Search across APIs** by host, method, content type or regular expression. Inspect request bodies and see each parameter’s location, data type and preview value.
- **Send requests in bulk** to Intruder, Repeater, Comparer, Decoder or Organizer. Add endpoints to the site map or scope, or run scans in Burp Suite Professional.
- **Automate parameter replacement** across the tools you choose. One rule can update matching query parameters, form fields, JSON values, cookies or headers.
- **Build a shareable API inventory.** Highlight rows as you review them, then export selected request or parameter details to CSV.

## Install

For the published release, open **Extensions → BApp Store** in Burp and install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c).

To use the features described here, [build version 5.0 from source](#build-from-source). It requires **Burp Suite 2026.7 or later** (Community Edition or Professional).

## See it in action

In **OpenAPI Parser → Parser**, choose **Try a sample**. The bundled [Atlas Store API](src/main/resources/examples/store.yaml) turns **13 operations into 14 request previews** on the placeholder host `api.atlas.invalid`.

| Select | What to look for |
| --- | --- |
| `POST /v1/products` | Two rows for one operation. Compare `"name":"Travel pouch"` in JSON with `name=Travel+pouch` in the form body. |
| `POST /v1/inventory/import` | A multipart upload with a file named `stock.csv` and its CSV contents. |
| `POST /v1/orders` | Choose **Open in Parameters** to find `items[0].quantity`, the first item's quantity in the JSON body. |
| `PUT /v1/orders/1001/shipment` | An XML body with the carrier in an attribute and the tracking code in an element. |

To explore your own API, open a file, paste a URL or right-click a definition in Burp’s site map and choose **Send to OpenAPI Parser**.

Press **Ctrl+P** (**Cmd+P** on macOS) in Proxy HTTP history, the site map’s Contents table, Organizer, Intruder attack results or an HTTP message editor. You can select multiple rows. The parser uses captured responses when available and fetches the URL only when there’s no response.

## Automatic replacement

**Off by default.** In **Parameters**, double-click a blank **Replacement Value** cell and enter a value. Under **Apply rules in**, select the tools that should use it.

For example, set `limit` to `100` once and select **Proxy** and **Repeater**. Both tools will change matching `limit=25` requests, even those created outside OpenAPI Parser. The preview stays unchanged.

Both options apply to all rules. The field name, location and parameter type must always match.

JSON rules use the full path. A rule for `tags[0].id` changes only the first tag’s ID. It leaves `id`, `category.id` and `tags[1].id` alone. Enter plain text for strings. For other values, enter a valid JSON scalar such as `42`, `false` or `null`.

| Option | Checked by default | Unchecked |
| --- | --- | --- |
| **Match preview endpoint** | Requires the same server, method, exact path and content type. `/v1/products/42` won’t match `/v1/products/99`. | Rules can apply on **any host**. |
| **Match preview value** | If the preview shows `"quantity": 2` and you enter `5`, the rule changes `2` to `5` and leaves `3` unchanged. | The rule overwrites any current value, including `3`. |

With only **Match preview value** checked, any eligible preview value for that field can match. Rules skip ambiguous fields, including duplicate keys in the same JSON object. Hover over a dash to see why a cell is read-only.

Clear a cell to remove its rule. Filtering keeps rules active. Adding or removing requests clears all rules.

## Build from source

1. With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root (`.\gradlew.bat shadowJar` in PowerShell).
2. In Burp, open **Extensions → Installed → Add extension**, select **Java** and load `build/libs/openapi-parser-all.jar`.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
