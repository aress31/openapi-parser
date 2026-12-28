# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

**Explore and test APIs in Burp Suite before you capture any traffic.**

OpenAPI Parser turns **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** definitions into HTTP requests. Load multiple APIs together and preview each combination of server and supported content type.

- **Find endpoints** by host, method, content type or regular expression.
- **Send requests in bulk** to Repeater, Intruder, Comparer, Decoder or Organizer. Add endpoints to scope or the site map, or scan them in Burp Suite Professional.
- **Automate replacements** in query parameters, form fields, cookies, headers and nested JSON fields.
- **Track your review** by highlighting rows and exporting selected requests or parameters to CSV.

## Get started

OpenAPI Parser 5.0 requires **Burp Suite 2026.7 or later** (Community Edition or Professional).

1. In **Extensions → BApp Store**, install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c). If the store still lists an older version, [build 5.0 from source](#build-from-source).
2. In **OpenAPI Parser → Parser**, choose **Try a sample** to explore the bundled [Atlas Store API](src/main/resources/examples/store.yaml) offline.
3. Compare the two `POST /v1/products` rows. One sends JSON and the other sends a URL-encoded form.
4. Select `POST /v1/orders` and choose **Open in Parameters**. The **Preview Value** for `items[0].quantity` is `2`.

## Load your own API

| Source | How to import |
| --- | --- |
| JSON or YAML file | Choose **Open file…** in **Parser**. |
| URL or file path | Paste it into the input field and press <kbd>Enter</kbd>. |
| Burp message | Right-click one or more messages and choose **Extensions → OpenAPI Parser → Send to OpenAPI Parser**. The extension fetches the URL only if there&#8217;s no captured response. |

The default import shortcut is <kbd>Ctrl</kbd>+<kbd>P</kbd> (<kbd>Cmd</kbd>+<kbd>P</kbd> on macOS). It works in Proxy HTTP history, the site map&#8217;s Contents table, Organizer, Intruder attack results and HTTP message editors.

Use **Add document…** to load another API. Select a row to inspect the request, or right-click a selection to send it to a Burp tool. **Add to site map** asks for confirmation before overwriting matching entries and their captured responses.

## Authenticate requests

Since [Burp Suite 2026.12](https://portswigger.net/burp/releases/professional-community-2026-12), Burp&#8217;s [Apply authentication](https://portswigger.net/burp/documentation/desktop/settings/sessions/session-handling-rules#apply-authentication) action supports bearer tokens, API keys, Basic authentication and OAuth 2.0.

### Use a bearer token in Repeater

1. Go to **Settings → Sessions → Session handling rules** and click **Add**.
2. Under **Rule actions**, choose **Add → Apply authentication → Bearer token**. Enter a label, configure the token and click **Save**.
3. On the **Scope** tab, select only **Repeater** and restrict **URL scope** to your API&#8217;s HTTPS host and path. Click **OK**.

Burp adds the token to the `Authorization` header when Repeater sends a matching request, even if it came from outside OpenAPI Parser.

## Automatic replacement

Automatic replacement is **off by default**. In **Parameters**, double-click a blank **Replacement Value** cell, enter a value and choose the tools under **Apply rules in**. Hover over a dash to see why a field is read-only.

In the sample, open `GET /v1/products` in **Parameters**, set `limit` to `100` and select **Repeater**. The rule changes `limit=25` to `limit=100` on both `GET /v1/products` and `GET /v1/orders`. It leaves `limit=50` alone.

> [!IMPORTANT]
> Rules affect matching requests sent by the selected tools, even those created outside OpenAPI Parser. Table filters only change what you see. The preview stays unchanged.

Clear a cell to remove its rule. Adding or removing requests clears all rules.

<details>
<summary>How matching works</summary>

Rules match the field name or JSON path, location and parameter type. Both checks below are on by default.

| Check | When enabled | When disabled |
| --- | --- | --- |
| **Match preview endpoint** | The server, method, exact path and content type must match a preview. | Rules can apply on **any host** or path. |
| **Match preview value** | The field must still contain its preview value. | Rules can overwrite changes made by you or another tool. |

With only **Match preview value** enabled, any eligible preview value for the field can match.

In JSON, `25` and `"25"` are distinct. Enter strings without quotes and other values as JSON scalars such as `42`, `false` or `null`. Rules skip duplicate keys in the same object.

</details>

<details>
<summary>How preview values are chosen</summary>

OpenAPI Parser uses the first available value in the order shown below. The examples use the `limit` query parameter.

| Priority | Source | OpenAPI 3.1 YAML snippet | Preview Value |
| --- | --- | --- | --- |
| 1 | Parameter example | `example: 50` | `50` |
| 2 | Schema example | `schema: { type: integer, examples: [20, 40] }` | `20` |
| 3 | Fixed value | `schema: { type: integer, const: 10 }` | `10` |
| 4 | Default value | `schema: { type: integer, default: 25 }` | `25` |
| 5 | First allowed value | `schema: { type: integer, enum: [5, 10, 25] }` | `5` |
| 6 | Generated placeholder | `schema: { type: integer }` | `0` |

**Parameter examples take priority over schema examples.** For request bodies, examples on the selected content type take the same priority. Within each source, OpenAPI Parser looks for `example` first, then the first available value in `examples`.

Here, the preview shows `50` because the parameter provides a named example. Remove the `examples` block and the preview falls back to `20` from the schema.

```yaml
name: limit
in: query
examples:
  largePage: { value: 50 }
schema:
  type: integer
  example: 20
```

</details>

## Build from source

1. With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root (`.\gradlew.bat shadowJar` in PowerShell).
2. In Burp, open **Extensions → Installed → Add extension**, select `build/libs/openapi-parser-all.jar` and click **Load**.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="16" height="16" align="absmiddle"> [Aegis Cyber](https://www.aegiscyber.co.uk/).

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
