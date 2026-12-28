# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

OpenAPI Parser turns an API definition into HTTP requests you can inspect in **Burp Suite**. Compare request formats, review parameter values and send selected requests to Repeater.

Supports **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** in JSON or YAML.

## Install

- **Published release** — In Burp, open **Extensions → BApp Store** and install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c).
- **Version 5.0** — [Build from source](#build-from-source) to use the features described below. Requires **Burp Suite 2026.7 or later** (Community Edition or Professional).

## Try it

1. Open **OpenAPI Parser → Parser** and choose **Try a sample**.
2. Find `POST /v1/products`. Select each of its two rows to compare the JSON and URL-encoded form bodies.
3. Choose **Open in Parameters** to inspect the values, or right-click a row and choose **Send to Repeater**.

The [sample](src/main/resources/examples/store.yaml) uses a placeholder host. To explore your own API, open a file, paste a URL or right-click a definition in Burp’s site map and choose **Send to OpenAPI Parser**.

## Automatic replacement

**Off by default.** In **Parameters**, double-click a blank **Replacement Value** cell, enter a value and select the Burp tools that should apply it. Clear the cell to remove the rule.

A rule only changes values that still match **Preview Value**. For example, if the preview shows `limit=25` and you enter `100`, Burp sends `limit=100`. It leaves `limit=10` unchanged and skips repeated parameters and headers.

Rules apply to matching requests from selected tools, **even if the request came from outside OpenAPI Parser**. The server, method and content type must match. For a path like `/v1/orders/{orderId}`, the order ID can vary.

Filtering the table keeps rules active. Adding or removing requests clears them.

## Build from source

With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root. In PowerShell, run `.\gradlew.bat shadowJar`.

In Burp, go to **Extensions → Installed → Add extension**, select **Java** and load `build/libs/openapi-parser-all.jar`.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
