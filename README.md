# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-4.1-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#installation)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

OpenAPI Parser generates HTTP requests in Burp Suite from **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** documents in JSON or YAML.

## Installation

In Burp Suite Community Edition or Professional, open **Extensions → BApp Store**, select [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c) and click **Install**.

Use Burp Suite **2026.7 or later**. Burp’s native installers include Java. If you launch Burp from a JAR, use Java 21 or newer.

## Quick start

1. Open **OpenAPI Parser → Parser**.
2. Choose **Open file…** or paste a URL or file path and press **Enter**. The clock inside the field opens recent files. You can also choose **Try a sample** to open the bundled Atlas Store API.
3. Select a row to inspect the request. To edit it, right-click and choose **Send to Repeater**.

You can also right-click a document in **Target → Site map** and choose **Send to OpenAPI Parser**.

Filter by HTTP method, regular expression or both. Right-click selected rows to highlight them or export them to CSV. **Add document…** appends requests. **Clear log** starts over.

### Parameter replacements

Select a request and click **Edit values** to see its parameters. Filter by type, regular expression or both. Remove the request filter to search across all requests.

Double-click **Edited Value** to enter a replacement and choose the tools under **Tool scope**. Proxy and Repeater are selected by default.

> [!IMPORTANT]
> Edits, including those made in the sample, can affect live requests to **other hosts** when the parameter name, type and original value match. Filters only change what you see. Clear a value to stop replacing it. Adding or removing requests clears all edits.

## Troubleshooting

- **Extension won’t load?** Check **Extensions → Installed → OpenAPI Parser → Errors**. For manual installs, use the JAR ending in `-all.jar`.
- **Seeing `example.com`?** Check that the document specifies an absolute HTTP or HTTPS server URL.
- **Missing operations or fields?** The parser skips `OPTIONS` and only generates body parameters from top-level properties. It doesn’t build nested JSON bodies.

## Build from source

With JDK 21 or 25 installed, run `./gradlew shadowJar` from the repository root, or `.\gradlew.bat shadowJar` in PowerShell. Gradle downloads the Kotlin compiler and bundles the Kotlin runtime and coroutines in the extension JAR.

In Burp, open **Extensions → Installed → Add extension** and select `build/libs/openapi-parser-all.jar`.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
