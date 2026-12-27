# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

Turn an API definition into HTTP requests you can inspect in **Burp Suite** and edit in **Repeater**.

OpenAPI Parser supports **Swagger 2.0**, **OpenAPI 3.0.x** and **OpenAPI 3.1.x** in JSON or YAML.

## Get started

1. In Burp Suite Community Edition or Professional, install [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c) from **Extensions → BApp Store**.
2. Open the **OpenAPI Parser** tab and load a document from a file or URL.
3. Select an operation to preview its request. To edit it, right-click the row and choose **Send to Repeater**.

> [!IMPORTANT]
> **Parameter edits can affect other hosts**, even when using the sample. In selected tools, replacements apply whenever the name, type and original value match. Filters only change what you see.

## Build from source

With JDK 21 or 25 installed, run `./gradlew shadowJar` (`.\gradlew.bat shadowJar` in PowerShell).

In **Burp Suite 2026.7 or later**, load `build/libs/openapi-parser-all.jar` under **Extensions → Installed → Add extension**. Choose **Parser → Try a sample** to explore the bundled example.

## Support

[Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) · [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) · [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new)

---

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

[Apache License 2.0](LICENSE) · [Sponsor development](https://github.com/sponsors/aress31) · [Rate on the BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
