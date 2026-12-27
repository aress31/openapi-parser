# OpenAPI Parser

[![CI](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/openapi-parser/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-4.1-orange)](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#requirements)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

OpenAPI Parser turns an API description into a table of HTTP requests in Burp Suite. Load a **Swagger 2.0**, **OpenAPI 3.0** or **OpenAPI 3.1** document in JSON or YAML, then select an operation to inspect its request.

[Install](#installation) · [Try an example](#quick-start) · [Build from source](#build-from-source) · [Get help](#support-and-contributing)

## Requirements

- **To use the extension**, run a current release of Burp Suite Community Edition or Professional. Burp's native installers include Java. If you [launch Burp from a JAR](https://portswigger.net/burp/documentation/desktop/troubleshooting/launch-from-command-line), use Java 21 or newer.
- **To build from source**, install JDK 21 or 25. The repository includes the Gradle wrapper.

## Installation

In Burp, open **Extensions → BApp Store**, select [OpenAPI Parser](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c) and click **Install**. The **OpenAPI Parser** tab appears when the extension loads.

If you have a [locally built JAR](#build-from-source) or a CI artifact, open **Extensions → Installed**, click **Add extension** and [load the JAR](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/installing/manual-install). Choose **`openapi-parser-all.jar`**. It bundles the parser and its runtime dependencies.

## Quick start

1. Open **OpenAPI Parser → Parser**.
2. Click **Browse** to choose a JSON or YAML file, or paste the document's URL. Click **Load**.
3. Select a row to see the generated request in the read-only **Request** pane. Hover over the information icon beside **Browse** to see the document's metadata.

<details>
<summary>Try a local example with one operation</summary>

Save this as `library.yaml` and load it with **Browse** and **Load**. You should see one row for `GET /books` on `example.invalid`. You can inspect it without a running API.

```yaml
openapi: 3.0.3
info:
  title: Library
  version: "1.0"
servers:
  - url: https://example.invalid
paths:
  /books:
    get:
      description: List books
      responses:
        "200":
          description: OK
components:
  schemas: {}
```

Keep the empty `schemas` map in this example. The current request generator expects a `components` section even when the document defines no reusable schemas.

</details>

You can also right-click a specification in **Target → Site map** and choose **Send to OpenAPI Parser**. The extension fetches the document from its URL.

### Working with requests

- **Find an operation.** Sort by column or enter a case-sensitive regular expression in **Filter**. For example, `^GET$` matches rows with a `GET` method.
- **Review or edit a request.** Right-click a row and choose **Send to Repeater** to edit it. The menu also offers Comparer, Intruder, Organizer, Scanner, scope and site map actions where available.
- **Organise and export.** Select one or more rows, then right-click and choose **Highlight** or **Export to CSV**. CSV export includes only the selected rows.
- **Start over.** Loading another document appends rows. Choose **Clear log** from the context menu to empty the table first.

### Parameter replacements

The **Parameters** tab appears once the parser has generated requests. Enter a replacement in **Edited Value** and choose which Burp tools it applies to under **Match/Replace Scope**. Proxy and Repeater are selected by default.

> [!IMPORTANT]
> Replacements apply to outgoing requests from the selected tools when the parameter name, type and original value match. They can affect requests to other hosts. Adding or removing rows in **Parser** rebuilds the parameter table and clears your edits.

### Troubleshooting

| Symptom | What to check |
| --- | --- |
| The extension fails to load | Check **Extensions → Installed → OpenAPI Parser → Errors**. For a local build, confirm you selected the JAR ending in `-all.jar`. |
| A minimal OpenAPI 3 document fails to load | Check for a `components` section. If the document has none, try adding the empty section from the [example](#quick-start). |
| A request shows `example.com` | The parser uses this fallback for relative server URLs. Check the document's server URL and use an absolute HTTP or HTTPS URL. |
| An operation or field is missing | The parser skips `OPTIONS` operations. Request body generation handles top-level properties of referenced schemas and does not recursively expand nested objects. |

## Build from source

Set `JAVA_HOME` to your JDK directory or add its `bin` directory to `PATH`. The first build downloads Gradle and the project dependencies.

```sh
git clone https://github.com/aress31/openapi-parser.git
cd openapi-parser
```

| Task | Linux and macOS | Windows PowerShell |
| --- | --- | --- |
| Package the extension | `./gradlew shadowJar` | `.\gradlew.bat shadowJar` |
| Run the full CI build | `./gradlew build --stacktrace --warning-mode all` | `.\gradlew.bat build --stacktrace --warning-mode all` |

Both commands produce **`build/libs/openapi-parser-all.jar`**. [Load this file in Burp](#installation). The full build also produces a smaller `openapi-parser.jar` without the runtime dependencies. Burp supplies the Montoya API.

### Java formatting

[Spotless](https://github.com/diffplug/spotless/tree/main/plugin-gradle) uses Palantir Java Format for all Java sources. Run `spotlessApply` before committing. The full Gradle build runs `spotlessCheck` and reports formatting differences without rewriting files.

| Task | Linux and macOS | Windows PowerShell |
| --- | --- | --- |
| Check formatting | `./gradlew spotlessCheck` | `.\gradlew.bat spotlessCheck` |
| Apply formatting | `./gradlew spotlessApply` | `.\gradlew.bat spotlessApply` |

### Continuous integration

The [CI workflow](.github/workflows/ci.yml) runs on pushes to `main` and pull requests targeting `main`. Both jobs run `build` (including `check` and `shadowJar`) and target Java 21.

- **JDK 21** builds the downloadable `openapi-parser-all.jar` artifact.
- **JDK 25** verifies that contributors can build with a newer compiler.

The project has no automated tests yet. For a manual check, load the built JAR in Burp and try the [quick start](#quick-start).

### Maintaining the build

| File | What it controls |
| --- | --- |
| [`gradle/libs.versions.toml`](gradle/libs.versions.toml) | Library, plugin and formatter versions. Change a version here and run the full build. |
| [`build.gradle`](build.gradle) | Dependency aliases, the Java 21 target, Spotless formatting and Shadow packaging. Compilation and annotation processing share `libs.lombok`. |
| [`gradle/wrapper/gradle-wrapper.properties`](gradle/wrapper/gradle-wrapper.properties) | Gradle distribution and checksum. When [upgrading the wrapper](https://docs.gradle.org/current/userguide/gradle_wrapper.html#sec:upgrading_wrapper), supply the new checksum with `--gradle-distribution-sha256-sum`. |
| [`gradle.properties`](gradle.properties) | Configuration caching. Append `--no-configuration-cache` to a Gradle command to bypass the cache for one run. |

## Support and contributing

- [Ask a question](https://github.com/aress31/openapi-parser/discussions/categories/q-a) for help with setup or usage.
- [Report a bug](https://github.com/aress31/openapi-parser/issues/new?template=bug_report.yml) with steps to reproduce it and the expected and actual results.
- [Request a feature](https://github.com/aress31/openapi-parser/issues/new?template=feature_request.yml) by describing the problem and what would help.
- [Report a vulnerability privately](https://github.com/aress31/openapi-parser/security/advisories/new) if you find a security issue in the extension.

Issues and discussions are public. Remove credentials, tokens, private URLs and customer data from examples, logs and screenshots.

[Pull requests](https://github.com/aress31/openapi-parser/pulls) are welcome. Include the steps you used to verify the change. Open work includes nested schema support, API key handling, request editor fixes and UI improvements. See [TODO.md](TODO.md) for smaller tasks.

## Project and license

Developed by Alexandre Teyar at <a href="https://www.aegiscyber.co.uk/"><img src="src/main/resources/images/aegis-cyber-icon.svg" alt="" width="18" height="18" align="absmiddle"> Aegis Cyber</a>.

OpenAPI Parser began in July 2016 after a discussion on the PortSwigger support forum. You can [sponsor development](https://github.com/sponsors/aress31) or rate the extension in the [BApp Store](https://portswigger.net/bappstore/6bf7574b632847faaaa4eb5e42f1757c).

Licensed under the [Apache License 2.0](LICENSE).
