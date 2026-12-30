# Identify dependencies in non-Python artifacts

**What does this file reveal about the software a workload could use?** The `sentinel-runtimes` command reads existing artifacts. To see what loaded during a test, choose the appropriate [target collector](../../docs/operations.md#collect-snapshots-from-the-target).

| Input | What Sentinel reads | What remains unknown |
| --- | --- | --- |
| Go executable | Embedded build information and module versions | Which functions ran |
| JVM command line and mapped paths | Classpath entries and JAR paths, with versions inferred from filenames | Whether a class from each JAR loaded and its full Maven group |
| .NET `.deps.json` | Declared libraries and versions | Which assemblies entered the process |
| npm `package-lock.json` | The dependency tree recorded by the lockfile | Whether a package was installed, imported or called |

## Extract a component list

Install the [analysis tools](../../docs/user-guide.md#install-the-analysis-tools). Choose one command and replace the example path. Put the global `--format` option **before** the runtime name.

```sh
sentinel-runtimes --format json go ./app-binary
sentinel-runtimes --format json java --cmdline /proc/1234/cmdline --maps jar-paths.txt
sentinel-runtimes --format json dotnet ./App.deps.json
sentinel-runtimes --format json node frontend/package-lock.json > components.json
```

For Java, use the target PID and a file containing one mapped path per line. The parser accepts spaces or NUL separators in the command line. A classpath may include unused libraries.

## Decide what to check next

Inspect the component names, ecosystems and versions in `components.json`. Pass that file to [vulnerability correlation](../vulnintel/README.md) only after checking the identities. A bare JAR filename can omit the group needed to distinguish two artifacts.

For Node.js use `sentinel run --node` for CommonJS or `--esm` for ES modules and CommonJS. For Java use the [JVM collector](../../docs/operations.md). Those observations answer a different question from the lockfile or classpath.

Run `python -m pytest -q backend/runtimes` to check the parsers.
