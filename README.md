# upki-java

![Java 8+](https://img.shields.io/badge/Java-8%2B-blue)

`upki-java` adds offline server-certificate revocation checking to Java TLS clients. It uses the local revocation cache maintained by [UPKI](https://github.com/rustls/upki), without making CRL or OCSP requests of its own. Once installed, PKIX JSSE clients use it without changing their TLS configuration.

It uses the conventions proposed for the [Go programming language](https://github.com/golang/go/issues/82402) to provide a consistent experience between runtimes.

> [!IMPORTANT]
> This library is in preview and has no published release yet. API names, configuration properties, and defaults may change. Please report bugs and feature requests in this repository's [issue tracker](https://github.com/Netflix/upki-java/issues).
>
> By default, revocation checking is best-effort: missing or unusable cache data does not block a connection, but confirmed revocation does. Review the [failure policy](#failure-policy) before deployment.

## Quick start

[Build the JAR from source](#development), then choose an installation method. The examples below use `build/release/com.netflix.security.upki.jar`. Adding the JAR to your dependencies alone does not enable the provider.

### Enable an existing application

Add the agent to the application's Java command:

```sh
java -javaagent:build/release/com.netflix.security.upki.jar -jar application.jar
```

The agent installs the provider before application main. It does not transform classes and takes no agent arguments. Place it before other agents that initialize TLS.

### Install from code

Put the JAR on the application's classpath or module path, then install the provider during startup:

```java
import com.netflix.security.provider.UpkiProvider;

UpkiProvider provider = UpkiProvider.install();
```

Install before creating trust managers, SSL contexts, HTTP clients, or connection pools. Installation puts UPKI first in the provider list without removing existing providers. Repeated installation reuses an equivalent first-priority instance; conflicting configuration fails rather than silently replacing it.

### Register in the runtime

For a managed runtime, register the provider first in `java.security`:

```properties
security.provider.1=com.netflix.security.provider.UpkiProvider
```

Shift every existing provider entry down one position, preserving its order; do not simply overwrite provider 1. The JAR must be visible on the application's classpath or resolved module path. The JDK security file is under `jre/lib/security` on Java 8 and `conf/security` on Java 9+.

JCA can skip a missing or invalid statically registered provider. Use the agent or an uncaught early `install()` call when installation failure must stop application startup.

## Configuration

The agent, no-argument installer, and security-file registration use **Java security properties**, not `-Dcom.netflix.security.upki.*` system properties. Configure them in the runtime's `java.security` file, or in an additional security properties file.

For example, an `upki.security` file can select a cache and reject missing or broken cache data:

```properties
com.netflix.security.upki.cacheDirectory=/var/cache/upki/revocation
com.netflix.security.upki.missingIndex=FAIL
com.netflix.security.upki.cacheFailure=FAIL_CLOSED
```

Load that configuration alongside the agent:

```sh
java -Djava.security.properties=/path/to/upki.security \
    -javaagent:build/release/com.netflix.security.upki.jar \
    -jar application.jar
```

Additional security files take effect only when the runtime permits them through `security.overridePropertiesFile`. Use the single-equals form above, not `==`, which replaces the runtime's security configuration.

Every property has the prefix `com.netflix.security.upki.`:

| Property suffix | Default | Controls |
| --- | --- | --- |
| `enabled` | `true` | Whether to perform UPKI checks |
| `cacheDirectory` | Automatic discovery | Directory containing `index.bin` and its filters |
| `missingIndex` | `WARN` for discovery; `FAIL` with an explicit directory | No cache index is available |
| `cacheFailure` | `FAIL_OPEN` | Cache data is unreadable, corrupt, or inconsistent |
| `missingScts` | `IGNORE` | The certificate has no embedded SCTs of a supported version |
| `coverage` | `IGNORE` | Revocation data does not cover the certificate |
| `unsupportedVerification` | `WARN` | The delegate's authenticated issuer cannot be recovered reliably |

Automatic discovery prefers the platform's user cache, then its system cache. Before an index is opened, missing paths, non-directory path components, and permission-denied candidates are treated as unavailable. An explicit directory selects only that cache and defaults `missingIndex` to `FAIL`; an explicit `missingIndex` setting overrides that default. Once an index is opened, read or parse failures do not fall back to another cache; `cacheFailure` decides what happens instead.

Configuration is captured once per provider, not reread during TLS checks. Changing properties does not reconfigure an installed instance. For property-independent configuration, use `UpkiConfiguration` with `UpkiProvider.install(configuration)`; its builder requires every policy choice explicitly, while `UpkiConfiguration.defaults()` supplies the fixed best-effort profile.

### Failure policy

The three-way settings accept `IGNORE`, `WARN`, or `FAIL`: allow the condition, allow it with a diagnostic warning, or reject it. `WARN` does **not** log automatically. Cache failures independently choose `FAIL_OPEN` or `FAIL_CLOSED`; an allowed cache failure remains an observable error, not a successful revocation check. Configuring an explicit directory changes the missing-index default, not the cache-failure default.

Confirmed revocation always rejects while checking is enabled. Fail-open never overrides a failure from ordinary certificate or hostname verification, or a failure to recover required TLS session verification state. Disabling UPKI checks disables the session gate as well, but does not disable normal verification.

Installation does not probe the cache. A required-index policy takes effect when verification reaches a cache lookup, not at application startup.

Certificate lookup inputs, including embedded SCTs, are decoded only after a cache index has been selected and opened. When no index is available, `missingIndex` applies without introducing missing-SCT or malformed-SCT failures. If opening or validating the selected index fails, `cacheFailure` applies instead. With an available index, unsupported SCT versions are skipped without discarding supported SCTs in the same list; if none are supported, `missingScts` applies. Malformed SCT framing remains a certificate-input error, not a cache failure.

## Diagnostics and direct checks

Keep the provider returned by `install()` and poll `provider.diagnostics()` from your own metrics, logging, or health integration. Each call returns an immutable snapshot of findings, policy decisions, cache failures, and degradation/recovery information. Reading a snapshot does no I/O, starts no background work, and does not reset counters.

Snapshots describe assessments, not every TLS handshake or a proactive readiness check. A full handshake is assessed at the trust-manager boundary; each resumed connection through UPKI's SSL context is reassessed against the current cache. Ordinary verification failures, missing required session state, or bypassing the wrapped context can result in no revocation assessment.

For custom verification paths, use the standalone checker without installing a provider:

```java
import com.netflix.security.upki.RevocationChecker;
import com.netflix.security.upki.RevocationResult;
import com.netflix.security.upki.UpkiConfiguration;

RevocationChecker checker = new RevocationChecker(UpkiConfiguration.defaults());
RevocationResult result = checker.check(leaf, authenticatedIssuer);
```

Authenticate the certificate and its issuer before calling `check`; the checker does not establish trust or build a certificate path. It reports evidence, including revocation and cache failures, rather than enforcing a TLS acceptance decision or throwing merely because a certificate is revoked. The caller must act on that result.

## Compatibility

The provider targets ordinary, same-thread, unpinned JDK PKIX verification. It registers `SSLContext` services for `Default`, `TLS` (also `SSL`), and `TLSv1` through `TLSv1.3`, delegating protocol support and normal authentication to the next eligible provider. The socket and engine wrappers gate initial client-handshake completion and application data. Server-mode engines and server socket factories retain delegated behavior.

Full handshakes bind the delegate's authenticated certificate-path evidence to the `SSLSession`. Resumed connections reuse that evidence, not peer ordering or a reconstructed path, and reassess against the current cache. The TLS provider must preserve session bindings across its handshake, established, and resumed session views. Missing, malformed, mismatched, or foreign-owner state causes a terminal `SSLHandshakeException` naming the TLS provider, before application data is released. This is not a cache failure and is not overridden by `FAIL_OPEN`; there is no automatic reconnect or full-handshake retry.

Tests exercise TLS 1.2 and 1.3 resumption through sockets, engines, `HttpsURLConnection`, and synchronous/asynchronous JDK HTTP clients, including HTTP/2 ALPN negotiation on the development JDK. Target-runtime compatibility probes exercise TLS 1.2 socket and engine resumption, including Java 8. These results do not establish universal TLS-provider compatibility.

- Custom verifiers, provider-pinned PKIX operations, and off-thread path validation may not supply authenticated issuer evidence; `unsupportedVerification` controls that condition. They are not replaced with an independent path build.
- Provider-pinned SSL contexts, native TLS implementations, and objects cached before installation can bypass the session gate. Install before initializing the default SSL context or client connection pools.
- Registration affects JVM-wide SSL context, trust-manager, and PKIX builder/validator selection, not just one TLS client. It does not promise transparent interception of every verifier.
- The session gate covers the initial handshake on each connection, not TLS 1.2 renegotiation or requests on an already-open connection.
- For module-path deployments, resolve module `com.netflix.security.upki`, through an application `requires` directive or `--add-modules com.netflix.security.upki`.
- Filter queries use bounded NIO buffers rather than loading filter columns into heap or memory-mapping files. Metadata validation and filesystem I/O still occur per assessment; production workload sizing and latency validation remain necessary.

## Development

Use [Ja](https://github.com/Netflix/ja) 0.26.16 or later and a development JDK 25+. That is the build-tool requirement, not the library's minimum Java version. There is no separate Maven or Gradle build.

```sh
ja compile
ja test --all
ja -p com.netflix.security.upki assemble --module-version 0.0.0-local build/release
```

The assembly destination must not already exist. The output includes the production binary, sources, and Javadoc JARs; JUnit and the test module are not runtime dependencies.

To run the bootstrap, authenticated-path, and installed-provider resumption compatibility probes on another JDK:

```sh
UPKI_TEST_JAVA_HOME=/path/to/jdk8 ja test --all
```

Keep `--all` when changing that runtime so cached successes do not replace the compatibility checks. The JUnit runner itself stays on the development JDK. CI exercises compatibility probes and real TLS requests through the assembled production JAR on Java 8, 11, 17, 21, and 25 on Linux, including provider installation and agent startup. JDK HTTP client probes run on Java 11+. Concurrent cache-update tests cover atomic index replacement and removal of obsolete filters. Small-heap probes exercise large filters, metadata and exception lists, corruption policies, and column reads beyond 2 GiB. This does not establish native Windows or macOS filesystem behavior. Normal tests use generated certificates and synthetic revocation data; optional external-data tests skip when their fixtures are absent.

### Measure a cache workload

Use an isolated copy of a real cache and a PEM file containing a leaf certificate followed by its authenticated issuer. The benchmarks check the expected finding but do not establish certificate trust. Keep the snapshot unchanged throughout a comparison.

The separate `com.netflix.security.upki.bench` module uses JMH 1.37; it adds no production dependency:

```sh
mkdir -p build
ja -p com.netflix.security.upki.bench tool jmh '.*CacheBenchmark.checker' \
    -p cacheDirectory=cache-snapshot -p chain=chain.pem -p expected=NOT_REVOKED \
    -t 1 -prof gc -rf json -rff build/jmh.json
```

Defaults are three forks, five one-second warmup iterations, and five one-second measurement iterations. Repeat with `-t 4` and `-t 16` and include revoked/early-exit workloads. The `cache`, `indexOpen`, `indexLookup`, `filterOpen`, and `membership` benchmarks isolate components; `filterOpen` reuses scratch space within one operation, as production does. Lookup and membership keep per-worker handles open to measure those components, not to propose production caching.

For native CPU or allocation profiles, replace `-prof gc` with `-prof 'async:libPath=/path/to/libasyncProfiler.so;event=ctimer;output=flamegraph;dir=build/profiles'` or use `event=alloc`. Use short relative fixture paths because JMH includes parameter values in profile directory names. Native profiling may need `-jvmArgsAppend '--enable-native-access=org.openjdk.jmh.core -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints -XX:+PreserveFramePointer'`. Profile separately from uninstrumented timing runs.

With hsdis installed in the benchmark runtime, `-jvmArgsAppend '-XX:+UnlockDiagnosticVMOptions -XX:CompileCommand=print,com/netflix/security/upki/clubcard/ClubcardReader.parse'` prints the parser's generated code. JMH's `-prof perfasm` additionally requires working Linux perf permissions; `ctimer` does not provide hardware counters or kernel stacks.

A JDK-only forked probe also reports throughput, worker CPU time, and allocated bytes per operation against an assembled JAR:

```sh
bash .github/scripts/benchmark-cache.sh \
    build/release/com.netflix.security.upki.jar /path/to/cache chain.pem \
    NOT_REVOKED checker 4 2000 10000 local
```

Arguments after the PEM file are the expected finding, phase, worker count, warmup milliseconds, measurement milliseconds, and output label. Use `checker` for the public checker including input extraction and diagnostics, or `cache` for cache processing alone. The diagnostic phases `index-open`, `index-lookup`, `filter-open`, and `membership` correspond to the JMH components. Production checks do not retain handles or scratch buffers across assessments.

Run separate processes for repeated measurements and concurrency levels. Optional JVM flags follow the label, for example `-XX:StartFlightRecording=filename=cache.jfr,settings=profile`. CPU/allocation counters report `-1` when unavailable. These are warm-cache diagnostic measurements, not end-to-end TLS latency or a production capacity guarantee; include OS-cache state, cache generation, filter selection, and JVM details when comparing results.

## License

[Apache License 2.0](LICENSE). Adapted Go UPKI code and test vectors retain their BSD-3-Clause attribution in [NOTICE](NOTICE) and the [included license](src/com.netflix.security.upki/legal/go-upki-LICENSE).
