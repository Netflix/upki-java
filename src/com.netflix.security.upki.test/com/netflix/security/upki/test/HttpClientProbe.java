/*
 * Copyright 2026 Netflix, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package com.netflix.security.upki.test;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.time.Duration;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLHandshakeException;

import com.netflix.security.provider.UpkiProvider;
import com.netflix.security.upki.RevocationDiagnostics.CacheState;
import com.netflix.security.upki.RevocationResult.Finding;
import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;

import static com.netflix.security.upki.test.UpkiProviderProbe.require;

/** Java 11-compatible probes for real HTTP client requests in a fresh JVM. */
public final class HttpClientProbe {
    public static void main(String[] args) throws Exception {
        require(args.length == 2, "choose transport and policy scenarios");
        require(args[0].equals("sync") || args[0].equals("async"), "unknown transport");
        String mode = args[1];
        require(mode.equals("open") || mode.equals("closed") || mode.equals("missing-ignore")
                || mode.equals("missing-fail") || mode.equals("disabled") || mode.equals("late"), "unknown policy");
        try (ProviderTlsFixture fixture = new ProviderTlsFixture()) {
            // Construction before installation deliberately captures the unwrapped default SSL context.
            HttpClient client = mode.equals("late") ? client() : null;
            Handling missing = mode.equals("missing-fail") ? Handling.FAIL
                    : mode.equals("missing-ignore") ? Handling.IGNORE : Handling.WARN;
            UpkiConfiguration configuration = UpkiConfiguration.builder()
                    .cacheDirectory(fixture.cache)
                    .enabled(!mode.equals("disabled"))
                    .missingIndex(missing)
                    .cacheFailure(mode.equals("closed") ? CacheFailure.FAIL_CLOSED : CacheFailure.FAIL_OPEN)
                    .missingScts(Handling.IGNORE)
                    .coverage(Handling.IGNORE)
                    .unsupportedVerification(Handling.FAIL)
                    .build();
            UpkiProvider provider = UpkiProvider.install(configuration);
            if (client == null) {
                client = client();
            }
            ProviderTlsFixture.Request request = request(client, args[0].equals("async"));
            if (mode.startsWith("missing")) {
                SSLHandshakeException rejected = fixture.request(false, missing == Handling.FAIL, request);
                require(missing != Handling.FAIL || message(rejected, "UPKI"), "missing-index rejection changed");
                require(provider.diagnostics().count(Finding.NO_DATA) == 1, "missing index was not assessed");
                require(provider.diagnostics().cacheState() == CacheState.ABSENT, "missing cache state");
            } else if (mode.equals("disabled") || mode.equals("late")) {
                fixture.cache(true);
                fixture.request(false, false, request);
                long assessments = provider.diagnostics().assessments();
                require(assessments == (mode.equals("disabled") ? 1 : 0), "disabled/late assessment count");
                require(!message(fixture.request(true, true, request), "UPKI"), "normal hostname rejection changed");
                require(provider.diagnostics().assessments() == assessments, "hostname rejection reached enforcement");
            } else {
                if (mode.equals("closed")) {
                    Files.write(fixture.cache.resolve("index.bin"), new byte[0]);
                    require(message(fixture.request(false, true, request), "UPKI"), "strict cache rejection changed");
                    require(provider.diagnostics().count(Finding.FAILED) == 1, "strict cache failure not assessed");
                    require(provider.diagnostics().cacheFailOpen() == 0, "strict cache failure allowed");
                }
                fixture.cache(false);
                fixture.request(false, false, request);
                require(provider.diagnostics().count(Finding.NOT_REVOKED) == 1, "HTTP client did not check revocation");
                fixture.cache(true);
                require(message(fixture.request(false, true, request), "UPKI"), "revocation rejection changed");
                require(provider.diagnostics().count(Finding.REVOKED) == 1, "revocation not assessed");
                if (mode.equals("open")) {
                    Files.write(fixture.cache.resolve("index.bin"), new byte[0]);
                    fixture.request(false, false, request);
                    require(provider.diagnostics().cacheFailOpen() == 1, "cache failure did not fail open");
                    require(provider.diagnostics().cacheState() == CacheState.FAILED, "cache failure hidden");
                    Files.delete(fixture.cache.resolve("index.bin"));
                    fixture.request(false, false, request);
                    require(provider.diagnostics().count(Finding.NO_DATA) == 1, "missing index not assessed");
                    fixture.cache(false);
                    fixture.request(false, false, request);
                    require(provider.diagnostics().cacheState() == CacheState.USABLE, "cache did not recover");
                    require(provider.diagnostics().lastRecoveryTime().isPresent(), "recovery not observed");
                }
                long assessments = provider.diagnostics().assessments();
                require(!message(fixture.request(true, true, request), "UPKI"), "hostname rejection replaced");
                CertificateFixture untrustedIssuer = new CertificateFixture(new byte[] {123}, false, true, null);
                CertificateFixture untrustedLeaf = new CertificateFixture(new byte[] {124}, true, true, null,
                        untrustedIssuer.keys, "CN=localhost");
                require(!message(fixture.request(untrustedLeaf, untrustedIssuer, true, request), "UPKI"),
                        "ordinary certificate rejection replaced");
                require(provider.diagnostics().assessments() == assessments, "ordinary rejection reached enforcement");
            }
        }
        System.out.println("PASS HTTP client " + args[0] + " " + mode + " java=" + System.getProperty("java.version"));
    }

    private static HttpClient client() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    private static ProviderTlsFixture.Request request(HttpClient client, boolean async) {
        return url -> {
            HttpRequest request = HttpRequest.newBuilder(url.toURI()).timeout(Duration.ofSeconds(10)).GET().build();
            HttpResponse<String> response;
            if (async) {
                try {
                    response = client.sendAsync(request, HttpResponse.BodyHandlers.ofString()).get(15, TimeUnit.SECONDS);
                } catch (ExecutionException failure) {
                    // Future.get is the asynchronous error channel; preserve the actual handshake failure.
                    Throwable cause = failure.getCause();
                    if (cause instanceof Exception) {
                        throw (Exception) cause;
                    }
                    if (cause instanceof Error) {
                        throw (Error) cause;
                    }
                    throw new AssertionError(cause);
                }
            } else {
                response = client.send(request, HttpResponse.BodyHandlers.ofString());
            }
            require(response.statusCode() == 200 && response.body().equals("OK"), "HTTP response changed");
        };
    }

    private static boolean message(Throwable failure, String fragment) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause.getMessage() != null && cause.getMessage().contains(fragment)) {
                return true;
            }
        }
        return false;
    }
}
