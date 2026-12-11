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

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

class TlsResumptionTest {
    @TempDir
    Path directory;

    static Stream<Arguments> scenarios() {
        Stream<Arguments> transports = Stream.of("TLSv1.2", "TLSv1.3").flatMap(protocol ->
                Stream.of("socket", "socket-write", "socket-read", "socket-session", "socket-layered", "socket-unconnected",
                        "engine", "http", "http-async", "https-url", "http2", "http2-async")
                        .flatMap(transport -> Stream.of("normal", "missing-state")
                                .map(state -> Arguments.of(protocol, transport, state))));
        Stream<Arguments> policies = Stream.of("TLSv1.2", "TLSv1.3").flatMap(protocol ->
                Stream.of("socket", "engine").flatMap(transport ->
                        Stream.of("invalid-state", "missing-state-open", "cache-fail-open", "cache-fail-closed", "normal-open", "default", "ssl-alias", "foreign-state")
                                .map(state -> Arguments.of(protocol, transport, state))));
        return Stream.concat(transports, policies);
    }

    @ParameterizedTest(name = "{0} {1} {2}")
    @MethodSource("scenarios")
    void resumptionAndAcceptanceGate(String protocol, String transport, String state) throws Exception {
        Set<String> locations = new LinkedHashSet<>();
        for (Class<?> fixture : new Class<?>[] {TlsResumptionProbe.class, ResumptionContext.class, DelegatingTestEngine.class,
                ResumptionSocketFactory.class, DelegatingTestSocket.class, Http2TestPeer.class}) {
            for (Class<?> type : fixture.getNestMembers()) {
                locations.add(Paths.get(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString());
            }
        }
        locations.addAll(UpkiProviderTest.probeLocations());
        Path java = Paths.get(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java");
        Path log = directory.resolve(protocol + "-" + transport + "-" + state + ".log");
        Process process = new ProcessBuilder(java.toString(), "-cp", String.join(File.pathSeparator, locations),
                TlsResumptionProbe.class.getName(), protocol, transport, state)
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            fail("Resumption probe timed out: " + Files.readString(log));
        }
        String report = Files.readString(log);
        assertEquals(0, process.exitValue(), report);
        System.out.print(report);
    }
}
