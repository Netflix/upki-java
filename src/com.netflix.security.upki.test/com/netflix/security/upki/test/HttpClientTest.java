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
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class HttpClientTest {
    @TempDir
    Path directory;

    static Stream<Arguments> scenarios() {
        return Stream.of("sync", "async").flatMap(transport ->
                Stream.of("open", "closed", "missing-ignore", "missing-fail", "disabled", "late")
                        .map(policy -> Arguments.of(transport, policy)));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("scenarios")
    void actualHttpClientInAnIsolatedJvm(String transport, String policy) throws Exception {
        Set<String> locations = UpkiProviderTest.probeLocations();
        for (Class<?> type : HttpClientProbe.class.getNestMembers()) {
            locations.add(Paths.get(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString());
        }
        Path java = Paths.get(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java");
        Path log = directory.resolve(transport + "-" + policy + ".log");
        Process process = new ProcessBuilder(Arrays.asList(java.toString(), "-cp", String.join(File.pathSeparator, locations),
                HttpClientProbe.class.getName(), transport, policy))
                .redirectErrorStream(true)
                .redirectOutput(log.toFile())
                .start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            fail("HTTP client probe timed out: " + Files.readString(log));
        }
        String report = Files.readString(log);
        assertEquals(0, process.exitValue(), report);
        assertTrue(report.contains("PASS HTTP client " + transport + " " + policy), report);
    }
}
