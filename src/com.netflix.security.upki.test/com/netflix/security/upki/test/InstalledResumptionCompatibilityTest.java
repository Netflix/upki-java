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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.tools.ToolProvider;

import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class InstalledResumptionCompatibilityTest {
    @TempDir
    Path directory;

    static Stream<Arguments> scenarios() {
        return Stream.of("socket", "engine").flatMap(transport -> Stream.of("normal", "missing-state")
                .map(state -> Arguments.of(transport, state)));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("scenarios")
    void installedResumptionOnTheTargetRuntime(String transport, String state) throws Exception {
        Path classes = Files.createDirectory(directory.resolve("classes"));
        String dependencies = String.join(File.pathSeparator, UpkiProviderTest.probeLocations());
        List<String> arguments = new ArrayList<>(Arrays.asList("--release", "8", "-Xlint:-options", "-cp", dependencies,
                "-d", classes.toString()));
        Path sources = Paths.get("src/com.netflix.security.upki.test/com/netflix/security/upki/test");
        for (String name : new String[] {"CertificateFixture", "CacheFixture", "ProviderTlsFixture", "InstalledResumptionProbe"}) {
            arguments.add(sources.resolve(name + ".java").toString());
        }
        ByteArrayOutputStream errors = new ByteArrayOutputStream();
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, errors, errors, arguments.toArray(new String[0])),
                errors.toString(java.nio.charset.StandardCharsets.UTF_8));
        String configured = System.getenv("UPKI_TEST_JAVA_HOME");
        Path java = Paths.get(configured == null ? System.getProperty("java.home") : configured, "bin",
                System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java");
        Path output = directory.resolve("probe.log");
        Process process = new ProcessBuilder(java.toString(), "-cp", classes + File.pathSeparator + dependencies,
                InstalledResumptionProbe.class.getName(), transport, state)
                .redirectErrorStream(true).redirectOutput(output.toFile()).start();
        if (!process.waitFor(45, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            fail("Compatibility probe timed out: " + Files.readString(output));
        }
        String report = Files.readString(output);
        assertEquals(0, process.exitValue(), report);
        assertTrue(report.contains("PASS installed compatibility " + transport + " " + state), report);
        System.out.print(report);
    }
}
