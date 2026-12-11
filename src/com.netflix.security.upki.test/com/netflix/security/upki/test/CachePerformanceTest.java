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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.concurrent.ExecutionException;

import com.netflix.security.upki.checker.CacheChecker.Outcome;
import com.netflix.security.upki.test.CachePerformanceProbe.Context;
import com.netflix.security.upki.test.CachePerformanceProbe.Measurement;
import com.netflix.security.upki.test.CachePerformanceProbe.Phase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CachePerformanceTest {
    @TempDir
    Path directory;

    Context context;

    @BeforeEach
    void prepare() throws Exception {
        CertificateFixture issuer = new CertificateFixture(new byte[] {120}, false, true, null);
        byte[] scts = CertificateFixture.list(CertificateFixture.sct(1, 150, new byte[0], new byte[] {1}));
        CertificateFixture leaf = new CertificateFixture(new byte[] {121}, true, true, scts, issuer.keys, "CN=localhost");
        CacheFixture.write(directory, MessageDigest.getInstance("SHA-256").digest(issuer.spki), false);
        context = new Context(directory, leaf.certificate, issuer.certificate, Outcome.NOT_REVOKED);
    }

    @ParameterizedTest
    @EnumSource(Phase.class)
    void eachWorkloadMeasuresConcurrentVerifiedOperations(Phase phase) throws Exception {
        Measurement result = CachePerformanceProbe.measure(context, phase, 2, 0, 100);
        assertTrue(result.operations > 0);
        assertTrue(result.nanos > 0);
        assertTrue(result.allocated >= -1);
        assertTrue(result.cpu >= -1);
    }

    @Test
    void workerPreparationFailureIsPropagatedWithoutWaitingForMeasurement() throws Exception {
        Files.write(directory.resolve("index.bin"), new byte[0]);
        ExecutionException failure = assertThrows(ExecutionException.class,
                () -> CachePerformanceProbe.measure(context, Phase.INDEX_LOOKUP, 2, 0, 100));
        assertInstanceOf(IOException.class, failure.getCause());
    }

    @Test
    void workerOperationFailureIsNotCountedAsASuccessfulMeasurement() throws Exception {
        Files.write(directory.resolve("index.bin"), new byte[0]);
        ExecutionException failure = assertThrows(ExecutionException.class,
                () -> CachePerformanceProbe.measure(context, Phase.CACHE, 2, 0, 100));
        assertInstanceOf(IllegalStateException.class, failure.getCause());
    }

    @Test
    void invalidMeasurementParametersAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> CachePerformanceProbe.measure(context, Phase.CACHE, 0, 0, 100));
        assertThrows(IllegalArgumentException.class, () -> CachePerformanceProbe.measure(context, Phase.CACHE, 2, -1, 100));
        assertThrows(IllegalArgumentException.class, () -> CachePerformanceProbe.measure(context, Phase.CACHE, 2, 0, 0));
    }
}
