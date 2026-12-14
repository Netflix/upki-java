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

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.util.Collections;

import com.netflix.security.upki.checker.CacheChecker;
import com.netflix.security.upki.checker.CacheChecker.Outcome;
import com.netflix.security.upki.checker.RevocationInput;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class CacheAllocationTest {
    @TempDir
    Path directory;

    @Test
    void columnSizeDoesNotDrivePerAssessmentAllocation() throws Exception {
        java.lang.management.ThreadMXBean platform = ManagementFactory.getThreadMXBean();
        assumeTrue(platform instanceof com.sun.management.ThreadMXBean, "VM has no per-thread allocation accounting");
        com.sun.management.ThreadMXBean memory = (com.sun.management.ThreadMXBean) platform;
        assumeTrue(memory.isThreadAllocatedMemorySupported() && memory.isThreadAllocatedMemoryEnabled(),
                "Per-thread allocation accounting must be enabled");
        byte[] issuer = new byte[32];
        byte[] log = new byte[32];
        log[0] = 1;
        CacheFixture.write(directory, issuer, false);
        RevocationInput input = new RevocationInput(issuer, new byte[] {1},
                Collections.singletonList(new RevocationInput.Timestamp(log, 150)));
        CacheChecker checker = new CacheChecker(Collections.singletonList(directory));
        for (int payload : new int[] {0, 1 << 20, 16 << 20}) {
            CacheMemoryProbe.write(directory.resolve("test.filter"), issuer, payload, "valid");
            for (int i = 0; i < 10; i++) {
                check(checker, input);
            }
            int samples = 50;
            long thread = Thread.currentThread().threadId();
            long before = memory.getThreadAllocatedBytes(thread);
            for (int i = 0; i < samples; i++) {
                check(checker, input);
            }
            long allocated = (memory.getThreadAllocatedBytes(thread) - before) / samples;
            // A single filter must not pay for the larger multi-filter scan buffer or column copies.
            assertTrue(allocated < 32 * 1024,
                    () -> payload + "-byte column allocated " + allocated + " bytes per assessment");
        }
    }

    private static void check(CacheChecker checker, RevocationInput input) {
        if (checker.check(input).outcome() != Outcome.NOT_REVOKED) {
            fail("Unexpected synthetic cache assessment");
        }
    }
}
