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

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;

import com.netflix.security.upki.RevocationChecker;
import com.netflix.security.upki.RevocationResult;
import com.netflix.security.upki.RevocationResult.Finding;
import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;

import static com.netflix.security.upki.test.UpkiProviderProbe.require;

/** Sparse filters exercise the production cache path in a deliberately small heap. */
public final class CacheMemoryProbe {
    public static void main(String[] args) throws Exception {
        require(args.length == 1, "choose a memory scenario");
        String scenario = args[0];
        require(scenario.equals("valid") || scenario.equals("corrupt") || scenario.equals("metadata")
                || scenario.equals("wide") || scenario.equals("exceptions") || scenario.equals("matching-exceptions")
                || scenario.equals("issuers"), "unknown scenario");
        try (ProviderTlsFixture fixture = new ProviderTlsFixture()) {
            fixture.cache(false);
            byte[] issuer = MessageDigest.getInstance("SHA-256").digest(fixture.issuer.spki);
            long payload = scenario.equals("wide") ? (1L << 31) + 8 : 64L << 20;
            write(fixture.cache.resolve("test.filter"), issuer, payload, scenario);
            for (CacheFailure policy : CacheFailure.values()) {
                UpkiConfiguration configuration = UpkiConfiguration.builder()
                        .enabled(true)
                        .cacheDirectory(fixture.cache)
                        .missingIndex(Handling.FAIL)
                        .cacheFailure(policy)
                        .missingScts(Handling.FAIL)
                        .coverage(Handling.IGNORE)
                        .unsupportedVerification(Handling.FAIL)
                        .build();
                RevocationChecker checker = new RevocationChecker(configuration);
                RevocationResult result = checker.check(fixture.leaf.certificate, fixture.issuer.certificate);
                boolean malformed = scenario.equals("corrupt") || scenario.equals("metadata");
                boolean revoked = scenario.equals("wide") || scenario.equals("matching-exceptions");
                Finding expected = malformed ? Finding.FAILED : revoked ? Finding.REVOKED
                        : scenario.equals("issuers") ? Finding.NOT_ENROLLED : Finding.NOT_REVOKED;
                require(result.finding() == expected, "unexpected result: " + result.finding());
                require(result.failures().isEmpty() != malformed, "failure evidence lost");
                require(checker.diagnostics().assessments() == 1, "assessment not recorded");
                require(checker.diagnostics().cacheFailOpen() == (malformed && policy == CacheFailure.FAIL_OPEN ? 1 : 0),
                        "fail-open policy not applied");
                require(checker.diagnostics().policyRejected() == (revoked || malformed && policy == CacheFailure.FAIL_CLOSED ? 1 : 0),
                        "fail-closed policy not applied");
            }
        }
        System.out.println("PASS cache memory " + scenario + " java=" + System.getProperty("java.version"));
    }

    static void write(Path path, byte[] issuer, long payload, String scenario) throws Exception {
        byte[] log = new byte[32];
        log[0] = 1;
        if (scenario.equals("issuers")) {
            writeIssuers(path, log);
            return;
        }
        int exceptions = scenario.endsWith("exceptions") ? 65535 : 0;
        boolean wide = scenario.equals("wide");
        ByteBuffer header = ByteBuffer.allocate(108);
        header.put((byte) (scenario.equals("corrupt") ? 0 : 4)).put((byte) 0).putShort((short) 1)
                .put(log).putLong(100).putLong(200);
        header.putInt(scenario.equals("metadata") ? 1000000 : 1).put(issuer).putInt(1).put((byte) 1)
                .putInt(0).putInt(wide ? 1 : 0).putInt(0).put((byte) 1).putShort((short) exceptions).flip();
        try (FileChannel file = FileChannel.open(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            write(file, header);
            ByteBuffer serial = ByteBuffer.allocate(scenario.equals("matching-exceptions") ? 2 : 256);
            serial.put((byte) (serial.capacity() - 1));
            if (scenario.equals("matching-exceptions")) {
                serial.put((byte) 121);
            }
            serial.position(0);
            for (int i = 0; i < exceptions; i++) {
                serial.clear();
                write(file, serial);
            }
            ByteBuffer columns = ByteBuffer.allocate(5);
            columns.put((byte) 1).putInt((int) (payload / 8)).flip();
            write(file, columns);
            file.position(file.position() + payload);
            ByteBuffer exact = ByteBuffer.allocate(wide ? 12 : 4);
            exact.putInt(wide ? 1 : 0);
            if (wide) {
                exact.putLong(1);
            }
            exact.flip();
            write(file, exact);
        }
    }

    private static void writeIssuers(Path path, byte[] log) throws Exception {
        int count = 300000;
        ByteBuffer header = ByteBuffer.allocate(56);
        header.put((byte) 4).put((byte) 0).putShort((short) 1).put(log).putLong(100).putLong(200).putInt(count).flip();
        try (FileChannel file = FileChannel.open(path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            write(file, header);
            ByteBuffer blocks = ByteBuffer.allocate(8192);
            byte[] prefix = new byte[28];
            byte[] fields = new byte[20];
            for (int i = 0; i < count; i++) {
                if (blocks.remaining() < 52) {
                    blocks.flip();
                    write(file, blocks);
                    blocks.clear();
                }
                blocks.put(prefix).putInt(i).put(fields);
            }
            blocks.flip();
            write(file, blocks);
            write(file, ByteBuffer.allocate(5));
        }
    }

    private static void write(FileChannel file, ByteBuffer bytes) throws Exception {
        while (bytes.hasRemaining()) {
            int written = file.write(bytes);
            require(written != 0, "no progress writing fixture");
        }
    }
}
