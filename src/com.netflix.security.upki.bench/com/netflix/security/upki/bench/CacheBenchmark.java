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

package com.netflix.security.upki.bench;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import com.netflix.security.upki.RevocationChecker;
import com.netflix.security.upki.RevocationResult;
import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;
import com.netflix.security.upki.cache.RevocationIndex;
import com.netflix.security.upki.checker.CacheChecker;
import com.netflix.security.upki.checker.CacheChecker.Outcome;
import com.netflix.security.upki.checker.CertificateInputs;
import com.netflix.security.upki.checker.RevocationInput;
import com.netflix.security.upki.clubcard.Clubcard.Status;
import com.netflix.security.upki.clubcard.ClubcardReader;
import com.netflix.security.upki.clubcard.ClubcardReader.Query;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;

@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 3, jvmArgsAppend = {"-Xms512m", "-Xmx512m"})
public class CacheBenchmark {
    @State(Scope.Benchmark)
    public static class Workload {
        @Param({""})
        public String cacheDirectory;

        @Param({""})
        public String chain;

        @Param({"NOT_REVOKED"})
        public String expected;

        Path directory;
        X509Certificate leaf;
        X509Certificate issuer;
        RevocationInput input;
        byte[][] logIds;
        long[] timestamps;
        final List<Path> filters = new ArrayList<Path>();
        CacheChecker cache;
        RevocationChecker checker;
        Outcome outcome;

        @Setup(Level.Trial)
        public void prepare() throws Exception {
            if (cacheDirectory.isEmpty() || chain.isEmpty()) {
                throw new IllegalArgumentException("Supply -p cacheDirectory=/path/to/cache -p chain=/path/to/chain.pem");
            }
            directory = Paths.get(cacheDirectory);
            List<Certificate> certificates;
            try (InputStream stream = Files.newInputStream(Paths.get(chain))) {
                certificates = new ArrayList<Certificate>(CertificateFactory.getInstance("X.509").generateCertificates(stream));
            }
            if (certificates.size() < 2) {
                throw new IllegalArgumentException("The PEM file must contain the leaf followed by its authenticated issuer");
            }
            leaf = (X509Certificate) certificates.get(0);
            issuer = (X509Certificate) certificates.get(1);
            input = CertificateInputs.read(leaf, issuer);
            outcome = Outcome.valueOf(expected);
            cache = new CacheChecker(Collections.singletonList(directory));
            verify(cache.check(input).outcome());
            logIds = new byte[input.timestamps().size()][];
            timestamps = new long[logIds.length];
            Set<String> names = new LinkedHashSet<String>();
            try (RevocationIndex index = RevocationIndex.open(directory)) {
                for (int i = 0; i < logIds.length; i++) {
                    logIds[i] = input.timestamps().get(i).logId();
                    timestamps[i] = input.timestamps().get(i).timestamp();
                    names.addAll(index.lookup(logIds[i], timestamps[i]));
                }
            }
            if (names.isEmpty()) {
                throw new IllegalArgumentException("The snapshot must contain covering filters");
            }
            for (String name : names) {
                filters.add(directory.resolve(name));
            }
            checker = new RevocationChecker(UpkiConfiguration.builder().enabled(true).cacheDirectory(directory)
                    .missingIndex(Handling.FAIL).cacheFailure(CacheFailure.FAIL_CLOSED).missingScts(Handling.FAIL)
                    .coverage(Handling.IGNORE).unsupportedVerification(Handling.FAIL).build());
        }

        void verify(Outcome actual) {
            if (actual != outcome) {
                throw new IllegalStateException("Expected " + outcome + ", observed " + actual);
            }
        }
    }

    @State(Scope.Thread)
    public static class IndexState {
        RevocationIndex index;

        @Setup(Level.Trial)
        public void open(Workload workload) throws IOException {
            index = RevocationIndex.open(workload.directory);
        }

        @TearDown(Level.Trial)
        public void close() throws IOException {
            if (index != null) {
                index.close();
            }
        }
    }

    @State(Scope.Thread)
    public static class FilterState {
        final List<Query> queries = new ArrayList<Query>();

        @Setup(Level.Trial)
        public void open(Workload workload) throws IOException {
            for (Path path : workload.filters) {
                queries.add(ClubcardReader.open(path, workload.input.key()));
            }
        }

        @TearDown(Level.Trial)
        public void close() throws IOException {
            IOException failure = null;
            for (Query query : queries) {
                try {
                    query.close();
                } catch (IOException error) {
                    if (failure == null) {
                        failure = error;
                    } else {
                        failure.addSuppressed(error);
                    }
                }
            }
            if (failure != null) {
                throw failure;
            }
        }
    }

    @Benchmark
    public RevocationIndex indexOpen(Workload workload) throws IOException {
        try (RevocationIndex index = RevocationIndex.open(workload.directory)) {
            return index;
        }
    }

    @Benchmark
    public void indexLookup(Workload workload, IndexState state, Blackhole sink) throws IOException {
        for (int i = 0; i < workload.logIds.length; i++) {
            sink.consume(state.index.lookup(workload.logIds[i], workload.timestamps[i]));
        }
    }

    @Benchmark
    public void filterOpen(Workload workload, Blackhole sink) throws IOException {
        ClubcardReader.Workspace workspace = new ClubcardReader.Workspace();
        for (Path path : workload.filters) {
            try (Query query = workspace.open(path, workload.input.key())) {
                sink.consume(query);
            }
        }
    }

    @Benchmark
    public Outcome membership(Workload workload, FilterState state) throws IOException {
        boolean good = false;
        boolean enrolled = false;
        for (Query query : state.queries) {
            Status status = Status.NOT_COVERED;
            for (int i = 0; i < workload.logIds.length; i++) {
                status = query.check(workload.logIds[i], workload.timestamps[i]);
                if (status != Status.NOT_COVERED) {
                    break;
                }
            }
            if (status == Status.REVOKED) {
                workload.verify(Outcome.REVOKED);
                return Outcome.REVOKED;
            }
            good |= status == Status.NOT_REVOKED;
            enrolled |= status == Status.NOT_ENROLLED;
        }
        Outcome result = good ? Outcome.NOT_REVOKED : enrolled ? Outcome.NOT_ENROLLED : Outcome.NOT_COVERED;
        workload.verify(result);
        return result;
    }

    @Benchmark
    public CacheChecker.Result cache(Workload workload) {
        CacheChecker.Result result = workload.cache.check(workload.input);
        workload.verify(result.outcome());
        return result;
    }

    @Benchmark
    public RevocationResult checker(Workload workload) throws CertificateException {
        RevocationResult result = workload.checker.check(workload.leaf, workload.issuer);
        if (!result.finding().name().equals(workload.expected)) {
            throw new IllegalStateException("Unexpected checker finding: " + result.finding());
        }
        return result;
    }
}
