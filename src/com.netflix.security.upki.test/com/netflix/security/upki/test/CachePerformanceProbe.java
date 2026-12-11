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

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.netflix.security.upki.RevocationChecker;
import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;
import com.netflix.security.upki.cache.RevocationIndex;
import com.netflix.security.upki.checker.CacheChecker;
import com.netflix.security.upki.checker.CacheChecker.Outcome;
import com.netflix.security.upki.checker.CertificateInputs;
import com.netflix.security.upki.checker.RevocationInput;
import com.netflix.security.upki.checker.RevocationInput.Timestamp;
import com.netflix.security.upki.clubcard.Clubcard.Status;
import com.netflix.security.upki.clubcard.ClubcardReader;
import com.netflix.security.upki.clubcard.ClubcardReader.Query;

/** Fork separately for each workload; use an isolated, unchanging cache snapshot. */
public final class CachePerformanceProbe {
    enum Phase {
        INDEX_OPEN, INDEX_LOOKUP, FILTER_OPEN, MEMBERSHIP, CACHE, CHECKER
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 8) {
            throw new IllegalArgumentException("Expected cache-directory chain.pem outcome phase threads warmup-ms measurement-ms label");
        }
        List<Certificate> chain;
        try (InputStream stream = Files.newInputStream(Paths.get(args[1]))) {
            chain = new ArrayList<Certificate>(CertificateFactory.getInstance("X.509").generateCertificates(stream));
        }
        if (chain.size() < 2) {
            throw new IllegalArgumentException("Supply the leaf followed by its authenticated issuer");
        }
        Context context = new Context(Paths.get(args[0]), (X509Certificate) chain.get(0), (X509Certificate) chain.get(1),
                Outcome.valueOf(args[2]));
        Phase phase = Phase.valueOf(args[3].toUpperCase(Locale.ROOT).replace('-', '_'));
        int threads = Integer.parseInt(args[4]);
        long warmup = Long.parseLong(args[5]);
        long measurement = Long.parseLong(args[6]);
        System.err.println("java=" + System.getProperty("java.version") + " processors=" + Runtime.getRuntime().availableProcessors()
                + " index-bytes=" + Files.size(context.directory.resolve("index.bin"))
                + " filters=" + context.filters.size() + " scts=" + context.input.timestamps().size()
                + " warmup-ms=" + warmup + " measurement-ms=" + measurement);
        Measurement result = measure(context, phase, threads, warmup, measurement);
        System.out.println("label,phase,threads,operations,seconds,ops_per_second,allocated_bytes_per_op,cpu_ns_per_op");
        System.out.printf(Locale.ROOT, "%s,%s,%d,%d,%.6f,%.2f,%.2f,%.2f%n", args[7], phase.name().toLowerCase(Locale.ROOT),
                threads, result.operations, result.seconds(), result.operations / result.seconds(),
                result.allocated < 0 ? -1 : (double) result.allocated / result.operations,
                result.cpu < 0 ? -1 : (double) result.cpu / result.operations);
    }

    static Measurement measure(Context context, Phase phase, int threads, long warmupMillis, long measurementMillis) throws Exception {
        if (threads <= 0 || warmupMillis < 0 || measurementMillis <= 0) {
            throw new IllegalArgumentException("Positive threads and measurement duration, and nonnegative warmup, are required");
        }
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        long[] deadline = new long[1];
        List<Future<Measurement>> futures = new ArrayList<Future<Measurement>>();
        try {
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    boolean announced = false;
                    try (Task task = new Task(context, phase)) {
                        task.prepare();
                        long warmStart = System.nanoTime();
                        do {
                            task.run();
                        } while (System.nanoTime() - warmStart < TimeUnit.MILLISECONDS.toNanos(warmupMillis));
                        java.lang.management.ThreadMXBean platform = ManagementFactory.getThreadMXBean();
                        com.sun.management.ThreadMXBean memory = platform instanceof com.sun.management.ThreadMXBean
                                ? (com.sun.management.ThreadMXBean) platform : null;
                        long thread = Thread.currentThread().getId();
                        ready.countDown();
                        announced = true;
                        start.await();
                        long allocated = allocated(memory, thread);
                        long cpu = platform.isCurrentThreadCpuTimeSupported() && platform.isThreadCpuTimeEnabled()
                                ? platform.getCurrentThreadCpuTime() : -1;
                        long operations = 0;
                        while (System.nanoTime() < deadline[0]) {
                            task.run();
                            operations++;
                        }
                        long end = System.nanoTime();
                        long allocatedEnd = allocated(memory, thread);
                        long cpuEnd = cpu < 0 ? -1 : platform.getCurrentThreadCpuTime();
                        return new Measurement(operations, end,
                                allocated < 0 || allocatedEnd < 0 ? -1 : allocatedEnd - allocated,
                                cpu < 0 || cpuEnd < 0 ? -1 : cpuEnd - cpu);
                    } finally {
                        if (!announced) {
                            ready.countDown();
                        }
                    }
                }));
            }
            if (!ready.await(warmupMillis + 60000, TimeUnit.MILLISECONDS)) {
                throw new IllegalStateException("Workers did not finish warmup");
            }
            for (Future<Measurement> future : futures) {
                if (future.isDone()) {
                    future.get();
                    throw new IllegalStateException("Worker exited before measurement");
                }
            }
            long begin = System.nanoTime();
            deadline[0] = begin + TimeUnit.MILLISECONDS.toNanos(measurementMillis);
            start.countDown();
            long operations = 0;
            long end = begin;
            long allocated = 0;
            long cpu = 0;
            for (Future<Measurement> future : futures) {
                Measurement worker = future.get(measurementMillis + 60000, TimeUnit.MILLISECONDS);
                operations += worker.operations;
                end = Math.max(end, worker.nanos);
                allocated = allocated < 0 || worker.allocated < 0 ? -1 : allocated + worker.allocated;
                cpu = cpu < 0 || worker.cpu < 0 ? -1 : cpu + worker.cpu;
            }
            if (operations == 0) {
                throw new IllegalStateException("Measurement completed without operations");
            }
            return new Measurement(operations, end - begin, allocated, cpu);
        } finally {
            start.countDown();
            pool.shutdownNow();
            if (!pool.awaitTermination(60, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Benchmark workers did not terminate");
            }
        }
    }

    private static long allocated(com.sun.management.ThreadMXBean memory, long thread) {
        return memory != null && memory.isThreadAllocatedMemorySupported() && memory.isThreadAllocatedMemoryEnabled()
                ? memory.getThreadAllocatedBytes(thread) : -1;
    }

    static final class Measurement {
        final long operations;
        final long nanos;
        final long allocated;
        final long cpu;

        Measurement(long operations, long nanos, long allocated, long cpu) {
            this.operations = operations;
            this.nanos = nanos;
            this.allocated = allocated;
            this.cpu = cpu;
        }

        double seconds() {
            return nanos / 1e9;
        }
    }

    static final class Context {
        final Path directory;
        final X509Certificate leaf;
        final X509Certificate issuer;
        final Outcome expected;
        final RevocationInput input;
        final byte[][] logIds;
        final long[] timestamps;
        final List<Path> filters = new ArrayList<Path>();
        final CacheChecker cache;
        final RevocationChecker checker;

        Context(Path directory, X509Certificate leaf, X509Certificate issuer, Outcome expected) throws Exception {
            this.directory = directory;
            this.leaf = leaf;
            this.issuer = issuer;
            this.expected = expected;
            input = CertificateInputs.read(leaf, issuer);
            logIds = new byte[input.timestamps().size()][];
            timestamps = new long[logIds.length];
            for (int i = 0; i < logIds.length; i++) {
                logIds[i] = input.timestamps().get(i).logId();
                timestamps[i] = input.timestamps().get(i).timestamp();
            }
            cache = new CacheChecker(Collections.singletonList(directory));
            verify(cache.check(input).outcome());
            Set<String> names = new LinkedHashSet<String>();
            try (RevocationIndex index = RevocationIndex.open(directory)) {
                for (Timestamp timestamp : input.timestamps()) {
                    names.addAll(index.lookup(timestamp.logId(), timestamp.timestamp()));
                }
            }
            for (String name : names) {
                filters.add(directory.resolve(name));
            }
            if (filters.isEmpty()) {
                throw new IllegalArgumentException("The snapshot must contain covering filters");
            }
            checker = new RevocationChecker(UpkiConfiguration.builder().enabled(true).cacheDirectory(directory)
                    .missingIndex(Handling.FAIL).cacheFailure(CacheFailure.FAIL_CLOSED).missingScts(Handling.FAIL)
                    .coverage(Handling.IGNORE).unsupportedVerification(Handling.FAIL).build());
        }

        void verify(Outcome actual) {
            if (actual != expected) {
                throw new IllegalStateException("Expected " + expected + ", observed " + actual);
            }
        }
    }

    private static final class Task implements Closeable {
        private final Context context;
        private final Phase phase;
        private final List<Query> queries = new ArrayList<Query>();
        private RevocationIndex index;

        Task(Context context, Phase phase) {
            this.context = context;
            this.phase = phase;
        }

        void prepare() throws IOException {
            if (phase == Phase.INDEX_LOOKUP) {
                index = RevocationIndex.open(context.directory);
            } else if (phase == Phase.MEMBERSHIP) {
                for (Path path : context.filters) {
                    queries.add(ClubcardReader.open(path, context.input.key()));
                }
            }
        }

        void run() throws Exception {
            switch (phase) {
                case INDEX_OPEN:
                    try (RevocationIndex opened = RevocationIndex.open(context.directory)) {
                        if (opened == null) {
                            throw new AssertionError("Missing opened index");
                        }
                    }
                    break;
                case INDEX_LOOKUP:
                    int names = 0;
                    for (int i = 0; i < context.logIds.length; i++) {
                        names += index.lookup(context.logIds[i], context.timestamps[i]).size();
                    }
                    if (names == 0) {
                        throw new IllegalStateException("Index no longer covers the input");
                    }
                    break;
                case FILTER_OPEN:
                    ClubcardReader.Workspace workspace = new ClubcardReader.Workspace();
                    for (Path path : context.filters) {
                        try (Query query = workspace.open(path, context.input.key())) {
                            if (query == null) {
                                throw new AssertionError("Missing opened filter");
                            }
                        }
                    }
                    break;
                case MEMBERSHIP:
                    boolean good = false;
                    boolean enrolled = false;
                    for (Query query : queries) {
                        Status status = Status.NOT_COVERED;
                        for (int i = 0; i < context.logIds.length; i++) {
                            status = query.check(context.logIds[i], context.timestamps[i]);
                            if (status != Status.NOT_COVERED) {
                                break;
                            }
                        }
                        if (status == Status.REVOKED) {
                            context.verify(Outcome.REVOKED);
                            return;
                        }
                        good |= status == Status.NOT_REVOKED;
                        enrolled |= status == Status.NOT_ENROLLED;
                    }
                    context.verify(good ? Outcome.NOT_REVOKED : enrolled ? Outcome.NOT_ENROLLED : Outcome.NOT_COVERED);
                    break;
                case CACHE:
                    context.verify(context.cache.check(context.input).outcome());
                    break;
                case CHECKER:
                    String finding = context.checker.check(context.leaf, context.issuer).finding().name();
                    if (!finding.equals(context.expected.name())) {
                        throw new IllegalStateException("Unexpected checker finding: " + finding);
                    }
                    break;
                default:
                    throw new AssertionError(phase);
            }
        }

        @Override
        public void close() throws IOException {
            IOException failure = null;
            List<Closeable> resources = new ArrayList<Closeable>(queries);
            if (index != null) {
                resources.add(index);
            }
            for (Closeable resource : resources) {
                try {
                    resource.close();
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
}
