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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLHandshakeException;

import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.checker.ConfiguredChecks;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResumptionEngineTest {
    @Test
    void wrapDoesNotConsumeApplicationDataOrReportCompletionBeforeTask() throws Exception {
        AtomicInteger checks = new AtomicInteger();
        ScriptedEngine delegate = new ScriptedEngine();
        SSLEngine engine = ResumptionContext.clients(context(), session -> checks.incrementAndGet()).wrap(delegate);
        ByteBuffer application = ByteBuffer.wrap(new byte[] {99});
        ByteBuffer network = ByteBuffer.allocate(32);
        SSLEngineResult result = engine.wrap(application, network);
        assertEquals(HandshakeStatus.NEED_TASK, result.getHandshakeStatus());
        assertEquals(0, application.position());
        assertEquals(0, delegate.applicationConsumed);
        assertEquals(0, checks.get());
        Runnable task = engine.getDelegatedTask();
        assertNotNull(task);
        assertNull(engine.getDelegatedTask());
        task.run();
        assertEquals(1, checks.get());
        assertEquals(HandshakeStatus.NEED_WRAP, engine.getHandshakeStatus());
        result = engine.wrap(application, network);
        assertEquals(HandshakeStatus.FINISHED, result.getHandshakeStatus());
        assertEquals(0, application.position());
        engine.wrap(application, network);
        assertEquals(1, application.position());
    }

    @Test
    void unwrapWithholdsPlaintextUntilTaskAndPreservesOverflow() throws Exception {
        ScriptedEngine delegate = new ScriptedEngine();
        SSLEngine engine = ResumptionContext.clients(context(), session -> {}).wrap(delegate);
        ByteBuffer destination = ByteBuffer.allocate(4);
        SSLEngineResult result = engine.unwrap(ByteBuffer.wrap(new byte[] {1}), destination);
        assertEquals(HandshakeStatus.NEED_TASK, result.getHandshakeStatus());
        assertEquals(0, result.bytesProduced());
        assertArrayEquals(new byte[4], destination.array());
        engine.getDelegatedTask().run();
        assertEquals(HandshakeStatus.NEED_UNWRAP_AGAIN, engine.getHandshakeStatus());
        result = engine.unwrap(ByteBuffer.allocate(0), ByteBuffer.allocate(0));
        assertEquals(Status.BUFFER_OVERFLOW, result.getStatus());
        assertEquals(HandshakeStatus.NEED_UNWRAP_AGAIN, result.getHandshakeStatus());
        ByteBuffer[] outputs = {ByteBuffer.allocate(0), destination};
        result = engine.unwrap(ByteBuffer.allocate(0), outputs, 1, 1);
        assertEquals(HandshakeStatus.FINISHED, result.getHandshakeStatus());
        assertEquals(1, result.bytesProduced());
        assertEquals(42, destination.get(0));
    }

    @Test
    void rejectionIsStickyAndDoesNotExposeBufferedPlaintext() throws Exception {
        SSLHandshakeException rejection = new SSLHandshakeException("revoked");
        SSLEngine engine = ResumptionContext.clients(context(), session -> { throw rejection; }).wrap(new ScriptedEngine());
        ByteBuffer output = ByteBuffer.allocate(32);
        engine.unwrap(ByteBuffer.wrap(new byte[] {1}), output);
        engine.getDelegatedTask().run();
        assertNotEquals(HandshakeStatus.NOT_HANDSHAKING, engine.getHandshakeStatus());
        assertSame(rejection, assertThrows(SSLHandshakeException.class,
                () -> engine.unwrap(ByteBuffer.allocate(0), output)));
        assertSame(rejection, assertThrows(SSLHandshakeException.class,
                () -> engine.wrap(ByteBuffer.wrap(new byte[] {99}), output)));
        assertArrayEquals(new byte[32], output.array());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unavailableSessionStateFailsHandshakeWithoutPayloadOrAssessment(boolean invalidType) throws Exception {
        SSLContext context = context();
        ConfiguredChecks checks = new ConfiguredChecks(UpkiConfiguration.defaults());
        ScriptedEngine delegate = new ScriptedEngine();
        if (invalidType) {
            delegate.getSession().putValue(TlsResumptionProbe.EVIDENCE, "not verification state");
        }
        SSLEngine engine = ResumptionContext.clients(context, TlsResumptionProbe.sessionCheck(context, checks)).wrap(delegate);
        ByteBuffer plaintext = ByteBuffer.allocate(32);
        engine.unwrap(ByteBuffer.wrap(new byte[] {1}), plaintext);
        engine.getDelegatedTask().run();
        ByteBuffer application = ByteBuffer.wrap(new byte[] {99});
        SSLHandshakeException failure = assertThrows(SSLHandshakeException.class,
                () -> engine.wrap(application, ByteBuffer.allocate(32)));
        assertTrue(failure.getMessage().startsWith("UPKI session verification state is unavailable"));
        assertTrue(failure.getMessage().contains("TLS provider: " + context.getProvider().getName()));
        assertNull(failure.getCause());
        assertSame(failure, assertThrows(SSLHandshakeException.class,
                () -> engine.unwrap(ByteBuffer.allocate(0), plaintext)));
        assertEquals(0, application.position());
        assertEquals(0, delegate.applicationConsumed);
        assertArrayEquals(new byte[32], plaintext.array());
        assertEquals(0, checks.diagnostics().assessments());
    }

    @Test
    void pendingTaskDoesNotBlockIoAndClosureCannotBeUndoneByTaskCompletion() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        SSLEngine engine = ResumptionContext.clients(context(), session -> {
            entered.countDown();
            try {
                if (!release.await(10, TimeUnit.SECONDS)) {
                    throw new AssertionError("task release timed out");
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
        }).wrap(new ScriptedEngine());
        engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(32));
        try (var executor = Executors.newSingleThreadExecutor()) {
            var running = executor.submit(engine.getDelegatedTask());
            try {
                assertTrue(entered.await(10, TimeUnit.SECONDS));
                ByteBuffer source = ByteBuffer.wrap(new byte[] {99});
                assertEquals(HandshakeStatus.NEED_TASK, engine.wrap(source, ByteBuffer.allocate(32)).getHandshakeStatus());
                assertEquals(0, source.position());
                engine.closeOutbound();
            } finally {
                release.countDown();
            }
            running.get(10, TimeUnit.SECONDS);
            assertThrows(javax.net.ssl.SSLException.class, () -> engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(32)));
        }
    }

    @Test
    void invalidBuffersAreRejectedBeforeDelegationOrConsumption() throws Exception {
        SSLEngine engine = ResumptionContext.clients(context(), session -> {}).wrap(new ScriptedEngine());
        ByteBuffer source = ByteBuffer.wrap(new byte[] {1});
        assertThrows(java.nio.ReadOnlyBufferException.class,
                () -> engine.unwrap(source, ByteBuffer.allocate(4).asReadOnlyBuffer()));
        assertEquals(0, source.position());
        assertThrows(NullPointerException.class,
                () -> engine.wrap(new ByteBuffer[] {null}, 0, 1, ByteBuffer.allocate(4)));
        assertEquals(HandshakeStatus.NEED_WRAP, engine.getHandshakeStatus());
    }

    @Test
    void unexpectedPolicyTaskFailureCannotLeaveTheGateOpenOrCheckingForever() throws Exception {
        IllegalStateException unexpected = new IllegalStateException("policy failed unexpectedly");
        SSLEngine engine = ResumptionContext.clients(context(), session -> { throw unexpected; }).wrap(new ScriptedEngine());
        engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(32));
        assertSame(unexpected, assertThrows(IllegalStateException.class, engine.getDelegatedTask()::run));
        assertNull(engine.getDelegatedTask());
        assertThrows(javax.net.ssl.SSLException.class,
                () -> engine.wrap(ByteBuffer.wrap(new byte[] {99}), ByteBuffer.allocate(32)));
    }

    @Test
    void serverModeDoesNotRunTheServerCertificateGateAndCanCloseNormally() throws Exception {
        AtomicInteger checks = new AtomicInteger();
        SSLEngine delegate = context().createSSLEngine();
        SSLEngine engine = ResumptionContext.clients(context(), session -> checks.incrementAndGet()).wrap(delegate);
        engine.setUseClientMode(false);
        engine.closeOutbound();
        engine.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(32768));
        assertEquals(0, checks.get());
        assertEquals(delegate.isOutboundDone(), engine.isOutboundDone());
    }

    @Test
    void alpnSelectorSeesTheCheckedEngineRatherThanItsDelegate() throws Exception {
        ScriptedEngine delegate = new ScriptedEngine();
        SSLEngine engine = ResumptionContext.clients(context(), session -> {}).wrap(delegate);
        java.util.function.BiFunction<SSLEngine, java.util.List<String>, String> selector = (selected, protocols) -> {
            assertSame(engine, selected);
            return protocols.get(0);
        };
        engine.setHandshakeApplicationProtocolSelector(selector);
        assertSame(selector, engine.getHandshakeApplicationProtocolSelector());
        assertEquals("h2", delegate.getHandshakeApplicationProtocolSelector().apply(delegate, java.util.List.of("h2")));
        engine.setHandshakeApplicationProtocolSelector(null);
        assertNull(engine.getHandshakeApplicationProtocolSelector());
    }

    @Test
    void contextForwardsEngineParametersAndServerMode() throws Exception {
        ResumptionContext context = ResumptionContext.clients(context(), session -> {});
        SSLEngine engine = context.createSSLEngine("localhost", 443);
        assertEquals("localhost", engine.getPeerHost());
        assertEquals(443, engine.getPeerPort());
        var parameters = engine.getSSLParameters();
        parameters.setApplicationProtocols(new String[] {"h2", "http/1.1"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        engine.setSSLParameters(parameters);
        assertArrayEquals(new String[] {"h2", "http/1.1"}, engine.getSSLParameters().getApplicationProtocols());
        assertEquals("HTTPS", engine.getSSLParameters().getEndpointIdentificationAlgorithm());
        assertNotNull(context.getSocketFactory());
        assertNotNull(context.getServerSocketFactory());
        engine.setUseClientMode(false);
        assertEquals(false, engine.getUseClientMode());
    }

    private static SSLContext context() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS", "SunJSSE");
        context.init(null, null, null);
        return context;
    }

    private static final class ScriptedEngine extends DelegatingTestEngine {
        boolean finished;
        int applicationConsumed;

        ScriptedEngine() throws Exception {
            super(context().createSSLEngine("localhost", 443));
            delegate.setUseClientMode(true);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] sources, int offset, int length, ByteBuffer destination) {
            int consumed = 0;
            for (int i = offset; i < offset + length; i++) {
                consumed += sources[i].remaining();
                sources[i].position(sources[i].limit());
            }
            applicationConsumed += consumed;
            HandshakeStatus status = finished ? HandshakeStatus.NOT_HANDSHAKING : HandshakeStatus.FINISHED;
            finished = true;
            return new SSLEngineResult(Status.OK, status, consumed, 0);
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer source, ByteBuffer[] destinations, int offset, int length) {
            if (!destinations[offset].hasRemaining()) {
                return new SSLEngineResult(Status.BUFFER_OVERFLOW, getHandshakeStatus(), 0, 0);
            }
            source.get();
            destinations[offset].put((byte) 42);
            finished = true;
            return new SSLEngineResult(Status.OK, HandshakeStatus.FINISHED, 1, 1);
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return finished ? HandshakeStatus.NOT_HANDSHAKING : HandshakeStatus.NEED_WRAP;
        }
    }
}
