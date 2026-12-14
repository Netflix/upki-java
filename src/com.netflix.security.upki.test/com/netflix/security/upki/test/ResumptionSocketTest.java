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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.checker.ConfiguredChecks;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResumptionSocketTest {
    @Test
    void implicitStreamHandshakeChecksOnceBeforePayload() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        AtomicInteger checks = new AtomicInteger();
        try (SSLSocket socket = wrap(delegate, session -> checks.incrementAndGet())) {
            InputStream input = socket.getInputStream();
            OutputStream output = socket.getOutputStream();
            assertEquals(0, checks.get());
            assertEquals(0, input.available());
            output.write(new byte[] {99});
            assertEquals(42, input.read());
            assertEquals(1, checks.get());
            assertEquals(1, delegate.handshakes);
            assertEquals(99, delegate.output.toByteArray()[0]);
        }
    }

    @Test
    void rejectionIsStickyClosesTransportAndDoesNotPublishSessionOrEvent() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        SSLHandshakeException rejected = new SSLHandshakeException("revoked");
        SSLSocket socket = wrap(delegate, session -> { throw rejected; });
        CompletableFuture<HandshakeCompletedEvent> event = new CompletableFuture<>();
        socket.addHandshakeCompletedListener(event::complete);
        assertSame(rejected, assertThrows(SSLHandshakeException.class, () -> socket.getInputStream().read()));
        assertSame(rejected, assertThrows(SSLHandshakeException.class, () -> socket.getOutputStream().write(99)));
        assertSame(rejected, assertThrows(SSLHandshakeException.class, socket::startHandshake));
        assertFalse(socket.getSession().isValid());
        assertFalse(event.isDone());
        assertEquals(0, delegate.output.size());
        assertEquals(1, delegate.input.available());
        assertTrue(delegate.closed);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unavailableSessionStateFailsHandshakeWithoutPayloadOrAssessment(boolean invalidType) throws Exception {
        SSLContext context = context();
        ConfiguredChecks checks = new ConfiguredChecks(UpkiConfiguration.defaults());
        ScriptedSocket delegate = new ScriptedSocket();
        if (invalidType) {
            delegate.session.putValue(TlsResumptionProbe.EVIDENCE, "not verification state");
        }
        try (SSLSocket socket = wrap(delegate, TlsResumptionProbe.sessionCheck(context, checks))) {
            CompletableFuture<HandshakeCompletedEvent> event = new CompletableFuture<>();
            socket.addHandshakeCompletedListener(event::complete);
            SSLHandshakeException failure = assertThrows(SSLHandshakeException.class,
                    () -> socket.getInputStream().read());
            assertTrue(failure.getMessage().startsWith("UPKI session verification state is unavailable"));
            assertTrue(failure.getMessage().contains("TLS provider: " + context.getProvider().getName()));
            assertNull(failure.getCause());
            assertSame(failure, assertThrows(SSLHandshakeException.class,
                    () -> socket.getOutputStream().write(99)));
            assertSame(failure, assertThrows(SSLHandshakeException.class, socket::startHandshake));
            assertFalse(socket.getSession().isValid());
            assertFalse(event.isDone());
            assertTrue(delegate.closed);
            assertEquals(1, delegate.handshakes);
            assertEquals(0, delegate.output.size());
            assertEquals(1, delegate.input.available());
            assertEquals(0, checks.diagnostics().assessments());
        }
    }

    @Test
    void listenerObservesWrapperOnlyAfterAcceptance() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        AtomicInteger checks = new AtomicInteger();
        try (SSLSocket socket = wrap(delegate, session -> checks.incrementAndGet())) {
            CompletableFuture<HandshakeCompletedEvent> event = new CompletableFuture<>();
            socket.addHandshakeCompletedListener(completed -> {
                assertEquals(1, checks.get());
                event.complete(completed);
            });
            socket.startHandshake();
            assertSame(socket, event.get(10, TimeUnit.SECONDS).getSocket());
            assertSame(delegate.getSession(), socket.getSession());
        }
    }

    @Test
    void ordinaryHandshakeFailureIsPreservedAndDoesNotReachPolicy() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        IOException transport = new IOException("transport failed");
        delegate.handshakeFailure = transport;
        AtomicInteger checks = new AtomicInteger();
        try (SSLSocket socket = wrap(delegate, session -> checks.incrementAndGet())) {
            assertSame(transport, assertThrows(IOException.class, socket::startHandshake));
            assertEquals(0, checks.get());
        }
    }

    @Test
    void closeDoesNotWaitForPolicyOrAllowLateAcceptance() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        SSLSocket socket = wrap(delegate, session -> {
            entered.countDown();
            try {
                if (!release.await(10, TimeUnit.SECONDS)) {
                    throw new AssertionError("policy release timed out");
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
        });
        try (var worker = Executors.newSingleThreadExecutor()) {
            var writing = worker.submit(() -> {
                assertThrows(IOException.class, () -> socket.getOutputStream().write(99));
            });
            try {
                assertTrue(entered.await(10, TimeUnit.SECONDS));
                socket.close();
                assertTrue(delegate.closed);
            } finally {
                release.countDown();
                socket.close();
            }
            writing.get(10, TimeUnit.SECONDS);
            assertEquals(0, delegate.output.size());
            assertFalse(socket.getSession().isValid());
        }
    }

    @Test
    void concurrentReadAndWriteShareOneAssessment() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        AtomicInteger checks = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (SSLSocket socket = wrap(delegate, session -> {
            checks.incrementAndGet();
            entered.countDown();
            try {
                if (!release.await(10, TimeUnit.SECONDS)) {
                    throw new AssertionError("policy release timed out");
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
        }); var workers = Executors.newFixedThreadPool(2)) {
            var reading = workers.submit(() -> socket.getInputStream().read());
            try {
                assertTrue(entered.await(10, TimeUnit.SECONDS));
                var writing = workers.submit(() -> {
                    socket.getOutputStream().write(99);
                    return null;
                });
                release.countDown();
                writing.get(10, TimeUnit.SECONDS);
                assertEquals(42, reading.get(10, TimeUnit.SECONDS));
                assertEquals(1, checks.get());
                assertEquals(1, delegate.handshakes);
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void alpnSelectorAndSocketOptionsApplyToTheActualTransportWithoutExposingIt() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        try (SSLSocket socket = wrap(delegate, session -> {})) {
            java.util.function.BiFunction<SSLSocket, java.util.List<String>, String> selector = (selected, protocols) -> {
                assertSame(socket, selected);
                return protocols.get(0);
            };
            socket.setHandshakeApplicationProtocolSelector(selector);
            assertSame(selector, socket.getHandshakeApplicationProtocolSelector());
            assertEquals("h2", delegate.getHandshakeApplicationProtocolSelector().apply(delegate, java.util.List.of("h2")));
            socket.setHandshakeApplicationProtocolSelector(null);
            assertNull(socket.getHandshakeApplicationProtocolSelector());
            assertSame(socket, socket.setOption(java.net.StandardSocketOptions.TCP_NODELAY, true));
            assertTrue(delegate.getOption(java.net.StandardSocketOptions.TCP_NODELAY));
        }
    }

    @Test
    void serverModePassesThroughWithoutServerCertificateAssessment() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        AtomicInteger checks = new AtomicInteger();
        try (SSLSocket socket = wrap(delegate, session -> checks.incrementAndGet())) {
            socket.setUseClientMode(false);
            socket.startHandshake();
            socket.getOutputStream().write(99);
            assertEquals(0, checks.get());
            assertEquals(1, delegate.output.size());
        }
    }

    @Test
    void closeFailureDoesNotReplaceConfirmedRevocation() throws Exception {
        ScriptedSocket delegate = new ScriptedSocket();
        delegate.closeFailure = new IOException("close failed");
        SSLHandshakeException rejected = new SSLHandshakeException("revoked");
        SSLSocket socket = wrap(delegate, session -> { throw rejected; });
        assertSame(rejected, assertThrows(SSLHandshakeException.class, socket::startHandshake));
        assertEquals(1, rejected.getSuppressed().length);
        assertSame(delegate.closeFailure, rejected.getSuppressed()[0]);
        assertEquals(0, delegate.output.size());
    }

    private static SSLSocket wrap(SSLSocket delegate, ResumptionContext.Check check) throws Exception {
        return ResumptionSocketFactory.wrap(delegate, check, context().createSSLEngine().getSession());
    }

    private static SSLContext context() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS", "SunJSSE");
        context.init(null, null, null);
        return context;
    }

    private static final class ScriptedSocket extends DelegatingTestSocket {
        final ByteArrayInputStream input = new ByteArrayInputStream(new byte[] {42});
        final ByteArrayOutputStream output = new ByteArrayOutputStream();
        int handshakes;
        boolean closed;
        IOException handshakeFailure;
        IOException closeFailure;
        final SSLSession session;

        ScriptedSocket() throws Exception {
            super((SSLSocket) context().getSocketFactory().createSocket());
            session = context().createSSLEngine().getSession();
        }

        @Override public void startHandshake() throws IOException {
            handshakes++;
            if (handshakeFailure != null) {
                throw handshakeFailure;
            }
        }
        @Override public InputStream getInputStream() { return input; }
        @Override public OutputStream getOutputStream() { return output; }
        @Override public SSLSession getSession() { return session; }
        @Override public void close() throws IOException {
            closed = true;
            if (closeFailure != null) {
                throw closeFailure;
            }
        }
    }
}
