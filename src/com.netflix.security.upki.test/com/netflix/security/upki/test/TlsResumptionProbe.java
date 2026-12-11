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
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

import com.netflix.security.provider.UpkiProvider;
import com.netflix.security.upki.RevocationResult.Finding;
import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;
import com.netflix.security.upki.checker.AuthenticatedPaths;
import com.netflix.security.upki.checker.ConfiguredChecks;
import com.netflix.security.upki.checker.RevocationEnforcer.Rejection;

/** End-to-end acceptance through the installed provider's SSLContext services. */
public final class TlsResumptionProbe {
    static final String EVIDENCE = "com.netflix.security.ssl.SessionChecks.evidence";

    public static void main(String[] args) throws Exception {
        String protocol = args[0];
        String transport = args[1];
        String state = args[2];
        boolean loseState = state.startsWith("missing-state") || state.equals("invalid-state");
        boolean operational = state.startsWith("cache-fail");
        boolean failOpen = state.endsWith("open");
        boolean defaultContext = state.equals("default");
        try (ProviderTlsFixture fixture = new ProviderTlsFixture()) {
            UpkiConfiguration configuration = UpkiConfiguration.builder().cacheDirectory(fixture.cache)
                    .enabled(true).missingIndex(Handling.FAIL)
                    .cacheFailure(failOpen ? CacheFailure.FAIL_OPEN : CacheFailure.FAIL_CLOSED)
                    .missingScts(Handling.FAIL).coverage(Handling.FAIL).unsupportedVerification(Handling.FAIL).build();
            UpkiProvider provider = UpkiProvider.install(configuration);
            TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX", "SunJSSE");
            factory.init(fixture.roots);
            RecordingTrustManager trust = new RecordingTrustManager(
                    (X509ExtendedTrustManager) factory.getTrustManagers()[0]);
            SSLContext client;
            if (defaultContext) {
                Path roots = fixture.directory.resolve("roots.jks");
                try (java.io.OutputStream output = Files.newOutputStream(roots)) {
                    fixture.roots.store(output, "changeit".toCharArray());
                }
                System.setProperty("javax.net.ssl.trustStore", roots.toString());
                System.setProperty("javax.net.ssl.trustStorePassword", "changeit");
                System.setProperty("javax.net.ssl.trustStoreType", "JKS");
                client = SSLContext.getDefault();
            } else if (state.equals("ssl-alias")) {
                client = SSLContext.getInstance("SSL");
                client.init(null, new TrustManager[] {trust}, null);
            } else {
                client = clientContext(trust);
            }
            require(client.getProvider() == provider, "SSLContext bypassed UPKI");
            SSLContext server = serverContext(fixture);
            fixture.cache(false);
            try (Connections connections = switch (transport) {
                case "socket", "socket-write", "socket-read", "socket-session", "socket-layered", "socket-unconnected"
                        -> new SocketConnections(server, protocol, transport);
                case "engine" -> new EngineConnections(server, protocol);
                case "http", "http-async", "https-url", "http2", "http2-async" -> new HttpConnections(server, protocol, transport);
                default -> throw new IllegalArgumentException(transport);
            }) {
                connections.exchange(client, false);
                int fullHandshakes = defaultContext ? 0 : 1;
                require(trust.calls.get() == fullHandshakes, "full handshake did not verify exactly once");
                require(provider.diagnostics().assessments() == 1, "full handshake was not assessed exactly once");
                connections.exchange(client, false);
                require(trust.calls.get() == fullHandshakes, "unchanged-cache connection did not resume");
                require(provider.diagnostics().count(Finding.NOT_REVOKED) == 2, "resumed session was not reassessed");
                if (state.equals("foreign-state")) {
                    SSLSession originalSession = trust.lastSession;
                    UpkiProvider other = new UpkiProvider(configuration);
                    SSLContext otherClient;
                    // Construct an independent context, not a stack through the installed UPKI context.
                    java.security.Security.removeProvider(UpkiProvider.NAME);
                    try {
                        otherClient = SSLContext.getInstance("TLS", other);
                    } finally {
                        java.security.Security.insertProviderAt(provider, 1);
                    }
                    otherClient.init(null, new TrustManager[] {trust}, null);
                    connections.exchange(otherClient, false);
                    require(other.diagnostics().assessments() == 1, "other provider did not assess its handshake");
                    originalSession.putValue(EVIDENCE, trust.lastSession.getValue(EVIDENCE));
                    connections.exchange(client, true);
                    require(trust.calls.get() == 2, "foreign-state rejection retried or did not resume");
                    require(provider.diagnostics().assessments() == 2, "foreign state reached the wrong policy owner");
                } else if (loseState) {
                    if (state.equals("invalid-state")) {
                        trust.lastSession.putValue(EVIDENCE, "not authenticated evidence");
                    } else {
                        trust.lastSession.removeValue(EVIDENCE);
                    }
                    connections.exchange(client, true);
                    require(trust.calls.get() == 1, "missing-state rejection retried or did not resume");
                    require(provider.diagnostics().assessments() == 2, "missing state was reported as a cache assessment");
                } else if (operational) {
                    Files.write(fixture.cache.resolve("index.bin"), new byte[0]);
                    connections.exchange(client, !failOpen);
                    require(trust.calls.get() == 1, "cache-failure connection did not resume");
                    require(provider.diagnostics().count(Finding.FAILED) == 1, "cache failure not diagnosed");
                    require(provider.diagnostics().cacheFailOpen() == (failOpen ? 1 : 0), "cache failure policy changed");
                } else {
                    publishRevocation(fixture);
                    connections.exchange(client, true);
                    require(trust.calls.get() == fullHandshakes, "revoked connection verified instead of resuming");
                    require(provider.diagnostics().count(Finding.REVOKED) == 1, "resumption did not confirm revocation");
                    try {
                        connections.exchange(clientContext(trust), false);
                        throw new AssertionError("fresh full handshake accepted the revoked certificate");
                    } catch (SSLHandshakeException expected) {
                        require(hasRevocationFailure(expected), "full handshake failed for a reason other than revocation");
                    }
                    require(trust.calls.get() == fullHandshakes + 1, "fresh context did not reach the trust manager");
                    require(provider.diagnostics().count(Finding.REVOKED) == 2, "full handshake did not confirm revocation");
                }
            }
            System.out.println("PASS installed " + protocol + " " + transport + " " + state
                    + " java=" + System.getProperty("java.version"));
        }
    }

    private static SSLContext clientContext(RecordingTrustManager trust) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {trust}, null);
        return context;
    }

    private static SSLContext serverContext(ProviderTlsFixture fixture) throws Exception {
        KeyStore identity = KeyStore.getInstance("JKS");
        identity.load(null, null);
        identity.setKeyEntry("server", fixture.leaf.keys.getPrivate(), "changeit".toCharArray(),
                new Certificate[] {fixture.leaf.certificate, fixture.issuer.certificate});
        KeyManagerFactory keys = KeyManagerFactory.getInstance("SunX509");
        keys.init(identity, "changeit".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), new TrustManager[0], null);
        return context;
    }

    private static void publishRevocation(ProviderTlsFixture fixture) throws Exception {
        Path generation = Files.createDirectory(fixture.directory.resolve("next"));
        CacheFixture.write(generation, MessageDigest.getInstance("SHA-256").digest(fixture.issuer.spki), true);
        Files.move(generation.resolve("test.filter"), fixture.cache.resolve("revoked.filter"), StandardCopyOption.ATOMIC_MOVE);
        byte[] index = Files.readAllBytes(generation.resolve("index.bin"));
        Arrays.fill(index, 14, 46, (byte) 0);
        byte[] name = "revoked.filter".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(name, 0, index, 14, name.length);
        Files.write(generation.resolve("index.bin"), index);
        Files.move(generation.resolve("index.bin"), fixture.cache.resolve("index.bin"),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    private static boolean hasRevocationFailure(Throwable failure) {
        for (; failure != null; failure = failure.getCause()) {
            if (failure instanceof Rejection rejection && rejection.decision().finding()
                    == com.netflix.security.upki.checker.RevocationEnforcer.Finding.REVOKED) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasSessionStateFailure(Throwable failure) {
        for (; failure != null; failure = failure.getCause()) {
            if (failure instanceof SSLHandshakeException && failure.getMessage() != null
                    && failure.getMessage().startsWith("UPKI session verification state is unavailable")) {
                return true;
            }
        }
        return false;
    }

    static ResumptionContext.Check sessionCheck(SSLContext delegate, ConfiguredChecks checks) {
        com.netflix.security.ssl.HandshakeCheck check = new com.netflix.security.ssl.SessionChecks(
                checks, delegate.getProvider().getName()).connection(() -> null);
        return check::verify;
    }

    private static final class RecordingTrustManager extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager delegate;
        final AtomicInteger calls = new AtomicInteger();
        private volatile SSLSession lastSession;

        RecordingTrustManager(X509ExtendedTrustManager delegate) {
            this.delegate = delegate;
        }

        private void verify(X509Certificate[] chain, SSLSession session, AuthenticatedPaths.Verification verification)
                throws CertificateException {
            calls.incrementAndGet();
            verification.verify();
            lastSession = session;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String auth, Socket socket) throws CertificateException {
            verify(chain, ((SSLSocket) socket).getHandshakeSession(), () -> delegate.checkServerTrusted(chain, auth, socket));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String auth, SSLEngine engine) throws CertificateException {
            verify(chain, engine.getHandshakeSession(), () -> delegate.checkServerTrusted(chain, auth, engine));
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String auth) {
            throw new AssertionError("transport-aware verification required");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String auth) throws CertificateException {
            delegate.checkClientTrusted(chain, auth);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String auth, Socket socket) throws CertificateException {
            delegate.checkClientTrusted(chain, auth, socket);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String auth, SSLEngine engine) throws CertificateException {
            delegate.checkClientTrusted(chain, auth, engine);
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }
    }

    private interface Connections extends AutoCloseable {
        void exchange(SSLContext client, boolean reject) throws Exception;
        @Override
        default void close() throws Exception {}
    }

    private static final class SocketConnections implements Connections {
        private final SSLServerSocket listener;
        private final ExecutorService worker = Executors.newSingleThreadExecutor();

        private final String mode;

        SocketConnections(SSLContext server, String protocol, String mode) throws Exception {
            this.mode = mode;
            listener = (SSLServerSocket) server.getServerSocketFactory().createServerSocket(0, 8, InetAddress.getLoopbackAddress());
            listener.setEnabledProtocols(new String[] {protocol});
            listener.setSoTimeout(10000);
        }

        @Override
        public void exchange(SSLContext context, boolean reject) throws Exception {
            AtomicInteger serverPayload = new AtomicInteger();
            Future<?> serving = worker.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(10000);
                    socket.startHandshake();
                    if (mode.equals("socket-read")) {
                        socket.getOutputStream().write('S');
                        socket.getOutputStream().flush();
                    }
                    int payload = socket.getInputStream().read();
                    if (payload != -1) {
                        serverPayload.incrementAndGet();
                        require(payload == 'C', "unexpected client payload");
                        if (!mode.equals("socket-read")) {
                            socket.getOutputStream().write('S');
                            socket.getOutputStream().flush();
                        }
                    }
                }
                return null;
            });
            try (SSLSocket socket = clientSocket(context)) {
                socket.setSoTimeout(10000);
                SSLParameters parameters = socket.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(parameters);
                if (mode.equals("socket") || mode.equals("socket-layered") || mode.equals("socket-unconnected")
                       ) {
                    socket.startHandshake();
                } else if (mode.equals("socket-session")) {
                    boolean valid = socket.getSession().isValid();
                    if (!valid && !reject) {
                        socket.startHandshake();
                    }
                    require(valid != reject, "getSession acceptance changed");
                }
                if (mode.equals("socket-read")) {
                    require(socket.getInputStream().read() == 'S', "missing server payload");
                }
                socket.getOutputStream().write('C');
                if (!mode.equals("socket-read")) {
                    require(socket.getInputStream().read() == 'S', "missing server payload");
                }
                require(!reject, "gate allowed revoked session");
            } catch (SSLHandshakeException failure) {
                if (reject) {
                    require(hasRevocationFailure(failure) || hasSessionStateFailure(failure)
                                    || failure.getCause() instanceof CertificateException,
                            "unexpected gate rejection: " + failure);
                } else {
                    // The fresh-context negative control fails on both peers.
                    if (!hasRevocationFailure(failure)) {
                        throw failure;
                    }
                    try {
                        serving.get(15, TimeUnit.SECONDS);
                    } catch (java.util.concurrent.ExecutionException peerFailure) {
                        if (!(peerFailure.getCause() instanceof javax.net.ssl.SSLException)
                                && !(peerFailure.getCause() instanceof java.net.SocketException)) {
                            throw new AssertionError("Unexpected server failure after certificate rejection", peerFailure.getCause());
                        }
                    }
                    throw failure;
                }
            }
            try {
                serving.get(15, TimeUnit.SECONDS);
            } catch (java.util.concurrent.ExecutionException peerFailure) {
                if (!reject || !(peerFailure.getCause() instanceof java.net.SocketException)) {
                    throw peerFailure;
                }
            }
            require(serverPayload.get() == (reject ? 0 : 1), "client payload crossed rejection gate");
        }

        private SSLSocket clientSocket(SSLContext context) throws Exception {
            if (mode.equals("socket-layered")) {
                Socket transport = new Socket("localhost", listener.getLocalPort());
                try {
                    return (SSLSocket) context.getSocketFactory().createSocket(transport, "localhost", listener.getLocalPort(), true);
                } catch (IOException failure) {
                    try {
                        transport.close();
                    } catch (IOException closing) {
                        failure.addSuppressed(closing);
                    }
                    throw failure;
                }
            }
            if (mode.equals("socket-unconnected")) {
                SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket();
                socket.connect(new InetSocketAddress("localhost", listener.getLocalPort()));
                return socket;
            }
            return (SSLSocket) context.getSocketFactory().createSocket("localhost", listener.getLocalPort());
        }

        @Override
        public void close() throws Exception {
            listener.close();
            worker.shutdownNow();
            require(worker.awaitTermination(15, TimeUnit.SECONDS), "server worker did not stop");
        }
    }

    private static final class HttpConnections implements Connections {
        private final SSLServerSocket listener;
        private final ExecutorService worker = Executors.newSingleThreadExecutor();
        private final String mode;

        HttpConnections(SSLContext server, String protocol, String mode) throws Exception {
            this.mode = mode;
            listener = (SSLServerSocket) server.getServerSocketFactory().createServerSocket(0, 8, InetAddress.getLoopbackAddress());
            listener.setEnabledProtocols(new String[] {protocol});
            listener.setSoTimeout(10000);
            if (http2()) {
                SSLParameters parameters = listener.getSSLParameters();
                parameters.setApplicationProtocols(new String[] {"h2"});
                listener.setSSLParameters(parameters);
            }
        }

        private boolean http2() {
            return mode.equals("http2") || mode.equals("http2-async");
        }

        @Override
        public void exchange(SSLContext context, boolean reject) throws Exception {
            AtomicInteger requestBytes = new AtomicInteger();
            Future<?> serving = worker.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(10000);
                    socket.startHandshake();
                    if (http2()) {
                        require(socket.getApplicationProtocol().equals("h2"), "HTTP/2 ALPN was not negotiated");
                        Http2TestPeer.serve(socket.getInputStream(), socket.getOutputStream(), requestBytes);
                        return null;
                    }
                    int tail = 0;
                    for (int i = 0; i < 8192; i++) {
                        int next = socket.getInputStream().read();
                        if (next < 0) {
                            require(reject, "HTTP client ended before request headers");
                            return null;
                        }
                        requestBytes.incrementAndGet();
                        tail = (tail << 8) | next;
                        if (tail == 0x0d0a0d0a) {
                            socket.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                    + "Connection: close\r\n\r\nOK").getBytes(StandardCharsets.US_ASCII));
                            socket.getOutputStream().flush();
                            return null;
                        }
                    }
                    throw new AssertionError("HTTP request header bound exceeded");
                }
            });
            try {
                request(context);
                require(!reject, "HTTP client accepted revoked resumed session");
            } catch (SSLHandshakeException failure) {
                require(hasRevocationFailure(failure) || hasSessionStateFailure(failure)
                                || failure.getCause() instanceof CertificateException,
                        "unexpected HTTP handshake failure: " + failure);
                try {
                    serving.get(15, TimeUnit.SECONDS);
                } catch (java.util.concurrent.ExecutionException peerFailure) {
                    if (!(peerFailure.getCause() instanceof javax.net.ssl.SSLException)
                            && !(peerFailure.getCause() instanceof java.net.SocketException)) {
                        throw new AssertionError("Unexpected HTTP server failure after certificate rejection", peerFailure.getCause());
                    }
                }
                require(requestBytes.get() == 0, "HTTP request bytes crossed rejection gate");
                if (!reject) {
                    throw failure;
                }
            }
            serving.get(15, TimeUnit.SECONDS);
            require(reject == (requestBytes.get() == 0), "HTTP request acceptance changed");
        }

        private void request(SSLContext context) throws Exception {
            URI uri = URI.create("https://localhost:" + listener.getLocalPort() + "/");
            if (mode.equals("https-url")) {
                HttpsURLConnection client = (HttpsURLConnection) uri.toURL().openConnection();
                client.setSSLSocketFactory(context.getSocketFactory());
                client.setConnectTimeout(10000);
                client.setReadTimeout(10000);
                try {
                    require(client.getResponseCode() == 200, "HTTPS response status changed");
                    try (var input = client.getInputStream()) {
                        require(new String(input.readAllBytes(), StandardCharsets.US_ASCII).equals("OK"), "HTTPS response body changed");
                    }
                } finally {
                    client.disconnect();
                }
                return;
            }
            HttpClient.Version version = http2() ? HttpClient.Version.HTTP_2 : HttpClient.Version.HTTP_1_1;
            try (HttpClient client = HttpClient.newBuilder().sslContext(context).version(version)
                    .connectTimeout(Duration.ofSeconds(10)).build()) {
                HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build();
                HttpResponse<String> response;
                if (mode.equals("http-async") || mode.equals("http2-async")) {
                    try {
                        response = client.sendAsync(request, HttpResponse.BodyHandlers.ofString()).get(15, TimeUnit.SECONDS);
                    } catch (java.util.concurrent.ExecutionException failed) {
                        if (failed.getCause() instanceof Exception cause) {
                            throw cause;
                        }
                        throw new AssertionError(failed.getCause());
                    }
                } else {
                    response = client.send(request, HttpResponse.BodyHandlers.ofString());
                }
                require(response.version() == version, "HTTP protocol version changed");
                require(response.statusCode() == 200 && response.body().equals("OK"), "HTTP response changed");
            }
        }

        @Override
        public void close() throws Exception {
            listener.close();
            worker.shutdownNow();
            require(worker.awaitTermination(15, TimeUnit.SECONDS), "HTTP server worker did not stop");
        }
    }

    private static final class EngineConnections implements Connections {
        private final SSLContext server;
        private final String protocol;

        EngineConnections(SSLContext server, String protocol) {
            this.server = server;
            this.protocol = protocol;
        }

        @Override
        public void exchange(SSLContext context, boolean reject) throws Exception {
            Endpoint client = new Endpoint(context.createSSLEngine("localhost", 443), true, protocol);
            Endpoint peer = new Endpoint(server.createSSLEngine(), false, protocol);
            try {
                for (int step = 0; step < 1000; step++) {
                    boolean progress = client.step(peer) | peer.step(client);
                    if (!progress) {
                        require(client.finished && peer.finished, "engine handshake stalled");
                        require(client.received.position() == 1 && peer.received.position() == 1, "engine payload missing");
                        require(client.received.get(0) == 'S' && peer.received.get(0) == 'C', "engine payload changed");
                        require(!reject, "engine gate allowed revoked session");
                        return;
                    }
                }
                throw new AssertionError("engine step bound exceeded");
            } catch (SSLHandshakeException expected) {
                if (!reject) {
                    throw expected;
                }
                require(client.received.position() == 0 && peer.received.position() == 0,
                        "application payload crossed engine rejection gate");
            }
        }
    }

    private static final class Endpoint {
        private final SSLEngine engine;
        private final ByteBuffer incoming = ByteBuffer.allocate(262144);
        private final ByteBuffer scratch = ByteBuffer.allocate(262144);
        private final ByteBuffer payload;
        final ByteBuffer received = ByteBuffer.allocate(1024);
        boolean finished;

        Endpoint(SSLEngine engine, boolean client, String protocol) throws Exception {
            this.engine = engine;
            payload = ByteBuffer.wrap(new byte[] {(byte) (client ? 'C' : 'S')});
            engine.setUseClientMode(client);
            engine.setEnabledProtocols(new String[] {protocol});
            if (client) {
                SSLParameters parameters = engine.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                engine.setSSLParameters(parameters);
            }
            engine.beginHandshake();
        }

        boolean step(Endpoint peer) throws Exception {
            boolean progress = false;
            for (Runnable task; (task = engine.getDelegatedTask()) != null;) {
                task.run();
                progress = true;
            }
            HandshakeStatus status = engine.getHandshakeStatus();
            if (status == HandshakeStatus.NEED_WRAP || status == HandshakeStatus.NOT_HANDSHAKING && payload.hasRemaining()) {
                scratch.clear();
                SSLEngineResult result = engine.wrap(payload, scratch);
                complete(result);
                scratch.flip();
                peer.incoming.put(scratch);
                progress |= result.bytesConsumed() != 0 || result.bytesProduced() != 0
                        || result.getHandshakeStatus() == HandshakeStatus.FINISHED;
            }
            if (incoming.position() != 0 || engine.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP_AGAIN) {
                incoming.flip();
                scratch.clear();
                SSLEngineResult result = engine.unwrap(incoming, scratch);
                incoming.compact();
                complete(result);
                scratch.flip();
                received.put(scratch);
                progress |= result.bytesConsumed() != 0 || result.bytesProduced() != 0
                        || result.getHandshakeStatus() == HandshakeStatus.FINISHED;
            }
            return progress;
        }

        private void complete(SSLEngineResult result) throws Exception {
            require(result.getStatus() != SSLEngineResult.Status.BUFFER_OVERFLOW, "fixture buffer overflow");
            require(result.getStatus() != SSLEngineResult.Status.CLOSED, "engine closed unexpectedly");
            if (result.getHandshakeStatus() == HandshakeStatus.FINISHED && !finished) {
                finished = true;
            }
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
