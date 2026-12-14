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

import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLHandshakeException;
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

/** Compiled for and executed on the target runtime, including the Java 8 engine gate. */
public final class InstalledResumptionProbe {
    public static void main(String[] args) throws Exception {
        boolean missingState = args[1].equals("missing-state");
        try (ProviderTlsFixture fixture = new ProviderTlsFixture()) {
            UpkiProvider provider = UpkiProvider.install(UpkiConfiguration.builder().cacheDirectory(fixture.cache)
                    .enabled(true).missingIndex(Handling.FAIL).cacheFailure(CacheFailure.FAIL_CLOSED)
                    .missingScts(Handling.FAIL).coverage(Handling.FAIL).unsupportedVerification(Handling.FAIL).build());
            TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX", "SunJSSE");
            trust.init(fixture.roots);
            CountingTrustManager counter = new CountingTrustManager((X509ExtendedTrustManager) trust.getTrustManagers()[0]);
            SSLContext client = SSLContext.getInstance("TLS");
            require(client.getProvider() == provider, "SSLContext did not select UPKI");
            client.init(null, new TrustManager[] {counter}, null);
            KeyStore identity = KeyStore.getInstance("JKS");
            identity.load(null, null);
            identity.setKeyEntry("server", fixture.leaf.keys.getPrivate(), "changeit".toCharArray(),
                    new Certificate[] {fixture.leaf.certificate, fixture.issuer.certificate});
            KeyManagerFactory keys = KeyManagerFactory.getInstance("SunX509");
            keys.init(identity, "changeit".toCharArray());
            SSLContext server = SSLContext.getInstance("TLS");
            server.init(keys.getKeyManagers(), new TrustManager[0], null);
            fixture.cache(false);
            try (Connections connections = args[0].equals("socket") ? new Sockets(server) : new Engines(server)) {
                connections.exchange(client, false);
                require(counter.calls == 1 && provider.diagnostics().assessments() == 1, "full handshake assessment count");
                connections.exchange(client, false);
                require(counter.calls == 1 && provider.diagnostics().assessments() == 2, "resumption was not reassessed");
                if (missingState) {
                    counter.session.removeValue("com.netflix.security.ssl.SessionChecks.evidence");
                } else {
                    fixture.cache(true);
                }
                connections.exchange(client, true);
                require(counter.calls == 1, "rejection retried the handshake");
                require(provider.diagnostics().assessments() == (missingState ? 2 : 3), "rejection assessment count");
                require(provider.diagnostics().count(Finding.REVOKED) == (missingState ? 0 : 1), "revocation evidence changed");
            }
        }
        System.out.println("PASS installed compatibility " + args[0] + " " + args[1] + " java=" + System.getProperty("java.version"));
    }

    private interface Connections extends AutoCloseable {
        void exchange(SSLContext client, boolean reject) throws Exception;
        @Override void close() throws Exception;
    }

    private static final class Sockets implements Connections {
        private final SSLServerSocket listener;
        private final ExecutorService worker = Executors.newSingleThreadExecutor();

        Sockets(SSLContext server) throws Exception {
            listener = (SSLServerSocket) server.getServerSocketFactory().createServerSocket(0, 8, InetAddress.getLoopbackAddress());
            listener.setEnabledProtocols(new String[] {"TLSv1.2"});
            listener.setSoTimeout(10000);
        }

        @Override
        public void exchange(SSLContext client, boolean reject) throws Exception {
            AtomicInteger received = new AtomicInteger();
            Future<Void> serving = worker.submit(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(10000);
                    socket.startHandshake();
                    if (socket.getInputStream().read() != -1) {
                        received.incrementAndGet();
                        socket.getOutputStream().write(42);
                    }
                }
                return null;
            });
            try (SSLSocket socket = (SSLSocket) client.getSocketFactory().createSocket("localhost", listener.getLocalPort())) {
                socket.setEnabledProtocols(new String[] {"TLSv1.2"});
                socket.setSoTimeout(10000);
                socket.getOutputStream().write(99);
                require(socket.getInputStream().read() == 42, "socket payload changed");
                require(!reject, "rejected socket released payload");
            } catch (SSLHandshakeException failure) {
                require(reject && upkiFailure(failure), "unexpected handshake failure: " + failure);
            }
            serving.get(15, TimeUnit.SECONDS);
            require(received.get() == (reject ? 0 : 1), "socket payload crossed rejection gate");
        }

        @Override
        public void close() throws Exception {
            listener.close();
            worker.shutdownNow();
            require(worker.awaitTermination(15, TimeUnit.SECONDS), "server did not stop");
        }
    }

    private static final class Engines implements Connections {
        private final SSLContext server;

        Engines(SSLContext server) {
            this.server = server;
        }

        @Override
        public void exchange(SSLContext context, boolean reject) throws Exception {
            Endpoint client = new Endpoint(context.createSSLEngine("localhost", 443), true);
            Endpoint peer = new Endpoint(server.createSSLEngine(), false);
            try {
                for (int step = 0; step < 1000; step++) {
                    boolean progress = client.step(peer) | peer.step(client);
                    if (!progress) {
                        require(client.finished && peer.finished, "engine stalled before completion");
                        require(client.received.position() == 1 && peer.received.position() == 1, "engine payload missing");
                        require(!reject, "rejected engine released payload");
                        return;
                    }
                }
                throw new AssertionError("engine step bound exceeded");
            } catch (SSLHandshakeException failure) {
                require(reject && upkiFailure(failure), "unexpected engine failure: " + failure);
                require(client.received.position() == 0 && peer.received.position() == 0, "engine payload crossed rejection gate");
            }
        }

        @Override public void close() {}
    }

    private static final class Endpoint {
        final SSLEngine engine;
        final ByteBuffer incoming = ByteBuffer.allocate(262144);
        final ByteBuffer scratch = ByteBuffer.allocate(262144);
        final ByteBuffer payload = ByteBuffer.wrap(new byte[] {42});
        final ByteBuffer received = ByteBuffer.allocate(1024);
        boolean finished;

        Endpoint(SSLEngine engine, boolean client) throws Exception {
            this.engine = engine;
            engine.setUseClientMode(client);
            engine.setEnabledProtocols(new String[] {"TLSv1.2"});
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
                finished |= result.getHandshakeStatus() == HandshakeStatus.FINISHED;
                scratch.flip();
                peer.incoming.put(scratch);
                progress |= result.bytesConsumed() != 0 || result.bytesProduced() != 0 || result.getHandshakeStatus() == HandshakeStatus.FINISHED;
            }
            if (incoming.position() != 0 || engine.getHandshakeStatus().name().equals("NEED_UNWRAP_AGAIN")) {
                incoming.flip();
                scratch.clear();
                SSLEngineResult result = engine.unwrap(incoming, scratch);
                incoming.compact();
                finished |= result.getHandshakeStatus() == HandshakeStatus.FINISHED;
                scratch.flip();
                received.put(scratch);
                progress |= result.bytesConsumed() != 0 || result.bytesProduced() != 0 || result.getHandshakeStatus() == HandshakeStatus.FINISHED;
            }
            return progress;
        }
    }

    private static final class CountingTrustManager extends X509ExtendedTrustManager {
        final X509ExtendedTrustManager delegate;
        int calls;
        SSLSession session;

        CountingTrustManager(X509ExtendedTrustManager delegate) {
            this.delegate = delegate;
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String auth, Socket socket) throws CertificateException {
            calls++;
            session = ((SSLSocket) socket).getHandshakeSession();
            delegate.checkServerTrusted(chain, auth, socket);
        }
        @Override public void checkServerTrusted(X509Certificate[] chain, String auth, SSLEngine engine) throws CertificateException {
            calls++;
            session = engine.getHandshakeSession();
            delegate.checkServerTrusted(chain, auth, engine);
        }
        @Override public void checkServerTrusted(X509Certificate[] chain, String auth) throws CertificateException { delegate.checkServerTrusted(chain, auth); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String auth) throws CertificateException { delegate.checkClientTrusted(chain, auth); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String auth, Socket socket) throws CertificateException { delegate.checkClientTrusted(chain, auth, socket); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String auth, SSLEngine engine) throws CertificateException { delegate.checkClientTrusted(chain, auth, engine); }
        @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
    }

    private static boolean upkiFailure(Throwable failure) {
        for (; failure != null; failure = failure.getCause()) {
            if (failure instanceof SSLHandshakeException && failure.getMessage().startsWith("UPKI session")) {
                return true;
            }
        }
        return false;
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
