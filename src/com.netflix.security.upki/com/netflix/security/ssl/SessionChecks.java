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

package com.netflix.security.ssl;

import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Objects;
import java.util.function.Supplier;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

import com.netflix.security.upki.checker.AuthenticatedPaths;
import com.netflix.security.upki.checker.ServerCertificateCheck;
import com.netflix.security.upki.provider.InvocationGuard;

/** Internal binding of delegate-authenticated evidence to a TLS session. */
public final class SessionChecks {
    private static final String EVIDENCE = SessionChecks.class.getName() + ".evidence";
    private static final ThreadLocal<Connection> CURRENT = new ThreadLocal<Connection>();

    private final ServerCertificateCheck check;
    private final String tlsProvider;

    public SessionChecks(ServerCertificateCheck check, String tlsProvider) {
        this.check = Objects.requireNonNull(check, "check");
        this.tlsProvider = Objects.requireNonNull(tlsProvider, "tlsProvider");
    }

    public HandshakeCheck connection(Supplier<SSLSession> handshakeSession) {
        return new Connection(Objects.requireNonNull(handshakeSession, "handshakeSession"));
    }

    static void authenticated(ServerCertificateCheck check, X509Certificate leaf, AuthenticatedPaths.Result paths) {
        Connection connection = CURRENT.get();
        if (connection == null || connection.owner().check != check) {
            return;
        }
        SSLSession session = connection.handshakeSession.get();
        if (session != null) {
            Evidence evidence = new Evidence(check, leaf, paths);
            session.putValue(EVIDENCE, evidence);
            connection.authenticated = evidence;
        }
    }

    private final class Connection implements HandshakeCheck {
        private final Supplier<SSLSession> handshakeSession;
        private Evidence authenticated;

        Connection(Supplier<SSLSession> handshakeSession) {
            this.handshakeSession = handshakeSession;
        }

        SessionChecks owner() {
            return SessionChecks.this;
        }

        @Override
        public Scope enter() {
            InvocationGuard guard = InvocationGuard.enter();
            Connection previous = CURRENT.get();
            CURRENT.set(this);
            return () -> {
                if (CURRENT.get() != this) {
                    throw new IllegalStateException("TLS evidence scopes must close in LIFO order on their thread");
                }
                guard.close();
                if (previous == null) {
                    CURRENT.remove();
                } else {
                    CURRENT.set(previous);
                }
            };
        }

        @Override
        public void verify(SSLSession session) throws SSLException {
            Object value = session.getValue(EVIDENCE);
            if (!(value instanceof Evidence) || ((Evidence) value).check != check) {
                throw unavailable();
            }
            Evidence evidence = (Evidence) value;
            Certificate[] peers;
            try {
                peers = session.getPeerCertificates();
            } catch (SSLPeerUnverifiedException missing) {
                SSLHandshakeException failure = unavailable();
                failure.initCause(missing);
                throw failure;
            }
            if (peers.length == 0 || !evidence.leaf.equals(peers[0])) {
                throw unavailable();
            }
            // A full handshake already enforced policy at the trust-manager boundary.
            // A resumed connection must reassess using that session's original path.
            if (evidence != authenticated) {
                try {
                    check.check(evidence.leaf, evidence.paths);
                } catch (CertificateException rejected) {
                    SSLHandshakeException failure = new SSLHandshakeException("UPKI session certificate rejected");
                    failure.initCause(rejected);
                    throw failure;
                }
            }
        }
    }

    private SSLHandshakeException unavailable() {
        return new SSLHandshakeException("UPKI session verification state is unavailable (TLS provider: " + tlsProvider + ")");
    }

    private static final class Evidence {
        final ServerCertificateCheck check;
        final X509Certificate leaf;
        final AuthenticatedPaths.Result paths;

        Evidence(ServerCertificateCheck check, X509Certificate leaf, AuthenticatedPaths.Result paths) {
            this.check = check;
            this.leaf = leaf;
            this.paths = paths;
        }
    }
}
