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

import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

import com.netflix.security.upki.checker.ConfiguredChecks;
import com.netflix.security.upki.provider.DelegateFactory;
import com.netflix.security.upki.provider.InvocationGuard;

/** Internal context adapter retaining the delegate's protocols and session caches. */
public final class DelegatingSSLContext extends SSLContextSpi {
    private final SSLContext delegate;
    private final ConfiguredChecks checks;
    private final SessionChecks sessions;

    public DelegatingSSLContext(Provider owner, String algorithm, ConfiguredChecks checks) throws NoSuchAlgorithmException {
        delegate = DelegateFactory.create(owner, "SSLContext", algorithm,
                provider -> SSLContext.getInstance(algorithm, provider));
        this.checks = checks;
        sessions = new SessionChecks(checks, delegate.getProvider().getName());
    }

    @Override
    protected void engineInit(KeyManager[] keys, TrustManager[] trust, SecureRandom random) throws KeyManagementException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            TrustManager[] managers = trust;
            if (managers == null) {
                try {
                    TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    factory.init((KeyStore) null);
                    managers = factory.getTrustManagers();
                } catch (NoSuchAlgorithmException | KeyStoreException failure) {
                    throw new KeyManagementException("Cannot initialize default trust managers", failure);
                }
            }
            TrustManager[] wrapped = managers.clone();
            for (int i = 0; i < wrapped.length; i++) {
                wrapped[i] = ServerTrustManager.wrap(wrapped[i], checks);
            }
            delegate.init(keys, wrapped, random);
        }
    }

    private SSLEngine wrap(SSLEngine engine) {
        return checks.configuration().enabled()
                ? new CheckedSSLEngine(engine, sessions.connection(engine::getHandshakeSession))
                : engine;
    }

    @Override
    protected SSLEngine engineCreateSSLEngine() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return wrap(delegate.createSSLEngine());
        }
    }

    @Override
    protected SSLEngine engineCreateSSLEngine(String host, int port) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return wrap(delegate.createSSLEngine(host, port));
        }
    }

    @Override
    protected SSLSocketFactory engineGetSocketFactory() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            SSLSocketFactory factory = delegate.getSocketFactory();
            return checks.configuration().enabled()
                    ? new CheckedSocketFactory(factory, sessions, delegate.createSSLEngine().getSession())
                    : factory;
        }
    }

    @Override
    protected SSLServerSocketFactory engineGetServerSocketFactory() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getServerSocketFactory();
        }
    }

    @Override
    protected SSLSessionContext engineGetClientSessionContext() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getClientSessionContext();
        }
    }

    @Override
    protected SSLSessionContext engineGetServerSessionContext() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getServerSessionContext();
        }
    }

    @Override
    protected SSLParameters engineGetDefaultSSLParameters() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getDefaultSSLParameters();
        }
    }

    @Override
    protected SSLParameters engineGetSupportedSSLParameters() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSupportedSSLParameters();
        }
    }
}
