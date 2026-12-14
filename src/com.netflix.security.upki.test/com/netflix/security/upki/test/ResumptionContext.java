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

import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.util.Objects;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

import com.netflix.security.ssl.CheckedSSLEngine;
import com.netflix.security.ssl.CheckedSocketFactory;
import com.netflix.security.ssl.HandshakeCheck;

/** Test context exposing the production engine and socket gates around an initialized delegate. */
final class ResumptionContext extends SSLContext {
    private final Check check;

    private ResumptionContext(SSLContext delegate, Check check) {
        super(new Spi(delegate, check), delegate.getProvider(), delegate.getProtocol());
        this.check = check;
    }

    static ResumptionContext clients(SSLContext delegate, Check check) {
        return new ResumptionContext(delegate, Objects.requireNonNull(check));
    }

    SSLEngine wrap(SSLEngine engine) {
        return new CheckedSSLEngine(engine, check);
    }

    interface Check extends HandshakeCheck {
        void verify(SSLSession session) throws SSLException;
    }

    private static final class Spi extends SSLContextSpi {
        private final SSLContext delegate;
        private final Check check;

        Spi(SSLContext delegate, Check check) {
            this.delegate = delegate;
            this.check = check;
        }

        @Override
        protected void engineInit(KeyManager[] keys, TrustManager[] trust, SecureRandom random) throws KeyManagementException {
            throw new KeyManagementException("Prototype wraps an initialized context");
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            SSLEngine engine = delegate.createSSLEngine();
            engine.setUseClientMode(true);
            return new CheckedSSLEngine(engine, check);
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            SSLEngine engine = delegate.createSSLEngine(host, port);
            engine.setUseClientMode(true);
            return new CheckedSSLEngine(engine, check);
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return new CheckedSocketFactory(delegate.getSocketFactory(), check,
                    delegate.createSSLEngine().getSession());
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return delegate.getServerSocketFactory();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return delegate.getClientSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return delegate.getServerSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return delegate.getDefaultSSLParameters();
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }
    }

}
