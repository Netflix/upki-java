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
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

import com.netflix.security.upki.UpkiConfiguration;
import com.netflix.security.upki.UpkiConfiguration.CacheFailure;
import com.netflix.security.upki.UpkiConfiguration.Handling;
import com.netflix.security.upki.checker.ConfiguredChecks;
import com.netflix.security.upki.provider.DelegatingService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SSLContextDelegationTest {
    @Test
    void preservesWrapperOrderAndForwardsInitializationParametersSessionsAndFactories() throws Exception {
        try (Providers providers = new Providers()) {
            SSLContext context = SSLContext.getInstance(providers.algorithm);
            assertEquals(Arrays.asList("A", "B", "base"), providers.constructed);
            KeyManager[] keys = {new KeyManager() {}};
            TrustManager[] trust = {new TrustManager() {}};
            SecureRandom random = new SecureRandom();
            context.init(keys, trust, random);
            assertSame(keys, providers.keys);
            assertArrayEquals(trust, providers.trust);
            assertSame(random, providers.random);
            assertSame(providers.socketFactory, context.getSocketFactory());
            assertSame(providers.serverFactory, context.getServerSocketFactory());
            assertSame(providers.base.getClientSessionContext(), context.getClientSessionContext());
            assertSame(providers.base.getServerSessionContext(), context.getServerSessionContext());
            assertSame(providers.parameters, context.getDefaultSSLParameters());
            assertSame(providers.parameters, context.getSupportedSSLParameters());
            SSLEngine engine = context.createSSLEngine("localhost", 443);
            assertEquals("localhost", engine.getPeerHost());
            assertEquals(443, engine.getPeerPort());
            assertArrayEquals(providers.base.createSSLEngine().getSupportedProtocols(), context.createSSLEngine().getSupportedProtocols());
            KeyManagementException rejection = new KeyManagementException("initialization rejected");
            providers.initFailure = rejection;
            assertSame(rejection, assertThrows(KeyManagementException.class, () -> context.init(keys, trust, random)));
            providers.initFailure = null;
            context.init(null, new TrustManager[0], null);
        }
    }

    @Test
    void constructionFailureIsNotSilentlySkippedAndMissingDelegateIsExplicit() throws Exception {
        try (Providers providers = new Providers()) {
            NoSuchAlgorithmException rejection = new NoSuchAlgorithmException("wrapper rejected construction");
            providers.constructionFailure = rejection;
            ProviderException failure = assertThrows(ProviderException.class, () -> SSLContext.getInstance(providers.algorithm));
            assertSame(rejection, failure.getCause());
            assertEquals(Collections.singletonList("A"), providers.constructed);
            providers.constructionFailure = null;
            SSLContext.getInstance(providers.algorithm);
            for (String name : new String[] {"A", "B", "base"}) {
                Security.removeProvider(providers.algorithm + name);
            }
            failure = assertThrows(ProviderException.class, () -> SSLContext.getInstance(providers.algorithm));
            assertInstanceOf(NoSuchAlgorithmException.class, failure.getCause());
        }
    }

    @Test
    void delayedSelectionCycleIsBoundedWithoutBypassingTheFirstWrapper() throws Exception {
        try (Providers providers = new Providers()) {
            providers.delayed = true;
            SSLContext context = SSLContext.getInstance(providers.algorithm);
            ProviderException failure = assertThrows(ProviderException.class,
                    () -> context.init(null, new TrustManager[0], null));
            assertTrue(failure.getMessage().contains("delegation"));
            assertTrue(providers.constructed.size() <= 64);
            assertTrue(providers.constructed.stream().allMatch("A"::equals));
            providers.delayed = false;
            providers.constructed.clear();
            SSLContext recovered = SSLContext.getInstance(providers.algorithm);
            recovered.init(null, new TrustManager[0], null);
            assertEquals(Arrays.asList("A", "B", "base"), providers.constructed);
        }
    }

    private static final class Providers implements AutoCloseable {
        final String algorithm = "UPKI-SSLContext-Delegation-" + System.nanoTime();
        final List<String> constructed = new ArrayList<>();
        final SSLContext base = SSLContext.getInstance("TLS", "SunJSSE");
        final SSLParameters parameters = new SSLParameters();
        final ConfiguredChecks checks = new ConfiguredChecks(UpkiConfiguration.builder().automaticDiscovery()
                .enabled(false).missingIndex(Handling.FAIL).cacheFailure(CacheFailure.FAIL_CLOSED)
                .missingScts(Handling.FAIL).coverage(Handling.FAIL).unsupportedVerification(Handling.FAIL).build());
        final Provider[] original = Security.getProviders();
        SSLSocketFactory socketFactory;
        SSLServerSocketFactory serverFactory;
        KeyManager[] keys;
        TrustManager[] trust;
        SecureRandom random;
        KeyManagementException initFailure;
        NoSuchAlgorithmException constructionFailure;
        boolean delayed;

        Providers() throws Exception {
            for (String name : new String[] {"base", "B", "A", "owner"}) {
                TestProvider provider = new TestProvider(algorithm + name);
                if (name.equals("owner")) {
                    provider.add(DelegatingService.checkedSSLContext(provider, algorithm, Collections.emptyList(), checks));
                } else {
                    provider.add(new Provider.Service(provider, "SSLContext", algorithm, Spi.class.getName(), null, null) {
                        @Override
                        public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                            constructed.add(name);
                            if (name.equals("A") && constructionFailure != null) {
                                throw constructionFailure;
                            }
                            return new Spi(Providers.this, name.equals("base"));
                        }
                    });
                }
                Security.insertProviderAt(provider, 1);
            }
        }

        @Override
        public void close() {
            for (String name : new String[] {"owner", "A", "B", "base"}) {
                Security.removeProvider(algorithm + name);
            }
            assertArrayEquals(original, Security.getProviders());
        }
    }

    private static final class TestProvider extends Provider {
        private static final long serialVersionUID = 1L;

        TestProvider(String name) {
            super(name, "1", "SSLContext test");
        }

        void add(Service service) {
            putService(service);
        }
    }

    private static final class Spi extends SSLContextSpi {
        private final Providers state;
        private final SSLContext delegate;
        private final boolean base;

        Spi(Providers state, boolean base) throws NoSuchAlgorithmException {
            this.state = state;
            this.base = base;
            delegate = base ? state.base : state.delayed ? null : SSLContext.getInstance(state.algorithm);
        }

        @Override
        protected void engineInit(KeyManager[] keys, TrustManager[] trust, SecureRandom random) throws KeyManagementException {
            if (base) {
                state.keys = keys;
                state.trust = trust;
                state.random = random;
                if (state.initFailure != null) {
                    throw state.initFailure;
                }
            }
            SSLContext target = delegate;
            if (target == null) {
                try {
                    target = SSLContext.getInstance(state.algorithm);
                } catch (NoSuchAlgorithmException failure) {
                    throw new AssertionError(failure);
                }
            }
            target.init(keys, trust, random);
            if (base) {
                state.socketFactory = target.getSocketFactory();
                state.serverFactory = target.getServerSocketFactory();
            }
        }

        @Override protected SSLSocketFactory engineGetSocketFactory() { return state.socketFactory; }
        @Override protected SSLServerSocketFactory engineGetServerSocketFactory() { return state.serverFactory; }
        @Override protected SSLEngine engineCreateSSLEngine() { return delegate.createSSLEngine(); }
        @Override protected SSLEngine engineCreateSSLEngine(String host, int port) { return delegate.createSSLEngine(host, port); }
        @Override protected SSLSessionContext engineGetClientSessionContext() { return delegate.getClientSessionContext(); }
        @Override protected SSLSessionContext engineGetServerSessionContext() { return delegate.getServerSessionContext(); }
        @Override protected SSLParameters engineGetDefaultSSLParameters() { return state.parameters; }
        @Override protected SSLParameters engineGetSupportedSSLParameters() { return state.parameters; }
    }
}
