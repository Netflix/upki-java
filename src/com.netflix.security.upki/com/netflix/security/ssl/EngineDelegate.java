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

import java.nio.ByteBuffer;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

import com.netflix.security.upki.provider.InvocationGuard;

/** Java 8 engine delegation shared by the version-specific adapter. */
class EngineDelegate extends SSLEngine {
    final SSLEngine delegate;

    EngineDelegate(SSLEngine delegate) {
        this.delegate = delegate;
    }

    @Override
    public SSLEngineResult wrap(ByteBuffer[] sources, int offset, int length,
            ByteBuffer target)
            throws SSLException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.wrap(sources, offset, length, target);
        }
    }

    @Override
    public SSLEngineResult unwrap(ByteBuffer source, ByteBuffer[] targets, int offset,
            int length)
            throws SSLException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.unwrap(source, targets, offset, length);
        }
    }

    @Override
    public String getPeerHost() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getPeerHost();
        }
    }

    @Override
    public int getPeerPort() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getPeerPort();
        }
    }

    @Override
    public Runnable getDelegatedTask() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getDelegatedTask();
        }
    }

    @Override
    public void closeInbound() throws SSLException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.closeInbound();
        }
    }

    @Override
    public boolean isInboundDone() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isInboundDone();
        }
    }

    @Override
    public void closeOutbound() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.closeOutbound();
        }
    }

    @Override
    public boolean isOutboundDone() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isOutboundDone();
        }
    }

    @Override
    public String[] getSupportedCipherSuites() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSupportedCipherSuites();
        }
    }

    @Override
    public String[] getEnabledCipherSuites() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getEnabledCipherSuites();
        }
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setEnabledCipherSuites(suites);
        }
    }

    @Override
    public String[] getSupportedProtocols() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSupportedProtocols();
        }
    }

    @Override
    public String[] getEnabledProtocols() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getEnabledProtocols();
        }
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setEnabledProtocols(protocols);
        }
    }

    @Override
    public SSLSession getSession() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSession();
        }
    }

    @Override
    public SSLSession getHandshakeSession() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getHandshakeSession();
        }
    }

    @Override
    public void beginHandshake() throws SSLException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.beginHandshake();
        }
    }

    @Override
    public HandshakeStatus getHandshakeStatus() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getHandshakeStatus();
        }
    }

    @Override
    public void setUseClientMode(boolean mode) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setUseClientMode(mode);
        }
    }

    @Override
    public boolean getUseClientMode() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getUseClientMode();
        }
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setNeedClientAuth(need);
        }
    }

    @Override
    public boolean getNeedClientAuth() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getNeedClientAuth();
        }
    }

    @Override
    public void setWantClientAuth(boolean want) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setWantClientAuth(want);
        }
    }

    @Override
    public boolean getWantClientAuth() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getWantClientAuth();
        }
    }

    @Override
    public void setEnableSessionCreation(boolean enabled) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setEnableSessionCreation(enabled);
        }
    }

    @Override
    public boolean getEnableSessionCreation() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getEnableSessionCreation();
        }
    }

    @Override
    public SSLParameters getSSLParameters() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSSLParameters();
        }
    }

    @Override
    public void setSSLParameters(SSLParameters parameters) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setSSLParameters(parameters);
        }
    }

}
