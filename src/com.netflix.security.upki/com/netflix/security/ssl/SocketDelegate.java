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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.nio.channels.SocketChannel;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

import com.netflix.security.upki.provider.InvocationGuard;

/** Java 8 socket delegation shared by the version-specific adapter. */
class SocketDelegate extends SSLSocket {
    final SSLSocket delegate;

    SocketDelegate(SSLSocket delegate) throws IOException {
        this.delegate = delegate;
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
    public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.addHandshakeCompletedListener(listener);
        }
    }

    @Override
    public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.removeHandshakeCompletedListener(listener);
        }
    }

    @Override
    public void startHandshake() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.startHandshake();
        }
    }

    @Override
    public void setUseClientMode(boolean client) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setUseClientMode(client);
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

    @Override
    public void bind(SocketAddress address) throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.bind(address);
        }
    }

    @Override
    public void connect(SocketAddress address) throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.connect(address);
        }
    }

    @Override
    public void connect(SocketAddress address, int timeout) throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.connect(address, timeout);
        }
    }

    @Override
    public InetAddress getInetAddress() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getInetAddress();
        }
    }

    @Override
    public InetAddress getLocalAddress() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getLocalAddress();
        }
    }

    @Override
    public int getPort() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getPort();
        }
    }

    @Override
    public int getLocalPort() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getLocalPort();
        }
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getRemoteSocketAddress();
        }
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getLocalSocketAddress();
        }
    }

    @Override
    public SocketChannel getChannel() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getChannel();
        }
    }

    @Override
    public InputStream getInputStream() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getInputStream();
        }
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getOutputStream();
        }
    }

    @Override
    public void setTcpNoDelay(boolean enabled) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setTcpNoDelay(enabled);
        }
    }

    @Override
    public boolean getTcpNoDelay() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getTcpNoDelay();
        }
    }

    @Override
    public void setSoLinger(boolean enabled, int linger) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setSoLinger(enabled, linger);
        }
    }

    @Override
    public int getSoLinger() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSoLinger();
        }
    }

    @Override
    public void sendUrgentData(int data) throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.sendUrgentData(data);
        }
    }

    @Override
    public void setOOBInline(boolean enabled) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setOOBInline(enabled);
        }
    }

    @Override
    public boolean getOOBInline() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getOOBInline();
        }
    }

    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setSoTimeout(timeout);
        }
    }

    @Override
    public int getSoTimeout() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSoTimeout();
        }
    }

    @Override
    public void setSendBufferSize(int size) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setSendBufferSize(size);
        }
    }

    @Override
    public int getSendBufferSize() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getSendBufferSize();
        }
    }

    @Override
    public void setReceiveBufferSize(int size) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setReceiveBufferSize(size);
        }
    }

    @Override
    public int getReceiveBufferSize() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getReceiveBufferSize();
        }
    }

    @Override
    public void setKeepAlive(boolean enabled) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setKeepAlive(enabled);
        }
    }

    @Override
    public boolean getKeepAlive() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getKeepAlive();
        }
    }

    @Override
    public void setTrafficClass(int value) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setTrafficClass(value);
        }
    }

    @Override
    public int getTrafficClass() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getTrafficClass();
        }
    }

    @Override
    public void setReuseAddress(boolean enabled) throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setReuseAddress(enabled);
        }
    }

    @Override
    public boolean getReuseAddress() throws SocketException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.getReuseAddress();
        }
    }

    @Override
    public void close() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.close();
        }
    }

    @Override
    public void shutdownInput() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.shutdownInput();
        }
    }

    @Override
    public void shutdownOutput() throws IOException {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.shutdownOutput();
        }
    }

    @Override
    public boolean isConnected() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isConnected();
        }
    }

    @Override
    public boolean isBound() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isBound();
        }
    }

    @Override
    public boolean isClosed() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isClosed();
        }
    }

    @Override
    public boolean isInputShutdown() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isInputShutdown();
        }
    }

    @Override
    public boolean isOutputShutdown() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.isOutputShutdown();
        }
    }

    @Override
    public void setPerformancePreferences(int connectionTime, int latency, int bandwidth) {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            delegate.setPerformancePreferences(connectionTime, latency, bandwidth);
        }
    }

    @Override
    public String toString() {
        try (InvocationGuard ignored = InvocationGuard.enter()) {
            return delegate.toString();
        }
    }
}
