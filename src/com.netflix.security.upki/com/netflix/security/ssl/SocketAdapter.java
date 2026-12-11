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
import java.net.Socket;
import java.net.SocketOption;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import javax.net.ssl.SSLSocket;

class SocketAdapter extends SocketDelegate {
    SocketAdapter(SSLSocket delegate) throws IOException {
        super(delegate);
    }

    public String getApplicationProtocol() {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public String getHandshakeApplicationProtocol() {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public BiFunction<SSLSocket, List<String>, String> getHandshakeApplicationProtocolSelector() {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public void setHandshakeApplicationProtocolSelector(BiFunction<SSLSocket, List<String>, String> selector) {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public <T> Socket setOption(SocketOption<T> option, T value) throws IOException {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public <T> T getOption(SocketOption<T> option) throws IOException {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

    public Set<SocketOption<?>> supportedOptions() {
        throw new UnsupportedOperationException("Requires Java 9 or later");
    }

}
