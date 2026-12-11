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
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketException;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Gates initial client handshakes on every socket-factory construction path. */
public final class CheckedSocketFactory extends SSLSocketFactory {
    private final SSLSocketFactory delegate;
    private final Function<SSLSocket, HandshakeCheck> checks;
    private final SSLSession invalid;

    public CheckedSocketFactory(SSLSocketFactory delegate, HandshakeCheck check, SSLSession invalid) {
        this(delegate, (SSLSocket socket) -> check, invalid);
    }

    CheckedSocketFactory(SSLSocketFactory delegate, SessionChecks checks, SSLSession invalid) {
        this(delegate, (SSLSocket socket) -> checks.connection(socket::getHandshakeSession), invalid);
    }

    private CheckedSocketFactory(SSLSocketFactory delegate, Function<SSLSocket, HandshakeCheck> checks, SSLSession invalid) {
        this.delegate = delegate;
        this.checks = checks;
        this.invalid = invalid;
    }

    public static SSLSocket wrap(SSLSocket socket, HandshakeCheck check, SSLSession invalid) throws IOException {
        return new CheckedSocket(socket, check, invalid);
    }

    private Socket wrap(Socket socket) throws IOException {
        SSLSocket tls = (SSLSocket) socket;
        return wrap(tls, checks.apply(tls), invalid);
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return delegate.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return delegate.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {
        return wrap(delegate.createSocket());
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return wrap(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return wrap(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress local,
            int localPort)
            throws IOException {
        return wrap(delegate.createSocket(host, port, local, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port, InetAddress local,
            int localPort)
            throws IOException {
        return wrap(delegate.createSocket(host, port, local, localPort));
    }

    @Override
    public Socket createSocket(Socket transport, String host, int port,
            boolean autoClose)
            throws IOException {
        return wrap(delegate.createSocket(transport, host, port, autoClose));
    }

    @Override
    public Socket createSocket(Socket transport, InputStream consumed, boolean autoClose) throws IOException {
        return wrap(delegate.createSocket(transport, consumed, autoClose));
    }

    private static final class CheckedSocket extends SocketAdapter {
        private enum State {
            NEW,
            CHECKING,
            OPEN,
            FAILED,
            CLOSED
        }

        private final Object gate = new Object();
        private final HandshakeCheck check;
        private final SSLSession invalid;
        private final Set<HandshakeCompletedListener> listeners = new HashSet<HandshakeCompletedListener>();
        private State state = State.NEW;
        private IOException failure;
        private SSLSession acceptedSession;

        CheckedSocket(SSLSocket delegate, HandshakeCheck check, SSLSession invalid) throws IOException {
            super(delegate);
            this.check = Objects.requireNonNull(check);
            this.invalid = Objects.requireNonNull(invalid);
        }

        private void accepted() throws IOException {
            synchronized (gate) {
                while (state == State.CHECKING) {
                    try {
                        gate.wait();
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        InterruptedIOException failure = new InterruptedIOException("Interrupted while awaiting TLS acceptance");
                        failure.initCause(interrupted);
                        throw failure;
                    }
                }
                if (state == State.OPEN) {
                    return;
                }
                failed();
                state = State.CHECKING;
            }
            SSLSession session = null;
            IOException rejected = null;
            Set<HandshakeCompletedListener> notifications = null;
            boolean approved = false;
            try {
                try (HandshakeCheck.Scope ignored = check.enter()) {
                    delegate.startHandshake();
                }
                session = delegate.getSession();
                if (delegate.getUseClientMode()) {
                    check.verify(session);
                }
                approved = true;
            } catch (IOException expected) {
                rejected = expected;
                try {
                    delegate.close();
                } catch (IOException closing) {
                    if (closing != expected) {
                        expected.addSuppressed(closing);
                    }
                }
            } finally {
                synchronized (gate) {
                    if (state == State.CHECKING) {
                        if (approved) {
                            acceptedSession = session;
                            state = State.OPEN;
                            notifications = new HashSet<HandshakeCompletedListener>(listeners);
                        } else {
                            failure = rejected != null ? rejected : new SSLException("TLS acceptance did not complete");
                            state = State.FAILED;
                        }
                    }
                    gate.notifyAll();
                }
            }
            if (rejected != null) {
                throw rejected;
            }
            synchronized (gate) {
                failed();
            }
            if (notifications != null) {
                // Delegate notifications can precede our decision and expose
                // the raw socket. Publish only the accepted wrapper instead.
                notifyAccepted(session, notifications);
            }
        }

        private void notifyAccepted(SSLSession session, Set<HandshakeCompletedListener> targets) {
            if (!targets.isEmpty()) {
                HandshakeCompletedEvent event = new HandshakeCompletedEvent(this, session);
                Thread notification = new Thread(() -> {
                    for (HandshakeCompletedListener listener : targets) {
                        listener.handshakeCompleted(event);
                    }
                }, "upki-handshake-completed");
                notification.setDaemon(true);
                notification.start();
            }
        }

        private void failed() throws IOException {
            if (failure != null) {
                throw failure;
            }
        }

        private void checkFailure() throws IOException {
            synchronized (gate) {
                failed();
            }
        }

        @Override
        public void startHandshake() throws IOException {
            accepted();
        }

        @Override
        public SSLSession getSession() {
            synchronized (gate) {
                if (acceptedSession != null) {
                    return acceptedSession;
                }
            }
            try {
                accepted();
                return delegate.getSession();
            } catch (IOException rejected) {
                // Match SSLSocket's non-throwing getSession contract while
                // retaining the original failure for subsequent I/O.
                return invalid;
            }
        }

        @Override
        public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
            if (listener == null) {
                throw new IllegalArgumentException("listener");
            }
            synchronized (gate) {
                listeners.add(listener);
            }
        }

        @Override
        public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
            synchronized (gate) {
                if (!listeners.remove(listener)) {
                    throw new IllegalArgumentException("Listener was not registered");
                }
            }
        }

        private static void range(int offset, int length, int size) {
            if (offset < 0 || length < 0 || offset > size - length) {
                throw new IndexOutOfBoundsException();
            }
        }

        @Override
        public InputStream getInputStream() throws IOException {
            checkFailure();
            InputStream input = delegate.getInputStream();
            return new InputStream() {
                @Override
                public int read() throws IOException {
                    accepted();
                    return input.read();
                }

                @Override
                public int read(byte[] bytes, int offset, int length) throws IOException {
                    range(offset, length, bytes.length);
                    if (length == 0) {
                        return 0;
                    }
                    accepted();
                    return input.read(bytes, offset, length);
                }

                @Override
                public long skip(long count) throws IOException {
                    if (count <= 0) {
                        return 0;
                    }
                    accepted();
                    return input.skip(count);
                }

                @Override
                public int available() throws IOException {
                    synchronized (gate) {
                        failed();
                        return state == State.OPEN ? input.available() : 0;
                    }
                }

                @Override
                public void close() throws IOException {
                    CheckedSocket.this.close();
                }
            };
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            checkFailure();
            OutputStream output = delegate.getOutputStream();
            return new OutputStream() {
                @Override
                public void write(int value) throws IOException {
                    accepted();
                    output.write(value);
                }

                @Override
                public void write(byte[] bytes, int offset, int length) throws IOException {
                    range(offset, length, bytes.length);
                    if (length == 0) {
                        return;
                    }
                    accepted();
                    output.write(bytes, offset, length);
                }

                @Override
                public void flush() throws IOException {
                    accepted();
                    output.flush();
                }

                @Override
                public void close() throws IOException {
                    CheckedSocket.this.close();
                }
            };
        }

        @Override
        public void close() throws IOException {
            synchronized (gate) {
                if (state == State.CLOSED) {
                    return;
                }
                if (failure == null) {
                    failure = new SocketException("Socket closed");
                }
                state = State.CLOSED;
                gate.notifyAll();
            }
            // Neither a handshake nor policy I/O may prevent another thread
            // from closing the actual transport.
            delegate.close();
        }
    }
}
