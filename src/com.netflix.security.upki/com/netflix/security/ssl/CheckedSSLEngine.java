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
import java.nio.ReadOnlyBufferException;
import java.util.Objects;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSession;

/** Holds initial client-handshake completion and plaintext until policy accepts. */
public final class CheckedSSLEngine extends EngineAdapter {
    private enum State {
        HANDSHAKING,
        CHECKING,
        CHECKED,
        OPEN,
        FAILED
    }

    private final HandshakeCheck check;
    private State state = State.HANDSHAKING;
    private boolean taskIssued;
    private ByteBuffer pending;
    private SSLException failure;

    public CheckedSSLEngine(SSLEngine delegate, HandshakeCheck check) {
        super(Objects.requireNonNull(delegate, "delegate"));
        this.check = Objects.requireNonNull(check, "check");
    }

    @Override
    public synchronized void beginHandshake() throws SSLException {
        checkFailure();
        if (delegate.getUseClientMode() && state != State.HANDSHAKING) {
            throw new SSLHandshakeException("UPKI does not support explicit TLS renegotiation");
        }
        try (HandshakeCheck.Scope ignored = check.enter()) {
            delegate.beginHandshake();
        }
    }

    @Override
    public synchronized SSLEngineResult wrap(ByteBuffer[] sources, int offset, int length,
            ByteBuffer target)
            throws SSLException {
        range(offset, length, sources.length);
        Objects.requireNonNull(target);
        if (target.isReadOnly()) {
            throw new ReadOnlyBufferException();
        }
        for (int i = offset; i < offset + length; i++) {
            Objects.requireNonNull(sources[i]);
        }
        if (!delegate.getUseClientMode() || state == State.OPEN) {
            checkFailure();
            return super.wrap(sources, offset, length, target);
        }
        checkFailure();
        if (state == State.CHECKING) {
            return result(Status.OK, HandshakeStatus.NEED_TASK);
        }
        if (state == State.CHECKED) {
            if (pending != null && pending.hasRemaining()) {
                return result(Status.OK, UNWRAP_AGAIN);
            }
            return finished(0);
        }
        // Handshake traffic can leave the engine, but caller application
        // buffers are not offered to the delegate before policy succeeds.
        SSLEngineResult result;
        try (HandshakeCheck.Scope ignored = check.enter()) {
            result = delegate.wrap(ByteBuffer.allocate(0), target);
        }
        if (!completing(result)) {
            return result;
        }
        if (UNWRAP_AGAIN == null) {
            verifySynchronously();
            return result;
        }
        return checking(result.bytesConsumed(), result.bytesProduced());
    }

    @Override
    public synchronized SSLEngineResult unwrap(ByteBuffer source, ByteBuffer[] targets, int offset,
            int length)
            throws SSLException {
        Objects.requireNonNull(source);
        range(offset, length, targets.length);
        long writable = capacity(targets, offset, length);
        if (!delegate.getUseClientMode() || state == State.OPEN) {
            checkFailure();
            return super.unwrap(source, targets, offset, length);
        }
        checkFailure();
        if (state == State.CHECKING) {
            return result(Status.OK, HandshakeStatus.NEED_TASK);
        }
        if (state == State.CHECKED) {
            int bytes = pending == null ? 0 : pending.remaining();
            if (writable < bytes) {
                return result(Status.BUFFER_OVERFLOW, UNWRAP_AGAIN);
            }
            copyPending(targets, offset, length);
            return finished(bytes);
        }
        int capacity = (int) Math.min(writable, delegate.getSession().getApplicationBufferSize());
        ByteBuffer staging = ByteBuffer.allocate(capacity);
        SSLEngineResult result;
        try (HandshakeCheck.Scope ignored = check.enter()) {
            result = delegate.unwrap(source, staging);
        }
        if (completing(result)) {
            staging.flip();
            pending = staging;
            if (UNWRAP_AGAIN == null) {
                // Java 8 cannot request another unwrap without network input.
                // Complete policy here rather than strand buffered plaintext.
                verifySynchronously();
                copyPending(targets, offset, length);
                pending = null;
                return result;
            }
            return checking(result.bytesConsumed(), 0);
        }
        if (result.bytesProduced() != 0) {
            failure = new SSLHandshakeException("UPKI does not support application data before handshake completion");
            state = State.FAILED;
            throw failure;
        }
        return result;
    }

    private static final HandshakeStatus UNWRAP_AGAIN = unwrapAgain();

    private static HandshakeStatus unwrapAgain() {
        for (HandshakeStatus status : HandshakeStatus.values()) {
            if (status.name().equals("NEED_UNWRAP_AGAIN")) {
                return status;
            }
        }
        return null;
    }

    private static void range(int offset, int length, int size) {
        if (offset < 0 || length < 0 || offset > size - length) {
            throw new IndexOutOfBoundsException();
        }
    }

    private void copyPending(ByteBuffer[] targets, int offset, int length) {
        for (int i = offset; pending != null && pending.hasRemaining() && i < offset + length; i++) {
            int count = Math.min(pending.remaining(), targets[i].remaining());
            ByteBuffer portion = pending.slice();
            portion.limit(count);
            targets[i].put(portion);
            pending.position(pending.position() + count);
        }
    }

    private void verifySynchronously() throws SSLException {
        boolean completed = false;
        try {
            check.verify(delegate.getSession());
            completed = true;
            state = State.OPEN;
        } catch (SSLException rejected) {
            failure = rejected;
            throw rejected;
        } finally {
            if (!completed) {
                state = State.FAILED;
                pending = null;
                if (failure == null) {
                    failure = new SSLException("TLS acceptance did not complete");
                }
            }
        }
    }

    private static long capacity(ByteBuffer[] buffers, int offset, int length) {
        long capacity = 0;
        for (int i = offset; i < offset + length; i++) {
            if (buffers[i].isReadOnly()) {
                throw new ReadOnlyBufferException();
            }
            capacity += buffers[i].remaining();
        }
        return capacity;
    }

    private boolean completing(SSLEngineResult result) {
        if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
            state = State.CHECKING;
            return true;
        }
        return false;
    }

    private SSLEngineResult checking(int consumed, int produced) {
        return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_TASK, consumed, produced);
    }

    private SSLEngineResult finished(int produced) {
        state = State.OPEN;
        pending = null;
        return new SSLEngineResult(Status.OK, HandshakeStatus.FINISHED, 0, produced);
    }

    private static SSLEngineResult result(Status status, HandshakeStatus handshake) {
        return new SSLEngineResult(status, handshake, 0, 0);
    }

    private void checkFailure() throws SSLException {
        if (failure != null) {
            throw failure;
        }
    }

    @Override
    public synchronized HandshakeStatus getHandshakeStatus() {
        if (!delegate.getUseClientMode()) {
            return delegate.getHandshakeStatus();
        }
        switch (state) {
            case HANDSHAKING:
            case OPEN:
                return delegate.getHandshakeStatus();
            case CHECKING:
                return HandshakeStatus.NEED_TASK;
            case CHECKED:
                return pending != null && pending.hasRemaining() ? UNWRAP_AGAIN : HandshakeStatus.NEED_WRAP;
            case FAILED:
                return HandshakeStatus.NEED_WRAP;
            default:
                throw new AssertionError(state);
        }
    }

    @Override
    public synchronized Runnable getDelegatedTask() {
        if (delegate.getUseClientMode() && (state == State.FAILED || state == State.CHECKED)) {
            return null;
        }
        if (!delegate.getUseClientMode() || state != State.CHECKING) {
            Runnable task = delegate.getDelegatedTask();
            return task == null ? null : () -> {
                try (HandshakeCheck.Scope ignored = check.enter()) {
                    task.run();
                }
            };
        }
        if (taskIssued) {
            return null;
        }
        taskIssued = true;
        SSLSession session = delegate.getSession();
        return () -> {
            SSLException rejected = null;
            boolean completed = false;
            try {
                check.verify(session);
                completed = true;
            } catch (SSLException expected) {
                rejected = expected;
            } finally {
                synchronized (CheckedSSLEngine.this) {
                    if (state == State.CHECKING) {
                        failure = completed ? null : rejected != null ? rejected
                                : new SSLException("TLS acceptance did not complete");
                        state = completed ? State.CHECKED : State.FAILED;
                        if (!completed) {
                            pending = null;
                        }
                    }
                }
            }
        };
    }

    private void closing() {
        if (delegate.getUseClientMode() && state != State.OPEN && state != State.FAILED) {
            failure = new SSLException("Engine closed before revocation assessment completed");
            state = State.FAILED;
            pending = null;
        }
    }

    @Override
    public synchronized void closeOutbound() {
        closing();
        delegate.closeOutbound();
    }

    @Override
    public synchronized void closeInbound() throws SSLException {
        closing();
        delegate.closeInbound();
    }
}
