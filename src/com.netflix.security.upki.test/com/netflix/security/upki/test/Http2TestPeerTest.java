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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Http2TestPeerTest {
    @Test
    void closedConnectionProducesNoResponse() throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        AtomicInteger received = new AtomicInteger();
        Http2TestPeer.serve(new ByteArrayInputStream(new byte[0]), output, received);
        assertEquals(0, received.get());
        assertEquals(0, output.size());
    }

    @Test
    void respondsToSingleHeaderOnlyRequest() throws Exception {
        byte[] request = request(frame(4, 0, 0, new byte[0]),
                frame(8, 0, 0, new byte[] {0, 0, 1, 0}), frame(4, 1, 0, new byte[0]),
                frame(1, 5, 1, new byte[] {(byte) 0x82}));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        AtomicInteger received = new AtomicInteger();
        Http2TestPeer.serve(new ByteArrayInputStream(request), output, received);
        assertEquals(request.length, received.get());
        assertArrayEquals(join(frame(4, 0, 0, new byte[0]), frame(4, 1, 0, new byte[0]),
                frame(1, 4, 1, new byte[] {(byte) 0x88}), frame(0, 1, 1, new byte[] {'O', 'K'})), output.toByteArray());
    }

    @Test
    void acceptsContinuedHeaderBlock() throws Exception {
        byte[] request = request(frame(4, 0, 0, new byte[0]),
                frame(1, 1, 1, new byte[] {(byte) 0x82}), frame(9, 4, 1, new byte[] {(byte) 0x84}));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        AtomicInteger received = new AtomicInteger();
        Http2TestPeer.serve(new ByteArrayInputStream(request), output, received);
        assertEquals(request.length, received.get());
        assertEquals('K', output.toByteArray()[output.size() - 1]);
    }

    @Test
    void rejectsHttp1InsteadOfSilentlyFallingBack() {
        byte[] request = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThrows(AssertionError.class, () -> serve(request));
    }

    @Test
    void reportsTruncatedFrames() {
        byte[] request = request(frame(4, 0, 0, new byte[0]), frame(1, 5, 1, new byte[] {(byte) 0x82}));
        assertThrows(EOFException.class, () -> serve(Arrays.copyOf(request, request.length - 1)));
    }

    @Test
    void rejectsOversizedFramesBeforeReadingPayload() {
        byte[] request = request(new byte[] {0, 64, 1, 4, 0, 0, 0, 0, 0});
        AssertionError failure = assertThrows(AssertionError.class, () -> serve(request));
        assertEquals("HTTP/2 frame bound exceeded", failure.getMessage());
    }

    @Test
    void rejectsInterleavedContinuation() {
        byte[] request = request(frame(4, 0, 0, new byte[0]),
                frame(1, 1, 1, new byte[] {(byte) 0x82}), frame(4, 1, 0, new byte[0]));
        AssertionError failure = assertThrows(AssertionError.class, () -> serve(request));
        assertEquals("interleaved HTTP/2 header block", failure.getMessage());
    }

    @Test
    void boundsFramesBeforeRequestHeaders() {
        byte[][] frames = new byte[32][];
        Arrays.fill(frames, frame(4, 0, 0, new byte[0]));
        AssertionError failure = assertThrows(AssertionError.class, () -> serve(request(frames)));
        assertEquals("HTTP/2 frame count bound exceeded", failure.getMessage());
    }

    private static void serve(byte[] request) throws Exception {
        Http2TestPeer.serve(new ByteArrayInputStream(request), new ByteArrayOutputStream(), new AtomicInteger());
    }

    private static byte[] request(byte[]... frames) {
        return join("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII), join(frames));
    }

    private static byte[] frame(int type, int flags, int stream, byte[] payload) {
        return join(new byte[] {(byte) (payload.length >>> 16), (byte) (payload.length >>> 8), (byte) payload.length,
                (byte) type, (byte) flags, (byte) (stream >>> 24), (byte) (stream >>> 16), (byte) (stream >>> 8), (byte) stream}, payload);
    }

    private static byte[] join(byte[]... arrays) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for (byte[] bytes : arrays) {
            output.writeBytes(bytes);
        }
        return output.toByteArray();
    }
}
