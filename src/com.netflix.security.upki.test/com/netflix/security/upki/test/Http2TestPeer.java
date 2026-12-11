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

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A bounded, single-request HTTP/2 peer. Request HPACK blocks are opaque, not
 * decoded.
 */
final class Http2TestPeer {
    private static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final int FRAME_BOUND = 16384;

    static void serve(InputStream input, OutputStream output, AtomicInteger received) throws IOException {
        int first = input.read();
        if (first == -1) {
            return;
        }
        received.incrementAndGet();
        require(first == PREFACE[0], "missing HTTP/2 client preface");
        require(Arrays.equals(read(input, PREFACE.length - 1, received), Arrays.copyOfRange(PREFACE, 1, PREFACE.length)),
                "invalid HTTP/2 client preface");
        frame(output, 4, 0, 0, new byte[0]);
        output.flush();
        boolean settings = false;
        int headerBytes = 0;
        boolean continuing = false;
        for (int step = 0; step < 32; step++) {
            byte[] header = read(input, 9, received);
            int length = (header[0] & 255) << 16 | (header[1] & 255) << 8 | header[2] & 255;
            require(length <= FRAME_BOUND, "HTTP/2 frame bound exceeded");
            int type = header[3] & 255;
            int flags = header[4] & 255;
            int stream = (header[5] & 127) << 24
                    | (header[6] & 255) << 16
                    | (header[7] & 255) << 8
                    | header[8] & 255;
            byte[] payload = read(input, length, received);
            require(settings || type == 4 && flags == 0, "client preface did not begin with SETTINGS");
            require(!continuing || type == 9, "interleaved HTTP/2 header block");
            switch (type) {
                case 4 -> {
                    require(stream == 0
                            && (flags == 0 && length % 6 == 0
                                    || flags == 1 && length == 0),
                            "invalid HTTP/2 SETTINGS");
                    if (flags == 0) {
                        settings = true;
                        frame(output, 4, 1, 0, new byte[0]);
                        output.flush();
                    }
                }
                case 8 -> {
                    require(length == 4 && stream == 0, "unexpected HTTP/2 WINDOW_UPDATE");
                    require(((payload[0] & 127) | payload[1] | payload[2] | payload[3]) != 0, "zero HTTP/2 window increment");
                }
                case 1, 9 -> {
                    require(stream == 1 && length != 0, "expected request headers on stream 1");
                    if (type == 1) {
                        require(headerBytes == 0 && (flags & ~5) == 0 && (flags & 1) != 0,
                                "expected one header-only HTTP/2 request");
                    } else {
                        require(continuing && (flags & ~4) == 0, "unexpected HTTP/2 CONTINUATION");
                    }
                    headerBytes += length;
                    require(headerBytes <= FRAME_BOUND, "HTTP/2 header block bound exceeded");
                    continuing = (flags & 4) == 0;
                    if (!continuing) {
                        // HPACK static table entry 8 is :status 200 (RFC 7541).
                        frame(output, 1, 4, 1,
                                new byte[] {(byte) 0x88});
                        frame(output, 0, 1, 1,
                                new byte[] {'O', 'K'});
                        output.flush();
                        return;
                    }
                }
                default -> throw new AssertionError("unexpected HTTP/2 frame type " + type);
            }
        }
        throw new AssertionError("HTTP/2 frame count bound exceeded");
    }

    private static byte[] read(InputStream input, int length, AtomicInteger received) throws IOException {
        byte[] bytes = input.readNBytes(length);
        received.addAndGet(bytes.length);
        if (bytes.length != length) {
            throw new EOFException("truncated HTTP/2 request");
        }
        return bytes;
    }

    private static void frame(OutputStream output, int type, int flags,
            int stream, byte[] payload)
            throws IOException {
        output.write(
                new byte[] {
                    (byte) (payload.length >>> 16),
                    (byte) (payload.length >>> 8),
                    (byte) payload.length,
                    (byte) type,
                    (byte) flags,
                    (byte) (stream >>> 24),
                    (byte) (stream >>> 16),
                    (byte) (stream >>> 8),
                    (byte) stream
                });
        output.write(payload);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
