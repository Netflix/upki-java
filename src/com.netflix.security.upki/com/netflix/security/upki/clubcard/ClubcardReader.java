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
 *
 * The membership query is adapted from cpu/go-upki/internal/clubcard.go.
 * Copyright 2026 The Go Authors.
 * BSD-3-Clause; see the accompanying go-upki-LICENSE.
 */

package com.netflix.security.upki.clubcard;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;

import com.netflix.security.upki.clubcard.Clubcard.Block;
import com.netflix.security.upki.clubcard.Clubcard.Coverage;
import com.netflix.security.upki.clubcard.Clubcard.Key;
import com.netflix.security.upki.clubcard.Clubcard.Status;

/** Shared V4 validation for owned memory snapshots and bounded file queries. */
public final class ClubcardReader {
    private final Input input;

    private ClubcardReader(Input input) {
        this.input = input;
    }

    /**
     * Opens one immutable filter generation for one issuer/serial. The caller owns
     * the query, must close it, and must not share it between threads.
     */
    public static Query open(Path path, Key key) throws IOException {
        return new Workspace().open(path, key);
    }

    /** Thread-confined scratch space; queries do not retain or borrow its buffer. */
    public static final class Workspace {
        private static final int INITIAL_BUFFER_SIZE = 8192;
        private static final int MAX_BUFFER_SIZE = 65536;
        private ByteBuffer bytes;

        public Query open(Path path, Key key) throws IOException {
            Objects.requireNonNull(key, "key");
            FileChannel channel = FileChannel.open(path, StandardOpenOption.READ);
            boolean initialized = false;
            try {
                Parsed parsed = new ClubcardReader(new FileInput(channel, this)).parse(key);
                Query query = new FileQuery(channel, parsed, key);
                initialized = true;
                return query;
            } finally {
                if (!initialized) {
                    channel.close();
                }
            }
        }

        private ByteBuffer buffer(long size) {
            // Keep single-filter and revoked early exits small; amortize a larger buffer on reuse.
            int length = (int) Math.min(bytes == null ? INITIAL_BUFFER_SIZE : MAX_BUFFER_SIZE, size);
            if (bytes == null || bytes.capacity() < length) {
                bytes = ByteBuffer.allocate(length);
            }
            bytes.clear();
            bytes.limit(0);
            return bytes;
        }
    }

    /** Snapshots the caller's remaining bytes without changing its buffer state. */
    public static Clubcard read(ByteBuffer source) throws IOException {
        Objects.requireNonNull(source, "source");
        ByteBuffer bytes = ByteBuffer.allocate(source.remaining());
        bytes.put(source.duplicate());
        bytes.flip();
        Parsed parsed = new ClubcardReader(new MemoryInput(bytes)).parse(null);
        ByteBuffer[] columns = new ByteBuffer[parsed.columns.length];
        for (int i = 0; i < columns.length; i++) {
            columns[i] = parsed.columns[i].bytes;
        }
        return new Clubcard(parsed.coverage, parsed.blocks, columns, parsed.exact.bytes);
    }

    private Parsed parse(Key key) throws IOException {
        if (input.u8() != 4 || input.u8() != 0) {
            throw invalid("expected V4 with a zero reserved byte");
        }
        int coverageCount = input.u16();
        input.require((long) coverageCount * 48);
        Coverage coverage = new Coverage(coverageCount);
        for (int i = 0; i < coverageCount; i++) {
            if (!coverage.add(input.buffer(48))) {
                throw invalid("duplicate coverage log identifier");
            }
        }

        long blockCount = input.count(52);
        // Only memory snapshots retain every issuer; a file query retains its one selected block.
        Block[] blocks = key == null ? new Block[(int) blockCount] : new Block[1];
        ByteBuffer serial = key == null ? null : ByteBuffer.wrap(key.serial);
        ByteBuffer previous = null;
        ByteBuffer current = key == null ? null : ByteBuffer.allocate(32);
        int maxRank = 0;
        for (long i = 0; i < blockCount; i++) {
            ByteBuffer header = input.buffer(52);
            ByteBuffer issuer;
            if (key == null) {
                issuer = header.slice();
                issuer.limit(32);
                issuer = issuer.asReadOnlyBuffer();
                header.position(header.position() + 32);
            } else {
                header.get(current.array());
                issuer = current;
            }
            if (previous != null && compare(previous, issuer) >= 0) {
                throw invalid("issuer identifiers are not strictly sorted");
            }
            boolean retain = key == null || Clubcard.compare(issuer, key.issuer) == 0;
            long m = Integer.toUnsignedLong(header.getInt());
            int rank = Byte.toUnsignedInt(header.get());
            maxRank = Math.max(maxRank, rank);
            long offset = Integer.toUnsignedLong(header.getInt());
            long exactM = Integer.toUnsignedLong(header.getInt());
            long exactOffset = Integer.toUnsignedLong(header.getInt());
            int inverted = Byte.toUnsignedInt(header.get());
            if (inverted > 1) {
                throw invalid("invalid inversion flag");
            }
            int exceptionCount = Short.toUnsignedInt(header.getShort());
            input.require((long) exceptionCount * 2);
            ByteBuffer[] exceptions = retain ? new ByteBuffer[key == null ? exceptionCount : 1] : null;
            boolean matchedException = false;
            for (int j = 0; j < exceptionCount; j++) {
                int length = input.u8();
                if (length == 0) {
                    throw invalid("empty exception serial");
                }
                if (retain && key == null) {
                    exceptions[j] = input.take(length);
                } else if (retain && !matchedException && length == key.serial.length) {
                    matchedException = input.equal(key.serial);
                    if (matchedException) {
                        exceptions[0] = serial;
                    }
                } else {
                    input.skip(length);
                }
            }
            if (retain) {
                if (key != null && !matchedException) {
                    exceptions = new ByteBuffer[0];
                }
                if (key != null) {
                    issuer = ByteBuffer.allocate(32).put(issuer.duplicate());
                    issuer.flip();
                }
                blocks[key == null ? (int) i : 0] = new Block(issuer, m, rank, offset, exactM, exactOffset,
                        inverted != 0, exceptions);
            }
            if (key == null) {
                previous = issuer;
            } else {
                ByteBuffer next = previous;
                previous = current;
                current = next == null ? ByteBuffer.allocate(32) : next;
            }
        }
        if (key != null && blocks[0] == null) {
            blocks = new Block[0];
        }

        int columnCount = input.u8();
        input.require((long) columnCount * 4 + 4);
        Column[] columns = new Column[columnCount];
        for (int i = 0; i < columnCount; i++) {
            columns[i] = input.column();
        }
        Column exact = input.column();
        if (input.position != input.size) {
            throw invalid("trailing bytes");
        }
        if (maxRank > columnCount) {
            throw invalid("issuer rank exceeds approximate column count");
        }
        return new Parsed(coverage, blocks, columns, exact);
    }

    /** A per-key file query; closing releases its sole retained file handle. */
    public interface Query extends Closeable {
        Status check(byte[] logId, long timestamp) throws IOException;
    }

    private static final class FileQuery implements Query {
        private final FileChannel channel;
        private final Parsed parsed;
        private final Key key;
        private final ByteBuffer window = ByteBuffer.allocate(40);

        FileQuery(FileChannel channel, Parsed parsed, Key key) {
            this.channel = channel;
            this.parsed = parsed;
            this.key = key;
        }

        @Override
        public Status check(byte[] logId, long timestamp) throws IOException {
            Objects.requireNonNull(logId, "logId");
            if (logId.length != 32) {
                throw new IllegalArgumentException("A CT log identifier must contain 32 bytes");
            }
            if (!channel.isOpen()) {
                throw new ClosedChannelException();
            }
            if (!parsed.coverage.covers(logId, timestamp)) {
                return Status.NOT_COVERED;
            }
            if (parsed.blocks.length == 0) {
                return Status.NOT_ENROLLED;
            }
            return contains(parsed.blocks[0]) ? Status.REVOKED : Status.NOT_REVOKED;
        }

        private boolean contains(Block block) throws IOException {
            if (block.m == 0) {
                return block.inverted;
            }
            long t = key.coefficients[3];
            long row = block.offset + Long.remainderUnsigned(t, block.m);
            for (int i = 0; i < block.rank; i++) {
                if (!zeroParity(parsed.columns[i], row)) {
                    return block.inverted;
                }
            }
            if (block.exactM != 0) {
                row = block.exactOffset + Long.remainderUnsigned(t, block.exactM);
                if (!zeroParity(parsed.exact, row)) {
                    return block.inverted;
                }
            }
            return block.exceptions.length == 0 ? !block.inverted : block.inverted;
        }

        private boolean zeroParity(Column column, long row) throws IOException {
            long first = row / 64;
            if (first >= column.words) {
                return true;
            }
            window.clear();
            for (int i = 0; i < 5; i++) {
                window.putLong(0);
            }
            window.flip();
            int words = (int) Math.min(row % 64 == 0 ? 4 : 5, column.words - first);
            window.limit(words * 8);
            read(channel, window, column.offset + first * 8);
            window.limit(40);
            return Clubcard.zeroParity(window, row % 64, key.coefficients);
        }

        @Override
        public void close() throws IOException {
            channel.close();
        }
    }

    private abstract static class Input {
        final long size;
        long position;

        Input(long size) {
            this.size = size;
        }

        // Reserve bytes by advancing the logical cursor, independently of the returned buffer's position.
        abstract ByteBuffer buffer(int length) throws IOException;

        abstract ByteBuffer take(int length) throws IOException;

        abstract Column column() throws IOException;

        int u8() throws IOException {
            return Byte.toUnsignedInt(buffer(1).get());
        }

        int u16() throws IOException {
            return Short.toUnsignedInt(buffer(2).getShort());
        }

        long u32() throws IOException {
            return Integer.toUnsignedLong(buffer(4).getInt());
        }

        boolean equal(byte[] value) throws IOException {
            ByteBuffer bytes = buffer(value.length);
            int offset = bytes.position();
            for (int i = 0; i < value.length; i++) {
                if (bytes.get(offset + i) != value[i]) {
                    return false;
                }
            }
            return true;
        }

        long count(int elementSize) throws IOException {
            long count = u32();
            require(count * elementSize);
            return count;
        }

        void skip(long length) throws IOException {
            require(length);
            position += length;
        }

        void require(long length) throws IOException {
            if (length < 0 || length > size - position) {
                throw new EOFException("Truncated UPKI clubcard at byte " + position);
            }
        }
    }

    private static final class MemoryInput extends Input {
        private final ByteBuffer bytes;

        MemoryInput(ByteBuffer bytes) {
            super(bytes.remaining());
            this.bytes = bytes;
        }

        @Override
        ByteBuffer buffer(int length) throws IOException {
            require(length);
            bytes.position((int) position);
            position += length;
            return bytes;
        }

        @Override
        ByteBuffer take(int length) throws IOException {
            ByteBuffer view = buffer(length).slice();
            view.limit(length);
            return view.asReadOnlyBuffer().order(ByteOrder.BIG_ENDIAN);
        }

        @Override
        Column column() throws IOException {
            long words = count(8);
            long offset = position;
            return new Column(take((int) (words * 8)), offset, words);
        }
    }

    private static final class FileInput extends Input {
        private final FileChannel channel;
        private final ByteBuffer bytes;
        private long start;

        FileInput(FileChannel channel, Workspace workspace) throws IOException {
            super(channel.size());
            this.channel = channel;
            bytes = workspace.buffer(size);
        }

        @Override
        ByteBuffer buffer(int length) throws IOException {
            require(length);
            if (position < start || position + length > start + bytes.limit()) {
                start = position;
                bytes.clear();
                bytes.limit((int) Math.min(bytes.capacity(), size - start));
                read(channel, bytes, start);
            }
            bytes.position((int) (position - start));
            position += length;
            return bytes;
        }

        @Override
        ByteBuffer take(int length) throws IOException {
            ByteBuffer owned = ByteBuffer.allocate(length);
            buffer(length).get(owned.array());
            return owned.asReadOnlyBuffer();
        }

        @Override
        Column column() throws IOException {
            long words = count(8);
            long offset = position;
            skip(words * 8);
            return new Column(null, offset, words);
        }
    }

    private static final class Column {
        final ByteBuffer bytes;
        final long offset;
        final long words;

        Column(ByteBuffer bytes, long offset, long words) {
            this.bytes = bytes;
            this.offset = offset;
            this.words = words;
        }
    }

    private static final class Parsed {
        final Coverage coverage;
        final Block[] blocks;
        final Column[] columns;
        final Column exact;

        Parsed(Coverage coverage, Block[] blocks, Column[] columns, Column exact) {
            this.coverage = coverage;
            this.blocks = blocks;
            this.columns = columns;
            this.exact = exact;
        }
    }

    private static void read(FileChannel channel, ByteBuffer buffer, long offset) throws IOException {
        while (buffer.hasRemaining()) {
            int count = channel.read(buffer, offset + buffer.position());
            if (count < 0) {
                throw new EOFException("Truncated UPKI clubcard");
            }
            if (count == 0) {
                throw new IOException("No progress reading UPKI clubcard");
            }
        }
        buffer.flip();
    }

    private static int compare(ByteBuffer left, ByteBuffer right) {
        for (int i = 0; i < 32; i++) {
            int order = Integer.compare(Byte.toUnsignedInt(left.get(i)), Byte.toUnsignedInt(right.get(i)));
            if (order != 0) {
                return order;
            }
        }
        return 0;
    }

    private static IOException invalid(String reason) {
        return new IOException("Invalid UPKI clubcard: " + reason);
    }
}
