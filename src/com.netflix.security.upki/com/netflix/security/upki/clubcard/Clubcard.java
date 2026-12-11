/*
 * The membership query is adapted from cpu/go-upki/internal/clubcard.go.
 * Copyright 2026 The Go Authors.
 * BSD-3-Clause; see the accompanying go-upki-LICENSE.
 */

package com.netflix.security.upki.clubcard;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Immutable query-side V4 clubcard, independent of certificate validation and
 * storage.
 */
public final class Clubcard {
    private final Coverage coverage;
    private final Block[] blocks;
    private final ByteBuffer[] approximate;
    private final ByteBuffer exact;

    Clubcard(Coverage coverage, Block[] blocks, ByteBuffer[] approximate,
             ByteBuffer exact) {
        this.coverage = coverage;
        this.blocks = blocks;
        this.approximate = approximate;
        this.exact = exact;
    }

    public enum Status {
        REVOKED,
        NOT_REVOKED,
        NOT_ENROLLED,
        NOT_COVERED
    }

    /**
     * Issuer hash and exact DER serial contents, with a reusable SHA-256 lookup
     * key.
     */
    public static final class Key {
        final byte[] issuer;
        final byte[] serial;
        final long[] coefficients;

        public Key(byte[] issuer, byte[] serial) {
            Objects.requireNonNull(issuer, "issuer");
            Objects.requireNonNull(serial, "serial");
            if (issuer.length != 32 || serial.length == 0) {
                throw new IllegalArgumentException("Expected a 32-byte issuer hash and nonempty serial");
            }
            this.issuer = issuer.clone();
            this.serial = serial.clone();
            MessageDigest digest;
            try {
                digest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException error) {
                throw new IllegalStateException("Required SHA-256 implementation is unavailable", error);
            }
            digest.update(this.issuer);
            ByteBuffer hash = ByteBuffer.wrap(digest.digest(this.serial)).order(ByteOrder.LITTLE_ENDIAN);
            coefficients = new long[] {hash.getLong(), hash.getLong(), hash.getLong(),
                    hash.getLong()};
            // Ribbon equations are aligned by forcing their first coefficient to one.
            coefficients[0] |= 1;
        }
    }

    /** Checks one SCT's coverage before evaluating issuer/serial membership. */
    public Status check(Key key, byte[] logId, long timestamp) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(logId, "logId");
        if (logId.length != 32) {
            throw new IllegalArgumentException("A CT log identifier must contain 32 bytes");
        }
        if (!coverage.covers(logId, timestamp)) {
            return Status.NOT_COVERED;
        }
        int low = 0;
        int high = blocks.length;
        while (low < high) {
            int mid = low + (high - low) / 2;
            Block block = blocks[mid];
            int order = compare(block.issuer, key.issuer);
            if (order < 0) {
                low = mid + 1;
            } else if (order > 0) {
                high = mid;
            } else {
                return contains(block, key) ? Status.REVOKED : Status.NOT_REVOKED;
            }
        }
        return Status.NOT_ENROLLED;
    }

    private boolean contains(Block block, Key key) {
        if (block.m == 0) {
            return block.inverted;
        }
        long t = key.coefficients[3];
        long row = block.offset + Long.remainderUnsigned(t, block.m);
        for (int i = 0; i < block.rank; i++) {
            if (!zeroParity(approximate[i], row, key.coefficients)) {
                return block.inverted;
            }
        }
        if (block.exactM != 0) {
            row = block.exactOffset + Long.remainderUnsigned(t, block.exactM);
            if (!zeroParity(exact, row, key.coefficients)) {
                return block.inverted;
            }
        }
        ByteBuffer serial = ByteBuffer.wrap(key.serial);
        for (ByteBuffer exception : block.exceptions) {
            if (exception.equals(serial)) {
                return block.inverted;
            }
        }
        return !block.inverted;
    }

    static boolean zeroParity(ByteBuffer column, long row, long[] coefficients) {
        long first = row / 64;
        int shift = (int) (row % 64);
        long product = 0;
        for (int i = 0; i < 4; i++) {
            long bits = word(column, first + i) >>> shift;
            if (shift != 0) {
                bits |= word(column, first + i + 1) << (64 - shift);
            }
            product ^= bits & coefficients[i];
        }
        return (Long.bitCount(product) & 1) == 0;
    }

    private static long word(ByteBuffer column, long word) {
        return word < column.limit() / 8 ? column.getLong((int) (word * 8)) : 0;
    }

    static int compare(ByteBuffer left, byte[] right) {
        for (int i = 0; i < 32; i++) {
            int order = Integer.compare(Byte.toUnsignedInt(left.get(i)), Byte.toUnsignedInt(right[i]));
            if (order != 0) {
                return order;
            }
        }
        return 0;
    }

    static final class Coverage {
        private final long[] records;
        private final int[] slots;
        private int size;

        Coverage(int count) {
            records = new long[count * 6];
            slots = new int[count == 0 ? 0 : Integer.highestOneBit(count * 2 - 1) << 1];
        }

        boolean add(ByteBuffer entry) {
            long a = entry.getLong();
            long b = entry.getLong();
            long c = entry.getLong();
            long d = entry.getLong();
            long min = entry.getLong();
            long max = entry.getLong();
            int slot = slot(a, b, c, d);
            if (slots[slot] != 0) {
                return false;
            }
            int offset = size * 6;
            records[offset] = a;
            records[offset + 1] = b;
            records[offset + 2] = c;
            records[offset + 3] = d;
            records[offset + 4] = min;
            records[offset + 5] = max;
            // Zero denotes an empty slot; record references are one-based.
            slots[slot] = ++size;
            return true;
        }

        boolean covers(byte[] id, long timestamp) {
            if (slots.length == 0) {
                return false;
            }
            int entry = slots[slot(word(id, 0), word(id, 8), word(id, 16), word(id, 24))] - 1;
            return entry >= 0 && Long.compareUnsigned(timestamp, records[entry * 6 + 4]) >= 0
                    && Long.compareUnsigned(timestamp, records[entry * 6 + 5]) <= 0;
        }

        private int slot(long a, long b, long c, long d) {
            long hash = a ^ Long.rotateLeft(b, 17) ^ Long.rotateLeft(c, 31) ^ Long.rotateLeft(d, 47);
            hash = (hash ^ (hash >>> 33)) * 0xff51afd7ed558ccdL;
            hash = (hash ^ (hash >>> 33)) * 0xc4ceb9fe1a85ec53L;
            int slot = (int) (hash ^ (hash >>> 33)) & (slots.length - 1);
            while (slots[slot] != 0) {
                int offset = (slots[slot] - 1) * 6;
                if (records[offset] == a && records[offset + 1] == b
                        && records[offset + 2] == c && records[offset + 3] == d) {
                    break;
                }
                slot = (slot + 1) & (slots.length - 1);
            }
            return slot;
        }

        private static long word(byte[] value, int offset) {
            return (long) value[offset] << 56
                    | (value[offset + 1] & 255L) << 48
                    | (value[offset + 2] & 255L) << 40
                    | (value[offset + 3] & 255L) << 32
                    | (value[offset + 4] & 255L) << 24
                    | (value[offset + 5] & 255L) << 16
                    | (value[offset + 6] & 255L) << 8
                    | (value[offset + 7] & 255L);
        }
    }

    static final class Block {
        final ByteBuffer issuer;
        final long m;
        final int rank;
        final long offset;
        final long exactM;
        final long exactOffset;
        final boolean inverted;
        final ByteBuffer[] exceptions;

        Block(
                ByteBuffer issuer,
                long m,
                int rank,
                long offset,
                long exactM,
                long exactOffset,
                boolean inverted,
                ByteBuffer[] exceptions) {
            this.issuer = issuer;
            this.m = m;
            this.rank = rank;
            this.offset = offset;
            this.exactM = exactM;
            this.exactOffset = exactOffset;
            this.inverted = inverted;
            this.exceptions = exceptions;
        }
    }
}
