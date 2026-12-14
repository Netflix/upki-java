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

package com.netflix.security.upki.cache;

import java.io.Closeable;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Optional;

/** Selects a published cache from an ordered list of candidate directories. */
public final class CacheDiscovery {
    private CacheDiscovery() {}

    /**
     * Opens the first available index, skipping missing, inaccessible, or
     * non-directory candidates, but never read or format errors after open.
     * Candidate order is authoritative; cache contents and modification
     * times are not merged.
     */
    public static Optional<Selection> open(List<Path> directories) throws IOException {
        for (Path directory : directories) {
            FileChannel channel = openIndex(directory);
            if (channel != null) {
                return Optional.of(new Selection(directory, RevocationIndex.read(channel)));
            }
        }
        return Optional.empty();
    }

    /** Reopens only the already-selected cache; failures are not rediscovery. */
    public static Selection reopen(Path directory) throws IOException {
        return new Selection(directory, RevocationIndex.open(directory));
    }

    private static FileChannel openIndex(Path directory) throws IOException {
        try {
            return FileChannel.open(directory.resolve("index.bin"), StandardOpenOption.READ);
        } catch (NoSuchFileException | NotDirectoryException | AccessDeniedException unavailable) {
            return null;
        } catch (FileSystemException failure) {
            // Unix file opens expose ENOTDIR as a generic FileSystemException.
            // Directory opens classify it without parsing localized error text.
            try (DirectoryStream<Path> ignored = Files.newDirectoryStream(directory)) {
                // An accessible directory does not explain the failed index open.
            } catch (NoSuchFileException | NotDirectoryException | AccessDeniedException unavailable) {
                return null;
            } catch (IOException classificationFailure) {
                failure.addSuppressed(classificationFailure);
            }
            throw failure;
        }
    }

    /** The selected directory and the index generation opened during discovery. */
    public static final class Selection implements Closeable {
        private final Path directory;
        private final RevocationIndex index;

        private Selection(Path directory, RevocationIndex index) {
            this.directory = directory;
            this.index = index;
        }

        public Path directory() {
            return directory;
        }

        public RevocationIndex index() {
            return index;
        }

        @Override
        public void close() throws IOException {
            index.close();
        }
    }
}
