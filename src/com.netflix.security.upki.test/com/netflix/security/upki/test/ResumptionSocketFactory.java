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

import java.io.IOException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

import com.netflix.security.ssl.CheckedSocketFactory;

/** Test seam around the production socket gate. */
final class ResumptionSocketFactory {
    private ResumptionSocketFactory() {}

    static SSLSocket wrap(SSLSocket socket, ResumptionContext.Check check, SSLSession invalid) throws IOException {
        return CheckedSocketFactory.wrap(socket, check, invalid);
    }
}
