/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2026, Connect2id Ltd and contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose.crypto.opts;

import com.nimbusds.jose.JWEDecrypterOption;
import net.jcip.annotations.Immutable;


/**
 * JSON Web Encryption (JWE) decrypter option to configure the maximum allowed
 * length of decompressed plain text. The
 * {@link com.nimbusds.jose.JWEObject#MAX_DECOMPRESSED_PLAIN_TEXT_LENGTH default}
 * is 1 million characters.
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-09-16.
 */
@Immutable
public final class MaxDecompressedPlainTextLength implements JWEDecrypterOption {


        private final int maxLength;


        /**
         * Creates a new maximum decompressed plain text length option.
         *
         * @param maxLength The maximum allowed length, in characters. Must be
         *                  positive
         */
        public MaxDecompressedPlainTextLength(final int maxLength) {
                if (maxLength <= 0) {
                        throw new IllegalArgumentException("The max decompressed plain text length must be a positive integer");
                }
                this.maxLength = maxLength;
        }


        /**
         * Returns the maximum allowed decompressed plain text length.
         *
         * @return The maximum length, in characters.
         */
        public int getMaxLength() {
                return maxLength;
        }

        @Override
        public String toString() {
                return "MaxDecompressedPlainTextLength(" + maxLength + ")";

        }
}
