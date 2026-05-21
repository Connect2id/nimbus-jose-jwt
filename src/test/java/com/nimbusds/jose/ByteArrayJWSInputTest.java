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

package com.nimbusds.jose;

import org.junit.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;


public class ByteArrayJWSInputTest {


        @Test
        public void testToString() {
                byte[] input = "abc.def".getBytes(StandardCharsets.UTF_8);
                ByteArrayJWSInput byteArrayJWSInput = new ByteArrayJWSInput(input);
                assertEquals("abc.def", byteArrayJWSInput.toString());
        }

        @Test
        public void testToStringEmptyInput() {
                byte[] input = new byte[0];
                ByteArrayJWSInput byteArrayJWSInput = new ByteArrayJWSInput(input);
                assertEquals("", byteArrayJWSInput.toString());
        }

        @Test(expected = NullPointerException.class)
        public void testToStringNullInput() {
                new ByteArrayJWSInput(null);
        }
}