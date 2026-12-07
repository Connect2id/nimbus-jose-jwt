/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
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

package com.nimbusds.jose.util;


import junit.framework.TestCase;

import java.io.IOException;


/**
 * Tests DEFLATE compression.
 *
 * @version 2026-09-16
 */
public class DeflateUtilsTest extends TestCase  {


	public void testDeflateAndInflate()
		throws IOException {

		final String text = "Hello world!";
		final byte[] textBytes = text.getBytes(StandardCharset.UTF_8);

		byte[] compressed = DeflateUtils.compress(textBytes);

		byte[] textBytesDecompressed = DeflateUtils.decompress(compressed);
		String textDecompressed = new String(textBytesDecompressed, StandardCharset.UTF_8);

		assertEquals("byte length check", textBytes.length, textBytesDecompressed.length);

		assertEquals("text length check", text.length(), textDecompressed.length());

		assertEquals("text comparison", text, textDecompressed);
	}


	public void testDeflateAndInflateWithLengthLimit()
		throws IOException {

		byte[] compressed = DeflateUtils.compress("aaaa".getBytes(StandardCharset.UTF_8));

		try {
			DeflateUtils.decompress(compressed, 3);
			fail();
		} catch (java.io.IOException e) {
			assertEquals("Decompressed plain text exceeds the maximum allowed length of 3 bytes", e.getMessage());
		}
	}


        public void testCompress_nullBytes()
                throws IOException {

                try {
                        DeflateUtils.compress(null);
                        fail();
                } catch (NullPointerException e) {
                        e.getMessage();
                }
        }


        public void testDecompress_nullBytes()
                throws IOException {

                try {
                        DeflateUtils.decompress(null);
                        fail();
                } catch (NullPointerException e) {
                        e.getMessage();
                }
        }


        public void testDecompressCorruptedData() {

                byte[] invalidData = new byte[]{0x01, 0x02, 0x03, 0x04};
                try {
                        DeflateUtils.decompress(invalidData);
                        fail();
                } catch (IOException e) {
                        // Expected
                        assertNotNull(e.getMessage());
                }
        }


        public void testDecompressInvalidMaxLength()
                throws IOException {

                byte[] compressed = DeflateUtils.compress("Hello".getBytes(StandardCharset.UTF_8));
                try {
                        DeflateUtils.decompress(compressed, 0);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The maximum decompressed length must be a positive integer", e.getMessage());
                }

                try {
                        DeflateUtils.decompress(compressed, -1);
                        fail();
                } catch (IllegalArgumentException e) {
                        assertEquals("The maximum decompressed length must be a positive integer", e.getMessage());
                }
        }


        public void testDeflateAndInflateLargePayload() throws IOException {
                byte[] largeData = new byte[16 * 1024]; // 16 KB to span multiple 4 KB buffer loops
                new java.util.Random(42).nextBytes(largeData);

                byte[] compressed = DeflateUtils.compress(largeData);
                byte[] decompressed = DeflateUtils.decompress(compressed);

                assertTrue(java.util.Arrays.equals(largeData, decompressed));
        }
}
