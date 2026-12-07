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


import com.nimbusds.jose.JWEObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Objects;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;


/**
 * Deflate (RFC 1951) utilities.
 *
 * @author Vladimir Dzhuvinov
 * @version 2016-09-16
 */
public class DeflateUtils {


	/**
	 * Omit headers and CRC fields from output, as specified by RFC 1950.
	 * Note that the Deflater JavaDocs are incorrect, see
	 * http://stackoverflow.com/questions/11076060/decompressing-gzipped-data-with-inflater-in-java
	 */
	private static final boolean NOWRAP = true;


	/**
	 * Compresses the specified byte array according to the DEFLATE 
	 * specification (RFC 1951).
	 *
	 * @param bytes The byte array to compress. Must not be {@code null}.
	 *
	 * @return The compressed bytes.
	 *
	 * @throws IOException If compression failed.
	 */
	public static byte[] compress(final byte[] bytes)
		throws IOException {

		Objects.requireNonNull(bytes);

		ByteArrayOutputStream out = new ByteArrayOutputStream();

		Deflater deflater = new Deflater(Deflater.DEFLATED, NOWRAP);
		try (DeflaterOutputStream def = new DeflaterOutputStream(out, deflater)) {
			def.write(bytes);
		} finally {
			deflater.end();
		}

		return out.toByteArray();
	}


	/**
	 * Decompresses the specified byte array according to the DEFLATE
	 * specification (RFC 1951).
	 *
	 * @param bytes The byte array to decompress. Must not be {@code null}.
	 *
	 * @return The decompressed bytes.
	 *
	 * @throws IOException If decompression failed.
	 */
	public static byte[] decompress(final byte[] bytes)
			throws IOException {

		return decompress(bytes, JWEObject.MAX_DECOMPRESSED_PLAIN_TEXT_LENGTH);
	}


	/**
	 * Decompresses the specified byte array according to the DEFLATE
	 * specification (RFC 1951), subject to a maximum output length.
	 *
	 * @param bytes The byte array to decompress. Must not be {@code null}.
	 * @param maxLength The maximum allowed output length, in bytes. Must be
	 *                  positive.
	 *
	 * @return The decompressed bytes.
	 *
	 * @throws IOException If decompression failed or the decompressed output
	 *                     exceeds the specified maximum length.
	 */
	public static byte[] decompress(final byte[] bytes, final int maxLength)
			throws IOException {

		Objects.requireNonNull(bytes);

		if (maxLength <= 0) {
			throw new IllegalArgumentException("The maximum decompressed length must be a positive integer");
		}

		// Heuristic initial capacity: compressed size * 2 (typical compression ratio),
		// bounded between 1 KB and maxLength to avoid excessive pre-allocation.
		int initialCapacity = (int) Math.min(maxLength, Math.max((long) bytes.length * 2, 1024L));

		Inflater inflater = new Inflater(NOWRAP);
		try (InflaterInputStream inf = new InflaterInputStream(new ByteArrayInputStream(bytes), inflater)) {
			ByteArrayOutputStream out = new ByteArrayOutputStream(initialCapacity);

			// Transfer bytes from the compressed array to the output
			byte[] buf = new byte[Math.min(maxLength, 4096)];

			int len;

			while ((len = inf.read(buf)) != -1) {
				if ((long) out.size() + len > maxLength) {
					throw new IOException("Decompressed plain text exceeds the maximum allowed length of " + maxLength + " bytes");
				}

				out.write(buf, 0, len);
			}

			return out.toByteArray();
		} finally {
			inflater.end();
		}
	}


	/**
	 * Prevents public instantiation.
	 */
	private DeflateUtils() {

	}
}
