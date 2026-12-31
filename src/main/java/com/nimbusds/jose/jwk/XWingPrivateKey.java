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

package com.nimbusds.jose.jwk;


import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.Arrays;


/**
 * X-Wing (MLKEM768-X25519) private key, encoded as the 32 byte seed.
 *
 * <p>Experimental: The JOSE algorithms for this key type are still specified
 * in Internet-Drafts.
 *
 * @version 2026-12-30
 */
public final class XWingPrivateKey implements PrivateKey {


	private static final long serialVersionUID = 1L;


	/**
	 * The key length in bytes.
	 */
	public static final int LENGTH = 32;


	private final byte[] encoded;


	/**
	 * Creates a new X-Wing private key.
	 *
	 * @param encoded The raw private key. Must not be {@code null}.
	 *
	 * @throws IllegalArgumentException If the key length is invalid.
	 */
	public XWingPrivateKey(final byte[] encoded) {

		if (encoded.length != LENGTH) {
			throw new IllegalArgumentException("The X-Wing private key must be " + LENGTH + " bytes long");
		}
		this.encoded = encoded.clone();
	}


	@Override
	public String getAlgorithm() {

		return "X-Wing";
	}


	@Override
	public String getFormat() {

		return "RAW";
	}


	@Override
	public byte[] getEncoded() {

		return encoded.clone();
	}


	@Override
	public boolean equals(final Object o) {

		return o instanceof XWingPrivateKey && MessageDigest.isEqual(encoded, ((XWingPrivateKey) o).encoded);
	}


	@Override
	public int hashCode() {

		return Arrays.hashCode(encoded);
	}
}
