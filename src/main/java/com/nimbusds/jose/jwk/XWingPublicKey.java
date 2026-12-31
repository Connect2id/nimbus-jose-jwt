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


import java.security.PublicKey;
import java.util.Arrays;


/**
 * X-Wing (MLKEM768-X25519) public key, encoded as the ML-KEM-768 public key
 * followed by the X25519 public key.
 *
 * <p>Experimental: The JOSE algorithms for this key type are still specified
 * in Internet-Drafts.
 *
 * @version 2026-12-30
 */
public final class XWingPublicKey implements PublicKey {


	private static final long serialVersionUID = 1L;


	/**
	 * The key length in bytes.
	 */
	public static final int LENGTH = 1184 + 32;


	private final byte[] encoded;


	/**
	 * Creates a new X-Wing public key.
	 *
	 * @param encoded The raw public key. Must not be {@code null}.
	 *
	 * @throws IllegalArgumentException If the key length is invalid.
	 */
	public XWingPublicKey(final byte[] encoded) {

		if (encoded.length != LENGTH) {
			throw new IllegalArgumentException("The X-Wing public key must be " + LENGTH + " bytes long");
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

		return o instanceof XWingPublicKey && Arrays.equals(encoded, ((XWingPublicKey) o).encoded);
	}


	@Override
	public int hashCode() {

		return Arrays.hashCode(encoded);
	}
}
