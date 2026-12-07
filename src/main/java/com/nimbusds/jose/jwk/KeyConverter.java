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

package com.nimbusds.jose.jwk;


import com.nimbusds.jose.JOSEException;

import javax.crypto.SecretKey;
import java.security.Key;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;


/**
 * Key converter.
 */
public class KeyConverter {
	

	/**
	 * Converts JSON Web Keys (JWKs) to Java keys in input order.
	 *
	 * <p>Each {@link AsymmetricJWK asymmetric JWK} contributes a
	 * {@link PublicKey} followed by a {@link java.security.PrivateKey},
	 * if present. Each {@link SecretJWK secret JWK} contributes a
	 * {@link javax.crypto.SecretKey}.
	 *
	 * <p>A JWK is skipped if its conversion throws a {@link JOSEException}.
	 *
	 * @param jwkList The JWK list. May be {@code null}.
	 *
	 * @return The converted keys, or an empty list if the input is
	 *         {@code null} or no keys could be converted.
	 */
	public static List<Key> toJavaKeys(final List<JWK> jwkList) {

		if (jwkList == null) {
			return Collections.emptyList();
		}

		List<Key> out = new LinkedList<>();
		for (JWK jwk: jwkList) {
			try {
				if (jwk instanceof AsymmetricJWK) {
					KeyPair keyPair = ((AsymmetricJWK)jwk).toKeyPair();
					out.add(keyPair.getPublic()); // add public
					if (keyPair.getPrivate() != null) {
						out.add(keyPair.getPrivate()); // add private if present
					}
				} else if (jwk instanceof SecretJWK) {
					out.add(((SecretJWK)jwk).toSecretKey());
				}
			} catch (JOSEException e) {
				// ignore and continue
			}
		}
		return out;
	}


	/**
	 * Converts JSON Web Keys (JWKs) to Java public keys in input order.
	 *
	 * <p>Each {@link AsymmetricJWK asymmetric JWK} contributes a
	 * {@link PublicKey} if available. Only the public part of the JWK is
	 * used.
	 *
	 * <p>A JWK is skipped if its conversion throws a {@link JOSEException}.
	 *
	 * @param jwkList The JWK list. May be {@code null}.
	 *
	 * @return The converted public keys, or an empty list if the input is
	 *         {@code null} or no public keys could be converted.
	 */
	public static List<PublicKey> toJavaPublicKeys(final List<? extends JWK> jwkList) {

		if (jwkList == null) {
			return Collections.emptyList();
		}

		List<PublicKey> out = new LinkedList<>();
		for (JWK jwk : jwkList) {
			if (jwk instanceof AsymmetricJWK) {
				try {
					PublicKey publicKey = ((AsymmetricJWK)jwk).toPublicKey();
					if (publicKey != null) {
						out.add(publicKey);
					}
				} catch (JOSEException e) {
					// Skip unusable public keys.
				}
			}
		}
		return out;
	}


	/**
	 * Converts JSON Web Keys (JWKs) to Java secret keys in input order.
	 *
	 * <p>Each {@link SecretJWK secret JWK} contributes a {@link SecretKey}
	 * if available.
	 *
	 * @param jwkList The JWK list. May be {@code null}.
	 *
	 * @return The converted secret keys, or an empty list if the input is
	 *         {@code null} or no secret keys could be converted.
	 */
	public static List<SecretKey> toJavaSecretKeys(final List<? extends JWK> jwkList) {

		if (jwkList == null) {
			return Collections.emptyList();
		}

		List<SecretKey> out = new LinkedList<>();
		for (JWK jwk : jwkList) {
			if (jwk instanceof SecretJWK) {
				SecretKey secretKey = ((SecretJWK)jwk).toSecretKey();
				if (secretKey != null) {
					out.add(secretKey);
				}
			}
		}
		return out;
	}
}
