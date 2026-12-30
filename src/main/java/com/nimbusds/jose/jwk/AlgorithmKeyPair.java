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


import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;

import java.net.URI;
import java.security.KeyStore;
import java.util.*;


/**
 * {@link KeyType#AKP Algorithm key pair} JSON Web Key (JWK).
 *
 * <p>Minimal abstract base class for JWKs using the generic {@code kty=AKP}
 * format with {@code alg}, {@code pub} and {@code priv} members.
 *
 * @author Robert Stupp
 * @version 2026-12-30
 */
public abstract class AlgorithmKeyPair extends JWK implements AsymmetricJWK {


	private static final long serialVersionUID = 1L;


	/**
	 * The JSON Web Key type value.
	 */
	public static final KeyType KEY_TYPE = KeyType.AKP;


        /**
	 * Creates a new algorithm key pair JWK.
	 *
	 * @param use        The key use, {@code null} if not specified.
	 * @param ops        The key operations, {@code null} if not specified.
	 * @param alg        The intended JOSE algorithm for the key. Must not
         *                   be {@code null}.
	 * @param kid        The key ID, {@code null} if not specified.
	 * @param x5u        The X.509 certificate URL, {@code null} if not
	 *                   specified.
	 * @param x5t        The X.509 certificate thumbprint, {@code null} if
         *                   not specified.
	 * @param x5t256     The X.509 certificate SHA-256 thumbprint,
	 *                   {@code null} if not specified.
	 * @param x5c        The X.509 certificate chain, {@code null} if not
	 *                   specified.
	 * @param exp        The key expiration time, {@code null} if not
	 *                   specified.
	 * @param nbf        The key not-before time, {@code null} if not
	 *                   specified.
	 * @param iat        The key issued-at time, {@code null} if not
	 *                   specified.
	 * @param revocation The key revocation, {@code null} if not specified.
	 * @param ks         Reference to the underlying key store,
	 *                   {@code null} if none.
	 */
	protected AlgorithmKeyPair(final KeyUse use,
                                   final Set<KeyOperation> ops,
                                   final Algorithm alg,
                                   final String kid,
                                   final URI x5u,
                                   final Base64URL x5t,
                                   final Base64URL x5t256,
                                   final List<Base64> x5c,
                                   final Date exp,
                                   final Date nbf,
                                   final Date iat,
                                   final KeyRevocation revocation,
                                   final KeyStore ks) {

		super(
			KEY_TYPE,
			use,
			ops,
			Objects.requireNonNull(alg, JWKParameterNames.ALGORITHM),
			kid,
			x5u,
			x5t,
			x5t256,
			x5c,
			exp,
			nbf,
			iat,
			revocation,
			ks
		);
	}


	@Override
	public LinkedHashMap<String, ?> getRequiredParams() {

		LinkedHashMap<String, Object> params = new LinkedHashMap<>();
		params.put(JWKParameterNames.ALGORITHM, getAlgorithm().getName());
		params.put(JWKParameterNames.KEY_TYPE, KEY_TYPE.getValue());
		params.put(JWKParameterNames.AKP_PUBLIC_KEY, getPub().toString());
		return params;
	}


        /**
         * Gets the public key ({@code pub}) parameter.
         *
         * @return The public key ({@code pub}) parameter.
         */
        public abstract Base64URL getPub();


        /**
         * Gets the private key ({@code priv}) parameter.
         *
         * @return The private key ({@code priv}) parameter, {@code null} if
         *         not specified (for a public key).
         */
        public abstract Base64URL getPriv();


        /**
         * Casts this JWK to an ML-DSA JWK.
         *
         * @return The ML-DSA JWK.
         */
        public MLDSAKey toMLDSAKey() {
                return (MLDSAKey)this;
        }


	/**
	 * Casts this JWK to a composite ML-DSA JWK.
	 *
	 * @return The composite ML-DSA JWK.
	 */
	public CompositeMLDSAKey toCompositeMLDSAKey() {
		return (CompositeMLDSAKey)this;
	}


	/**
	 * Casts this JWK to an X-Wing JWK.
	 *
	 * @return The X-Wing JWK.
	 */
	public XWingKey toXWingKey() {
		return (XWingKey)this;
	}


	@Override
	public Map<String, Object> toJSONObject() {

		Map<String, Object> json = super.toJSONObject();
		json.put(JWKParameterNames.AKP_PUBLIC_KEY, getPub().toString());

		Base64URL priv = getPriv();
		if (priv != null) {
			json.put(JWKParameterNames.AKP_PRIVATE_KEY, priv.toString());
		}

		return json;
	}
}
