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

package com.nimbusds.jose.jwk.gen;


import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.MLDSAKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Objects;


/**
 * ML-DSA JSON Web Key (JWK) generator.
 *
 * <p>Supported algorithms:
 *
 * <ul>
 *     <li>{@link JWSAlgorithm#ML_DSA_44}
 *     <li>{@link JWSAlgorithm#ML_DSA_65}
 *     <li>{@link JWSAlgorithm#ML_DSA_87}
 * </ul>
 *
 * <p>A configured key store takes precedence over an explicitly configured
 * provider. When neither is set, uses the JCA provider search.
 *
 * @author Robert Stupp
 * @author Vladimir Dzhuvinov
 * @version 2026-12-07
 */
public class MLDSAKeyGenerator extends JWKGenerator<MLDSAKey> {


	/**
	 * The ML-DSA JWS algorithm.
	 */
	private final JWSAlgorithm alg;


	/**
	 * Creates a new ML-DSA JWK generator.
	 *
	 * @param alg The ML-DSA JWS algorithm. Must not be {@code null}.
	 */
	public MLDSAKeyGenerator(final JWSAlgorithm alg) {

		if (! JWSAlgorithm.Family.ML_DSA.contains(Objects.requireNonNull(alg))) {
			throw new IllegalArgumentException("The JWS algorithm must be ML-DSA");
		}

		this.alg = alg;
	}


	@Override
	public MLDSAKeyGenerator algorithm(final Algorithm alg) {

		if (alg != null && ! this.alg.equals(alg)) {
			throw new IllegalArgumentException("The JWS algorithm must match the ML-DSA key algorithm");
		}

		super.algorithm(alg);
		return this;
	}


	@Override
	public MLDSAKey generate()
		throws JOSEException {

		final AlgorithmParameterSpec parameterSpec = toParameterSpec(alg);

		final KeyPairGenerator generator;
		try {
			generator = createKeyPairGenerator("ML-DSA");
			if (secureRandom != null) {
				generator.initialize(parameterSpec, secureRandom);
			} else {
				generator.initialize(parameterSpec);
			}
		} catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
			throw new JOSEException(e.getMessage(), e);
		}

		KeyPair keyPair = generator.generateKeyPair();

		MLDSAKey mldsaKey = new MLDSAKey.Builder(keyPair.getPublic())
			.privateKey(keyPair.getPrivate())
			.keyUse(use)
			.keyOperations(ops)
			.algorithm(alg)
			.keyID(kid)
			.expirationTime(exp)
			.notBeforeTime(nbf)
			.issueTime(iat)
			.keyStore(keyStore)
			.build();

		if (tprKid) {
			mldsaKey = new MLDSAKey.Builder(mldsaKey)
				.keyID(mldsaKey.computeThumbprint().toString())
				.build();
		}

		return mldsaKey;
	}


	private static AlgorithmParameterSpec toParameterSpec(final JWSAlgorithm algorithm)
		throws JOSEException {

		try {
			return Class.forName("java.security.spec.NamedParameterSpec")
				.asSubclass(AlgorithmParameterSpec.class)
				.getConstructor(String.class)
				.newInstance(algorithm.getName());
		} catch (ClassNotFoundException e) {
			// NamedParameterSpec was introduced in Java 11.
			return MLDSAParameterSpec.fromName(algorithm.getName());
		} catch (ReflectiveOperationException e) {
			throw new JOSEException("Couldn't initialise ML-DSA parameters: " + e.getMessage(), e);
		}
	}
}
