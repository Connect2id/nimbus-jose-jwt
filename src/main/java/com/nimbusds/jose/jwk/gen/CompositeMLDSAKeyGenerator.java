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
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.iana.IANAObjectIdentifiers;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.util.Objects;


/**
 * Composite ML-DSA JSON Web Key (JWK) generator.
 *
 * <p>Supported algorithms:
 *
 * <ul>
 *     <li>{@link JWSAlgorithm#ML_DSA_87_ES384}
 * </ul>
 *
 * <p>Experimental: The underlying specification is still an Internet-Draft.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime. Key stores are
 * not supported.
 *
 * @version 2026-12-30
 */
public class CompositeMLDSAKeyGenerator extends JWKGenerator<CompositeMLDSAKey> {


	// id-MLDSA87-ECDSA-P384-SHA512, RFC 10073
	private static final ASN1ObjectIdentifier OID = IANAObjectIdentifiers.id_MLDSA87_ECDSA_P384_SHA512;


	private final JWSAlgorithm alg;


	/**
	 * Creates a new composite ML-DSA JWK generator.
	 *
	 * @param alg The composite ML-DSA JWS algorithm. Must not be
	 *            {@code null}.
	 */
	public CompositeMLDSAKeyGenerator(final JWSAlgorithm alg) {

		if (! JWSAlgorithm.Family.COMPOSITE_ML_DSA.contains(Objects.requireNonNull(alg))) {
			throw new IllegalArgumentException("The JWS algorithm must be composite ML-DSA");
		}

		this.alg = alg;
	}


	@Override
	public CompositeMLDSAKeyGenerator algorithm(final Algorithm alg) {

		if (alg != null && ! this.alg.equals(alg)) {
			throw new IllegalArgumentException("The JWS algorithm must match the composite ML-DSA key algorithm");
		}

		super.algorithm(alg);
		return this;
	}


	@Override
	public CompositeMLDSAKey generate()
		throws JOSEException {

		if (keyStore != null) {
			throw new JOSEException("Key stores are not supported for composite ML-DSA keys");
		}

		final Provider jcaProvider = provider != null ? provider : BouncyCastleProviderSingleton.getInstance();

		// Generate the components one by one, because BouncyCastle's composite generator requires a globally registered "BC" provider
		final KeyPair mldsaKeyPair = generateKeyPair("ML-DSA-87", MLDSAParameterSpec.ml_dsa_87, jcaProvider);
		final KeyPair ecKeyPair = generateKeyPair("EC", new ECGenParameterSpec("secp384r1"), jcaProvider);

		CompositeMLDSAKey key = new CompositeMLDSAKey.Builder(new CompositePublicKey(OID, mldsaKeyPair.getPublic(), ecKeyPair.getPublic()))
			.privateKey(new CompositePrivateKey(OID, mldsaKeyPair.getPrivate(), ecKeyPair.getPrivate()))
			.keyUse(use)
			.keyOperations(ops)
			.keyID(kid)
			.expirationTime(exp)
			.notBeforeTime(nbf)
			.issueTime(iat)
			.build();

		if (tprKid) {
			key = new CompositeMLDSAKey.Builder(key)
				.keyID(key.computeThumbprint().toString())
				.build();
		}

		return key;
	}


	private KeyPair generateKeyPair(final String jcaName, final AlgorithmParameterSpec spec, final Provider jcaProvider)
		throws JOSEException {

		try {
			final KeyPairGenerator generator = KeyPairGenerator.getInstance(jcaName, jcaProvider);
			generator.initialize(spec, secureRandom != null ? secureRandom : new SecureRandom());
			return generator.generateKeyPair();
		} catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
}
