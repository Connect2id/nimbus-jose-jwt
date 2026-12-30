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

package com.nimbusds.jose.crypto.impl;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Signature;
import java.util.Arrays;


/**
 * Composite ML-DSA functions and utilities.
 *
 * @version 2026-12-30
 */
public class CompositeMLDSA {


	// The JCA name of id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073)
	private static final String MLDSA87_ECDSA_P384_JCA_NAME = "MLDSA87-ECDSA-P384-SHA512";


	// The length of the ML-DSA-87 signature that precedes the ECDSA signature
	private static final int MLDSA87_SIGNATURE_LENGTH = 4627;


	// The maximum length of a DER-encoded P-384 Ecdsa-Sig-Value
	private static final int MAX_ECDSA_P384_SIGNATURE_LENGTH = 104;


	/**
	 * Returns a signer and verifier for the specified composite ML-DSA
	 * based JSON Web Algorithm (JWA).
	 *
	 * @param alg      The JSON Web Algorithm (JWA). Must be supported and
	 *                 not {@code null}.
	 * @param provider The JCA provider, {@code null} to use
	 *                 BouncyCastle.
	 *
	 * @return A signer and verifier instance.
	 *
	 * @throws JOSEException If the algorithm is not supported.
	 */
	public static Signature getSignerAndVerifier(final JWSAlgorithm alg, final Provider provider)
		throws JOSEException {

		if (! JWSAlgorithm.ML_DSA_87_ES384.equals(alg)) {
			throw new JOSEException(
				AlgorithmSupportMessage.unsupportedJWSAlgorithm(alg, CompositeMLDSAProvider.SUPPORTED_ALGORITHMS));
		}

		Provider jcaProvider = provider != null ? provider : BouncyCastleProviderSingleton.getInstance();

		try {
			return Signature.getInstance(MLDSA87_ECDSA_P384_JCA_NAME, jcaProvider);
		} catch (NoSuchAlgorithmException e) {
			throw new JOSEException("Unsupported composite ML-DSA algorithm: " + e.getMessage(), e);
		}
	}


	/**
	 * Checks if the specified {@code ML-DSA-87-ES384} signature is well
	 * formed: an ML-DSA-87 signature followed by a strictly DER-encoded
	 * P-384 {@code Ecdsa-Sig-Value}.
	 *
	 * @param signature The composite signature. Must not be {@code null}.
	 *
	 * @return {@code true} if the signature is well formed, else
	 *         {@code false}.
	 */
	public static boolean isWellFormedSignature(final byte[] signature) {

		if (signature.length <= MLDSA87_SIGNATURE_LENGTH ||
			signature.length > MLDSA87_SIGNATURE_LENGTH + MAX_ECDSA_P384_SIGNATURE_LENGTH) {
			return false;
		}

		byte[] ecdsaSignature = Arrays.copyOfRange(signature, MLDSA87_SIGNATURE_LENGTH, signature.length);

		try {
			ASN1Sequence sequence = ASN1Sequence.getInstance(ecdsaSignature);
			return sequence.size() == 2 &&
				ASN1Integer.getInstance(sequence.getObjectAt(0)).getValue().signum() > 0 &&
				ASN1Integer.getInstance(sequence.getObjectAt(1)).getValue().signum() > 0 &&
				Arrays.equals(ecdsaSignature, sequence.getEncoded(ASN1Encoding.DER));
		} catch (Exception e) {
			return false; // malformed ASN.1
		}
	}


	/**
	 * Prevents public instantiation.
	 */
	private CompositeMLDSA() {
	}
}
