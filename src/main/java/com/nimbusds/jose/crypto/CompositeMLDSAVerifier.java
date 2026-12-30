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

package com.nimbusds.jose.crypto;


import com.nimbusds.jose.ByteArrayJWSInput;
import com.nimbusds.jose.CriticalHeaderParamsAware;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSInput;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.impl.AlgorithmSupportMessage;
import com.nimbusds.jose.crypto.impl.CompositeMLDSA;
import com.nimbusds.jose.crypto.impl.CompositeMLDSAProvider;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import java.security.InvalidKeyException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Set;


/**
 * Composite ML-DSA verifier of {@link com.nimbusds.jose.JWSObject JWS
 * objects}. Expects a public {@link CompositeMLDSAKey}.
 *
 * <p>A signature is valid only if both its ML-DSA and its ECDSA component are
 * valid. The verifier doesn't tell which component was invalid.
 *
 * <p>Experimental: The underlying specification is still an Internet-Draft.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime.
 *
 * <p>This class is thread-safe.
 *
 * <p>Supports the following algorithms:
 *
 * <ul>
 *     <li>{@link com.nimbusds.jose.JWSAlgorithm#ML_DSA_87_ES384}
 * </ul>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07">draft-ietf-jose-pq-composite-sigs-07</a>
 *
 * @version 2026-12-30
 */
@ThreadSafe
public class CompositeMLDSAVerifier extends CompositeMLDSAProvider implements JWSVerifier, CriticalHeaderParamsAware {


	private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();


	private final CompositeMLDSAKey publicKey;


	/**
	 * Creates a new composite ML-DSA verifier.
	 *
	 * @param publicKey The public composite ML-DSA key. Must not be
	 *                  {@code null}.
	 *
	 * @throws JOSEException If the key is invalid.
	 */
	public CompositeMLDSAVerifier(final PublicKey publicKey)
		throws JOSEException {

		this(toCompositeMLDSAKey(publicKey));
	}


	/**
	 * Creates a new composite ML-DSA verifier.
	 *
	 * @param publicKey The public composite ML-DSA key. Must not be
	 *                  {@code null}.
	 */
	public CompositeMLDSAVerifier(final CompositeMLDSAKey publicKey) {

		this(publicKey, null);
	}


	/**
	 * Creates a new composite ML-DSA verifier.
	 *
	 * @param publicKey      The public composite ML-DSA key. Must not be
	 *                       {@code null}.
	 * @param defCritHeaders The names of the critical header parameters
	 *                       that are deferred to the application for
	 *                       processing, empty set or {@code null} if none.
	 */
	public CompositeMLDSAVerifier(final CompositeMLDSAKey publicKey, final Set<String> defCritHeaders) {

		this.publicKey = publicKey.toPublicJWK();
		critPolicy.setDeferredCriticalHeaderParams(defCritHeaders);
	}


	private static CompositeMLDSAKey toCompositeMLDSAKey(final PublicKey publicKey)
		throws JOSEException {

		try {
			return new CompositeMLDSAKey.Builder(publicKey).build();
		} catch (IllegalArgumentException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}


	public CompositeMLDSAKey getPublicKey() {

		return publicKey;
	}


	@Override
	public Set<String> getProcessedCriticalHeaderParams() {

		return critPolicy.getProcessedCriticalHeaderParams();
	}


	@Override
	public Set<String> getDeferredCriticalHeaderParams() {

		return critPolicy.getDeferredCriticalHeaderParams();
	}


	@Override
	public boolean verify(final JWSHeader header, final byte[] signingInput, final Base64URL signature)
		throws JOSEException {

		return verify(header, new ByteArrayJWSInput(signingInput), signature);
	}


	@Override
	public boolean verify(final JWSHeader header, final JWSInput jwsInput, final Base64URL signature)
		throws JOSEException {

		final JWSAlgorithm alg = header.getAlgorithm();

		if (! supportedJWSAlgorithms().contains(alg)) {
			throw new JOSEException(
				AlgorithmSupportMessage.unsupportedJWSAlgorithm(alg, supportedJWSAlgorithms()));
		}

		if (! critPolicy.headerPasses(header)) {
			return false;
		}

		final byte[] signatureBytes = signature.decode();

		if (! CompositeMLDSA.isWellFormedSignature(signatureBytes)) {
			return false;
		}

		try {
			final Signature verifier = CompositeMLDSA.getSignerAndVerifier(alg, getJCAContext().getProvider());
			verifier.initVerify(publicKey.toPublicKey(verifier.getProvider()));
			jwsInput.apply(verifier);
			return verifier.verify(signatureBytes);
		} catch (InvalidKeyException e) {
			throw new JOSEException("Invalid composite ML-DSA public key: " + e.getMessage(), e);
		} catch (SignatureException e) {
			return false;
		} catch (RuntimeException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
}
