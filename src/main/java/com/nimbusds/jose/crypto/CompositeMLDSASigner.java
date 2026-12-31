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
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSInput;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.impl.AlgorithmSupportMessage;
import com.nimbusds.jose.crypto.impl.CompositeMLDSA;
import com.nimbusds.jose.crypto.impl.CompositeMLDSAProvider;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import java.security.InvalidKeyException;
import java.security.Signature;
import java.security.SignatureException;


/**
 * Composite ML-DSA signer of {@link com.nimbusds.jose.JWSObject JWS objects}.
 * Expects a private {@link CompositeMLDSAKey}.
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
public class CompositeMLDSASigner extends CompositeMLDSAProvider implements JWSSigner {


	private final CompositeMLDSAKey privateKey;


	/**
	 * Creates a new composite ML-DSA signer.
	 *
	 * @param privateKey The private composite ML-DSA key. Must not be
	 *                   {@code null}.
	 *
	 * @throws JOSEException If the key doesn't contain a private part.
	 */
	public CompositeMLDSASigner(final CompositeMLDSAKey privateKey)
		throws JOSEException {

		if (! privateKey.isPrivate()) {
			throw new JOSEException("The CompositeMLDSAKey doesn't contain a private part");
		}

		this.privateKey = privateKey;
	}


	public CompositeMLDSAKey getPrivateKey() {

		return privateKey;
	}


	@Override
	public Base64URL sign(final JWSHeader header, final byte[] signingInput)
		throws JOSEException {

		return sign(header, new ByteArrayJWSInput(signingInput));
	}


	@Override
	public Base64URL sign(final JWSHeader header, final JWSInput jwsInput)
		throws JOSEException {

		final JWSAlgorithm alg = header.getAlgorithm();

		if (! supportedJWSAlgorithms().contains(alg)) {
			throw new JOSEException(
				AlgorithmSupportMessage.unsupportedJWSAlgorithm(alg, supportedJWSAlgorithms()));
		}

		try {
			final Signature signer = CompositeMLDSA.getSignerAndVerifier(alg, getJCAContext().getProvider());
			signer.initSign(privateKey.toPrivateKey(signer.getProvider()), getJCAContext().getSecureRandom());
			jwsInput.apply(signer);
			return Base64URL.encode(signer.sign());
		} catch (InvalidKeyException e) {
			throw new JOSEException("Invalid composite ML-DSA private key: " + e.getMessage(), e);
		} catch (SignatureException e) {
			throw new JOSEException("Composite ML-DSA signature exception: " + e.getMessage(), e);
		} catch (RuntimeException e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
}
