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

package com.nimbusds.jose.crypto;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.impl.AlgorithmSupportMessage;
import com.nimbusds.jose.crypto.impl.BaseJWSProvider;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;


/**
 * Edwards-curve Digital Signature Algorithm (EdDSA) signer of
 * {@link com.nimbusds.jose.JWSObject JWS objects}. Expects a private
 * Ed25519 or Ed448 key as a {@link PrivateKey} or an {@link OctetKeyPair}.
 *
 * <p>See <a href="https://www.rfc-editor.org/rfc/rfc8037.html">RFC 8037</a>
 * and <a href="https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2">RFC
 * 9864, section 2.2</a> for more information.
 *
 * <p>This class is thread-safe.
 *
 * <p>Supports the following algorithms:
 *
 * <ul>
 *     <li>{@link JWSAlgorithm#Ed25519}
 *     <li>{@link JWSAlgorithm#Ed448}
 *     <li>{@link JWSAlgorithm#EdDSA} (legacy, with the curve determined
 *         by the private key)
 * </ul>
 *
 * <p>Signing uses a JCA {@link Signature} engine from the provider
 * specified in the JCA context, or default JCA provider lookup if none
 * is specified.
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-12-02
 */
@ThreadSafe
public final class EdDSASigner extends BaseJWSProvider implements JWSSigner {


	private final PrivateKey privateKey;


	/**
	 * Creates an EdDSA signer.
	 *
	 * @param privateKey The Ed25519 or Ed448 private key. Must not be
	 *                   {@code null}. The JCA provider validates the key
	 *                   when signing.
	 */
	public EdDSASigner(final PrivateKey privateKey) {

		super(JWSAlgorithm.Family.ED);
		this.privateKey = Objects.requireNonNull(privateKey);
	}


	/**
	 * Creates an EdDSA signer from a private JWK. A stored JCA key
	 * reference is used directly. A private {@code d} value is imported
	 * using default JCA provider lookup.
	 *
	 * @param jwk The private Ed25519 or Ed448 JWK. Must not be {@code null}.
	 *
	 * @throws JOSEException If the curve is unsupported, the JWK is
	 *                       public-only or the key import fails.
	 */
	public EdDSASigner(final OctetKeyPair jwk)
		throws JOSEException {

		this(toSigningKey(jwk));
	}


	private static PrivateKey toSigningKey(final OctetKeyPair jwk)
		throws JOSEException {

		Curve curve = jwk.getCurve();
		if (! Curve.Ed25519.equals(curve) && ! Curve.Ed448.equals(curve)) {
			throw new JOSEException("Unsupported EdDSA curve: " + curve);
		}
		if (! jwk.isPrivate()) {
			throw new JOSEException("The OKP JWK doesn't contain a private part");
		}
		return jwk.toPrivateKey();
	}


	@Override
	public Base64URL sign(final JWSHeader header, final byte[] signingInput)
		throws JOSEException {

		JWSAlgorithm algorithm = header.getAlgorithm();
		if (! supportedJWSAlgorithms().contains(algorithm)) {
			throw new JOSEException(AlgorithmSupportMessage.unsupportedJWSAlgorithm(algorithm, supportedJWSAlgorithms()));
		}

		Provider provider = getJCAContext().getProvider();
		try {
			// The named Ed25519 and Ed448 engines enforce the curve.
			Signature signer = provider == null ?
				Signature.getInstance(algorithm.getName()) :
				Signature.getInstance(algorithm.getName(), provider);
			signer.initSign(privateKey);
			signer.update(signingInput);
			return Base64URL.encode(signer.sign());
		} catch (NoSuchAlgorithmException e) {
			throw new JOSEException("Unsupported EdDSA algorithm: " + e.getMessage(), e);
		} catch (InvalidKeyException e) {
			throw new JOSEException("Invalid private EdDSA key: " + e.getMessage(), e);
		} catch (SignatureException e) {
			throw new JOSEException("EdDSA signature exception: " + e.getMessage(), e);
		}
	}
}
