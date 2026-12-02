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


import com.nimbusds.jose.CriticalHeaderParamsAware;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.impl.BaseJWSProvider;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;
import java.util.Set;


/**
 * Verifies Ed25519, Ed448 and legacy EdDSA JWS signatures using a JCA
 * {@link Signature} engine. For legacy EdDSA, the public key determines
 * the curve.
 *
 * <p>Uses the provider specified in the JCA context, or the default JCA
 * provider lookup if none is specified.
 */
@ThreadSafe
public final class EdDSAVerifier extends BaseJWSProvider implements JWSVerifier, CriticalHeaderParamsAware {


	private final PublicKey publicKey;


	private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();


	/**
	 * Creates an EdDSA verifier.
	 *
	 * @param publicKey The Ed25519 or Ed448 public key. Must not be
	 *                  {@code null}.
	 */
	public EdDSAVerifier(final PublicKey publicKey) {

		this(publicKey, null);
	}


	/**
	 * Creates an EdDSA verifier with deferred critical header parameters.
	 *
	 * @param publicKey      The Ed25519 or Ed448 public key. Must not be
	 *                       {@code null}.
	 * @param defCritHeaders The critical header parameters deferred to the
	 *                       application, empty or {@code null} if none.
	 */
	public EdDSAVerifier(final PublicKey publicKey, final Set<String> defCritHeaders) {

		super(JWSAlgorithm.Family.ED);
		this.publicKey = Objects.requireNonNull(publicKey);
		critPolicy.setDeferredCriticalHeaderParams(defCritHeaders);
	}


	/**
	 * Creates an EdDSA verifier from a public JWK using default JCA
	 * provider lookup for the key import.
	 *
	 * @param jwk The public Ed25519 or Ed448 JWK. Must not be
	 *            {@code null}.
	 *
	 * @throws JOSEException If the JWK is private, the curve is
	 *                       unsupported or the key import fails.
	 */
	public EdDSAVerifier(final OctetKeyPair jwk)
		throws JOSEException {

		this(jwk, null);
	}


	/**
	 * Creates an EdDSA verifier from a public JWK using default JCA
	 * provider lookup for the key import.
	 *
	 * @param jwk            The public Ed25519 or Ed448 JWK. Must not be
	 *                       {@code null}.
	 * @param defCritHeaders The critical header parameters deferred to the
	 *                       application, empty or {@code null} if none.
	 *
	 * @throws JOSEException If the JWK is private, the curve is
	 *                       unsupported or the key import fails.
	 */
	public EdDSAVerifier(final OctetKeyPair jwk, final Set<String> defCritHeaders)
		throws JOSEException {

		this(toVerificationKey(jwk), defCritHeaders);
	}


	private static PublicKey toVerificationKey(final OctetKeyPair jwk)
		throws JOSEException {

		Curve curve = jwk.getCurve();
		if (! Curve.Ed25519.equals(curve) && ! Curve.Ed448.equals(curve)) {
			throw new JOSEException("Unsupported EdDSA curve: " + curve);
		}
		if (jwk.isPrivate()) {
			throw new JOSEException("Expected a public OctetKeyPair, use OctetKeyPair.toPublicJWK()");
		}
		return jwk.toPublicKey();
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
	public boolean verify(final JWSHeader header, final byte[] signedContent, final Base64URL signature)
		throws JOSEException {

		JWSAlgorithm algorithm = header.getAlgorithm();
		if (! supportedJWSAlgorithms().contains(algorithm)) {
			throw new JOSEException("Unsupported JWS algorithm: " + algorithm);
		}

		if (! critPolicy.headerPasses(header)) {
			return false;
		}

		Provider provider = getJCAContext().getProvider();
		try {
			// The named Ed25519 and Ed448 engines enforce the curve.
			Signature verifier = provider == null ?
				Signature.getInstance(algorithm.getName()) :
				Signature.getInstance(algorithm.getName(), provider);
			verifier.initVerify(publicKey);
			verifier.update(signedContent);
			return verifier.verify(signature.decode());
		} catch (InvalidKeyException | SignatureException e) {
			return false;
		} catch (NoSuchAlgorithmException e) {
			throw new JOSEException("JCA signature algorithm unavailable: " + algorithm, e);
		}
	}
}
