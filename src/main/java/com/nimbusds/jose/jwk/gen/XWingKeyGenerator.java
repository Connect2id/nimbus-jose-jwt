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
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.XWingKey;
import com.nimbusds.jose.jwk.XWingPrivateKey;
import com.nimbusds.jose.jwk.XWingPublicKey;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

import java.security.SecureRandom;


/**
 * X-Wing (MLKEM768-X25519) JSON Web Key (JWK) generator.
 *
 * <p>Supported algorithms:
 *
 * <ul>
 *     <li>{@link JWEAlgorithm#HPKE_9_KE}
 * </ul>
 *
 * <p>Experimental: The underlying specification is still an Internet-Draft.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime. Key stores and
 * other JCA providers are not supported.
 *
 * @version 2026-12-30
 */
public class XWingKeyGenerator extends JWKGenerator<XWingKey> {


	@Override
	public XWingKeyGenerator algorithm(final Algorithm alg) {

		if (alg != null && ! JWEAlgorithm.HPKE_9_KE.equals(alg)) {
			throw new IllegalArgumentException("The JWE algorithm must be " + JWEAlgorithm.HPKE_9_KE);
		}

		super.algorithm(alg);
		return this;
	}


	@Override
	public XWingKey generate()
		throws JOSEException {

		if (keyStore != null || provider != null) {
			throw new JOSEException("Key stores and JCA providers are not supported for X-Wing keys");
		}

		final XWingKeyPairGenerator generator = new XWingKeyPairGenerator();
		generator.init(new XWingKeyGenerationParameters(secureRandom != null ? secureRandom : new SecureRandom()));
		final AsymmetricCipherKeyPair keyPair = generator.generateKeyPair();

		XWingKey key = new XWingKey.Builder(new XWingPublicKey(((XWingPublicKeyParameters) keyPair.getPublic()).getEncoded()))
			.privateKey(new XWingPrivateKey(((XWingPrivateKeyParameters) keyPair.getPrivate()).getSeed()))
			.keyUse(use)
			.keyOperations(ops)
			.keyID(kid)
			.expirationTime(exp)
			.notBeforeTime(nbf)
			.issueTime(iat)
			.build();

		if (tprKid) {
			key = new XWingKey.Builder(key)
				.keyID(key.computeThumbprint().toString())
				.build();
		}

		return key;
	}
}
