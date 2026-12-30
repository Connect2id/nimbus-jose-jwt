/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2026, Connect2id Ltd.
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

package com.nimbusds.jose.crypto.factories;


import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.crypto.MLDSAVerifier;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jca.JCAAware;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.jwk.MLDSAKey;
import com.nimbusds.jose.proc.JWSVerifierFactory;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import junit.framework.TestCase;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.SecureRandom;


/**
 * Tests the default JWS verifier factory.
 */
public class DefaultJWSVerifierFactoryTest extends TestCase {
	

	public void testInterfaces() {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();

		assertTrue(factory instanceof JWSVerifierFactory);
		assertTrue(factory instanceof JCAAware);
		assertTrue(factory instanceof JWSProvider);
	}


	public void testAlgSupport() {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();

		assertTrue(factory.supportedJWSAlgorithms().containsAll(JWSAlgorithm.Family.HMAC_SHA));
		assertTrue(factory.supportedJWSAlgorithms().containsAll(JWSAlgorithm.Family.RSA));
		assertTrue(factory.supportedJWSAlgorithms().containsAll(JWSAlgorithm.Family.EC));
                assertTrue(factory.supportedJWSAlgorithms().containsAll(JWSAlgorithm.Family.ED));
		assertTrue(factory.supportedJWSAlgorithms().containsAll(MLDSAVerifier.SUPPORTED_ALGORITHMS));
		assertTrue(factory.supportedJWSAlgorithms().containsAll(JWSAlgorithm.Family.COMPOSITE_ML_DSA));
		assertEquals(JWSAlgorithm.Family.HMAC_SHA.size()
			+ JWSAlgorithm.Family.RSA.size()
			+ JWSAlgorithm.Family.EC.size()
                        + JWSAlgorithm.Family.ED.size()
			+ MLDSAVerifier.SUPPORTED_ALGORITHMS.size()
			+ JWSAlgorithm.Family.COMPOSITE_ML_DSA.size(),
                        factory.supportedJWSAlgorithms().size());
	}


	public void testDefaultJCAContext() {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();

		assertNotNull(factory.getJCAContext().getSecureRandom());
		assertNull(factory.getJCAContext().getProvider());
	}


	// https://bitbucket.org/connect2id/nimbus-jose-jwt/issues/385/avoid-creating-new-securerandom-to-reduce
	public void testSecureRandomNotSet()
		throws Exception {
		
		JCAContext defaultJCAContext = new JCAContext();
		String defaultSecureRandomAlg = defaultJCAContext.getSecureRandom().getAlgorithm();
		
		SecureRandom secureRandom = new SecureRandom() {
			@Override
			public String getAlgorithm() {
				return "test";
			}
		};

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();
		factory.getJCAContext().setSecureRandom(secureRandom);

		KeyGenerator keyGen = KeyGenerator.getInstance("HMACSHA256");
		SecretKey key = keyGen.generateKey();
		assertEquals(256, ByteUtils.bitLength(key.getEncoded()));

		JWSVerifier verifier = factory.createJWSVerifier(new JWSHeader(JWSAlgorithm.HS256), key);

		assertEquals(defaultSecureRandomAlg, verifier.getJCAContext().getSecureRandom().getAlgorithm());
	}


	public void testSetProvider()
		throws Exception {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();
		factory.getJCAContext().setProvider(BouncyCastleProviderSingleton.getInstance());

		KeyGenerator keyGen = KeyGenerator.getInstance("HMACSHA256");
		SecretKey key = keyGen.generateKey();
		assertEquals(256, ByteUtils.bitLength(key.getEncoded()));

		JWSVerifier verifier = factory.createJWSVerifier(new JWSHeader(JWSAlgorithm.HS256), key);

		assertEquals("BC", verifier.getJCAContext().getProvider().getName());
	}


	public void testCreateMLDSAVerifier()
		throws Exception {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();
		factory.getJCAContext().setProvider(MLDSATestSupport.provider());

		java.security.KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey signerKey = MLDSATestSupport.privateJWK(keyPair);
		MLDSASigner signer = new MLDSASigner(signerKey);
		signer.getJCAContext().setProvider(MLDSATestSupport.provider());

		JWSObject jwsObject = new JWSObject(new JWSHeader(JWSAlgorithm.ML_DSA_65), new Payload("hello"));
		jwsObject.sign(signer);

		JWSVerifier verifier = factory.createJWSVerifier(new JWSHeader(JWSAlgorithm.ML_DSA_65), keyPair.getPublic());
		assertTrue(verifier instanceof MLDSAVerifier);
		assertEquals("BC", verifier.getJCAContext().getProvider().getName());
		assertTrue(jwsObject.verify(verifier));
	}


	public void testRejectsMismatchedMLDSAVerifierAlgorithm()
		throws Exception {

		DefaultJWSVerifierFactory factory = new DefaultJWSVerifierFactory();
		java.security.PublicKey key = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic();
		JWSHeader header = new JWSHeader(JWSAlgorithm.ML_DSA_44);
		JWSVerifier verifier = factory.createJWSVerifier(header, key);
		try {
			verifier.verify(header, new byte[0], Base64URL.encode(new byte[0]));
			fail("Expected the verifier to reject a mismatched ML-DSA algorithm");
		} catch (JOSEException e) {
			assertEquals("Unsupported JWS algorithm ML-DSA-44, must be ML-DSA-65", e.getMessage());
		}
	}
}
