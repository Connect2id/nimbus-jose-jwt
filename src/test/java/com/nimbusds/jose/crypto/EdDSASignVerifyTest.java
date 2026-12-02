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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import junit.framework.TestCase;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.util.encoders.Hex;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.assertThrows;


public class EdDSASignVerifyTest extends TestCase {


	// RFC 8032, Section 7.1, TEST 1.
	public void testEd25519RFC8032Vector() throws Exception {

		assertSignatureVector(Curve.Ed25519, JWSAlgorithm.Ed25519, JWSAlgorithm.Ed448,
			"9d61b19deffd5a60ba844af492ec2cc4" +
				"4449c5697b326919703bac031cae7f60",
			"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
				"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
	}


	// RFC 8032, Section 7.4, Blank.
	public void testEd448RFC8032Vector() throws Exception {

		assertSignatureVector(Curve.Ed448, JWSAlgorithm.Ed448, JWSAlgorithm.Ed25519,
			"6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3" +
				"528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
			"5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778" +
				"edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
			"533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f" +
				"2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a" +
				"9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db" +
				"b61149f05a7363268c71d95808ff2e652600");
	}


	private static void assertSignatureVector(final Curve curve, final JWSAlgorithm algorithm,
	                                          final JWSAlgorithm wrongCurveAlgorithm, final String d,
	                                          final String x, final String signature)
		throws Exception {

		Provider provider = BouncyCastleProviderSingleton.getInstance();
		boolean added = Security.addProvider(provider) != -1;
		try {
			OctetKeyPair jwk = new OctetKeyPair.Builder(curve, Base64URL.encode(Hex.decode(x)))
				.d(Base64URL.encode(Hex.decode(d)))
				.build();
			EdDSASigner signer = new EdDSASigner(jwk.toPrivateKey(provider));
			signer.getJCAContext().setProvider(provider);
			EdDSAVerifier verifier = new EdDSAVerifier(jwk.toPublicKey());

			byte[] message = new byte[0];
			Base64URL expected = Base64URL.encode(Hex.decode(signature));
			byte[] corruptedBytes = expected.decode();
			// Flip the low bit of S, leaving the encoded point R intact.
			corruptedBytes[corruptedBytes.length / 2] ^= 1;
			Base64URL corrupted = Base64URL.encode(corruptedBytes);
			for (JWSAlgorithm accepted : new JWSAlgorithm[]{algorithm, JWSAlgorithm.EdDSA}) {
				JWSHeader header = new JWSHeader(accepted);
				assertEquals(expected, signer.sign(header, message));
				assertTrue(verifier.verify(header, message, expected));
				assertFalse(verifier.verify(header, message, corrupted));
				assertFalse(verifier.verify(header, new byte[]{1}, expected));
				assertFalse(verifier.verify(header, message, Base64URL.encode(new byte[]{1})));
			}

			JWSHeader wrongCurve = new JWSHeader(wrongCurveAlgorithm);
			JOSEException wrongKey = assertThrows(JOSEException.class, () -> signer.sign(wrongCurve, message));
			assertTrue(wrongKey.getMessage().startsWith("Invalid private EdDSA key: "));
			assertFalse(verifier.verify(wrongCurve, message, expected));

			JWSHeader unsupported = new JWSHeader(JWSAlgorithm.HS256);
			String unsupportedMessage = "Unsupported JWS algorithm HS256, must be EdDSA, Ed25519 or Ed448";
			assertEquals(unsupportedMessage, assertThrows(JOSEException.class, () -> signer.sign(unsupported, message)).getMessage());
			assertEquals(unsupportedMessage, assertThrows(JOSEException.class, () -> verifier.verify(unsupported, message, expected)).getMessage());
		} finally {
			if (added) {
				Security.removeProvider(provider.getName());
			}
		}
	}


	public void testConfiguredProviderWithoutEdDSASupport() throws Exception {

		Provider provider = new Provider("Empty", 1.0, "Test provider with no signature engines") {
			private static final long serialVersionUID = 1L;
		};
		KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519", BouncyCastleProviderSingleton.getInstance())
			.generateKeyPair();
		EdDSASigner signer = new EdDSASigner(keyPair.getPrivate());
		signer.getJCAContext().setProvider(provider);
		EdDSAVerifier verifier = new EdDSAVerifier(keyPair.getPublic());
		verifier.getJCAContext().setProvider(provider);

		JWSHeader header = new JWSHeader(JWSAlgorithm.Ed25519);
		byte[] message = new byte[0];
		JOSEException signError = assertThrows(JOSEException.class, () -> signer.sign(header, message));
		assertTrue(signError.getCause() instanceof NoSuchAlgorithmException);
		assertTrue(signError.getMessage().startsWith("Unsupported EdDSA algorithm: "));
		JOSEException verifyError = assertThrows(JOSEException.class,
			() -> verifier.verify(header, message, Base64URL.encode(new byte[64])));
		assertTrue(verifyError.getCause() instanceof NoSuchAlgorithmException);
		assertEquals(signError.getMessage(), verifyError.getMessage());
	}


	public void testJWKConstructors() throws Exception {

		Provider provider = BouncyCastleProviderSingleton.getInstance();
		boolean added = Security.addProvider(provider) != -1;
		try {
			Ed25519PrivateKeyParameters ed25519 = new Ed25519PrivateKeyParameters(new byte[32]);
			assertJWKConstructors(Curve.Ed25519, JWSAlgorithm.Ed25519,
				ed25519.generatePublicKey().getEncoded(), ed25519.getEncoded(), provider);

			Ed448PrivateKeyParameters ed448 = new Ed448PrivateKeyParameters(new byte[57]);
			assertJWKConstructors(Curve.Ed448, JWSAlgorithm.Ed448,
				ed448.generatePublicKey().getEncoded(), ed448.getEncoded(), provider);
		} finally {
			if (added) {
				Security.removeProvider(provider.getName());
			}
		}
	}


	private static void assertJWKConstructors(final Curve curve, final JWSAlgorithm algorithm,
		                                   final byte[] x, final byte[] d, final Provider provider)
		throws Exception {

		OctetKeyPair jwk = new OctetKeyPair.Builder(curve, Base64URL.encode(x)).d(Base64URL.encode(d)).build();
		OctetKeyPair publicJWK = jwk.toPublicJWK();
		JWSObject jws = new JWSObject(new JWSHeader(algorithm), new Payload("hello"));
		jws.sign(new EdDSASigner(jwk));
		assertTrue(jws.verify(new EdDSAVerifier(publicJWK)));

		OctetKeyPair keyReference = new OctetKeyPair.Builder(jwk).privateKey(jwk.toPrivateKey(provider)).build();
		EdDSASigner signer = new EdDSASigner(keyReference);
		signer.getJCAContext().setProvider(provider);

		Set<String> deferred = Collections.singleton("example");
		JWSHeader header = new JWSHeader.Builder(algorithm).customParam("example", true).criticalParams(deferred).build();
		JWSObject criticalJWS = new JWSObject(header, new Payload("hello"));
		criticalJWS.sign(signer);
		String compact = criticalJWS.serialize();

		assertFalse(JWSObject.parse(compact).verify(new EdDSAVerifier(publicJWK)));
		EdDSAVerifier verifier = new EdDSAVerifier(publicJWK, deferred);
		assertEquals(deferred, verifier.getDeferredCriticalHeaderParams());
		assertTrue(JWSObject.parse(compact).verify(verifier));
		assertTrue(JWSObject.parse(compact).verify(new EdDSAVerifier(publicJWK.toPublicKey(), deferred)));

		JOSEException missingPrivate = assertThrows(JOSEException.class, () -> new EdDSASigner(publicJWK));
		assertEquals("The OKP JWK doesn't contain a private part", missingPrivate.getMessage());
		assertThrows(JOSEException.class, () -> new EdDSAVerifier(jwk));
	}


	public void testRejectsXDHJWKs() {

		Base64URL keyBytes = Base64URL.encode(new byte[32]);
		OctetKeyPair jwk = new OctetKeyPair.Builder(Curve.X25519, keyBytes).d(keyBytes).build();
		assertThrows(JOSEException.class, () -> new EdDSASigner(jwk));
		assertThrows(JOSEException.class, () -> new EdDSAVerifier(jwk.toPublicJWK()));
	}
}
