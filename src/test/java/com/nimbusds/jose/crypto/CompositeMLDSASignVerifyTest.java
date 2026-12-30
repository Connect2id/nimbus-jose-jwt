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


import com.nimbusds.jose.CompositeMLDSATestVector;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.impl.CompositeMLDSA;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import com.nimbusds.jose.jwk.gen.CompositeMLDSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertThrows;


/**
 * Tests composite ML-DSA signing and verification.
 *
 * @version 2026-12-30
 */
public class CompositeMLDSASignVerifyTest extends TestCase {


	private static final int MLDSA_SIGNATURE_LENGTH = 4627;


	public void testVerifyDraftVector()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		JWSObject jws = JWSObject.parse(CompositeMLDSATestVector.JWS);

		assertEquals(JWSAlgorithm.ML_DSA_87_ES384, jws.getHeader().getAlgorithm());
		assertEquals("It's a dangerous business, Frodo, going out your door.", jws.getPayload().toString());
		assertTrue(jws.verify(new CompositeMLDSAVerifier(key.toPublicJWK())));
		assertTrue(jws.verify(new CompositeMLDSAVerifier(key.toPublicKey())));
	}


	public void testSignAndVerify()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		JWSObject jws = new JWSObject(new JWSHeader(JWSAlgorithm.ML_DSA_87_ES384), new Payload("Hello PQC!"));
		jws.sign(new CompositeMLDSASigner(key));

		JWSObject parsed = JWSObject.parse(jws.serialize());
		assertTrue(parsed.verify(new CompositeMLDSAVerifier(key)));

		CompositeMLDSAKey otherKey = new CompositeMLDSAKeyGenerator(JWSAlgorithm.ML_DSA_87_ES384).generate();
		assertFalse(parsed.verify(new CompositeMLDSAVerifier(otherKey)));
	}


	public void testRejectIfOnlyOneComponentIsValid()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		JWSVerifier verifier = new CompositeMLDSAVerifier(key);
		CompositeMLDSASigner signer = new CompositeMLDSASigner(key);
		JWSHeader header = new JWSHeader(JWSAlgorithm.ML_DSA_87_ES384);
		byte[] input = {1, 2, 3};
		byte[] signature = signer.sign(header, input).decode();
		byte[] otherSignature = signer.sign(header, new byte[]{4, 5, 6}).decode();
		assertTrue(verifier.verify(header, input, Base64URL.encode(signature)));

		// Each half is well formed, but one of them signs the other input
		assertFalse(verifier.verify(header, input, combine(signature, otherSignature)));
		assertFalse(verifier.verify(header, input, combine(otherSignature, signature)));
	}


	private static Base64URL combine(final byte[] mldsaSource, final byte[] ecdsaSource) {

		return Base64URL.encode(ByteUtils.concat(
			Arrays.copyOf(mldsaSource, MLDSA_SIGNATURE_LENGTH),
			Arrays.copyOfRange(ecdsaSource, MLDSA_SIGNATURE_LENGTH, ecdsaSource.length)));
	}


	public void testSignatureFormat() {

		assertTrue(isWellFormed(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01));

		assertFalse("missing ECDSA signature", isWellFormed());
		assertFalse("truncated", isWellFormed(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01));
		assertFalse("trailing byte", isWellFormed(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00));
		assertFalse("long-form length", isWellFormed(0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01));
		assertFalse("indefinite length", isWellFormed(0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00));
		assertFalse("padded integer", isWellFormed(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01));
		assertFalse("zero", isWellFormed(0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01));
		assertFalse("negative", isWellFormed(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xFF));
		assertFalse("three integers", isWellFormed(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01));
		assertFalse("raw r || s", isWellFormed(new int[96]));
	}


	private static boolean isWellFormed(final int... ecdsaSignature) {

		byte[] signature = new byte[MLDSA_SIGNATURE_LENGTH + ecdsaSignature.length];
		for (int i = 0; i < ecdsaSignature.length; i++) {
			signature[MLDSA_SIGNATURE_LENGTH + i] = (byte) ecdsaSignature[i];
		}
		return CompositeMLDSA.isWellFormedSignature(signature);
	}


	public void testVerifyMalformedSignature()
		throws Exception {

		JWSVerifier verifier = new CompositeMLDSAVerifier(CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK));

		assertFalse(verifier.verify(new JWSHeader(JWSAlgorithm.ML_DSA_87_ES384), new byte[]{1}, new Base64URL("")));
	}


	public void testCriticalHeader()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ML_DSA_87_ES384)
			.customParam("exp", 1)
			.criticalParams(Collections.singleton("exp"))
			.build();
		JWSObject jws = new JWSObject(header, new Payload("Hello PQC!"));
		jws.sign(new CompositeMLDSASigner(key));

		assertFalse(jws.verify(new CompositeMLDSAVerifier(key)));
		assertTrue(jws.verify(new CompositeMLDSAVerifier(key, Collections.singleton("exp"))));
	}


	public void testRejectUnsupportedAlgorithm()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		CompositeMLDSASigner signer = new CompositeMLDSASigner(key);
		CompositeMLDSAVerifier verifier = new CompositeMLDSAVerifier(key);
		JWSHeader header = new JWSHeader(JWSAlgorithm.ML_DSA_87);
		byte[] input = {1};
		Base64URL signature = new Base64URL("AA");

		assertThrows(JOSEException.class, () -> signer.sign(header, input));
		assertThrows(JOSEException.class, () -> verifier.verify(header, input, signature));
	}


	public void testSignerRequiresPrivateKey()
		throws Exception {

		CompositeMLDSAKey publicKey = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK).toPublicJWK();

		assertThrows(JOSEException.class, () -> new CompositeMLDSASigner(publicKey));
	}
}
