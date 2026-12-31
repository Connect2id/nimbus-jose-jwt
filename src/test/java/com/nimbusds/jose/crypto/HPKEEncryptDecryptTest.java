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


import com.nimbusds.jose.CompressionAlgorithm;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.HPKETestVector;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWEObjectJSON;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.opts.MaxDecompressedPlainTextLength;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.XWingKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.gen.XWingKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import junit.framework.TestCase;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertThrows;


/**
 * Tests HPKE JWE encryption and decryption.
 *
 * @version 2026-12-30
 */
public class HPKEEncryptDecryptTest extends TestCase {


	private static final String PLAIN_TEXT = "Hello PQC!";


	private static XWingKey key()
		throws Exception {

		return XWingKey.parse(HPKETestVector.JWK);
	}


	public void testDecryptDraftVectors()
		throws Exception {

		JWEObject compact = JWEObject.parse(HPKETestVector.COMPACT_JWE);
		compact.decrypt(new HPKEDecrypter(key()));

		JWEObjectJSON flattened = JWEObjectJSON.parse(HPKETestVector.FLATTENED_JWE);
		flattened.decrypt(new HPKEDecrypter(key()));

		assertTrue(compact.getPayload().toString(), compact.getPayload().toString().startsWith("You can trust us to stick with you through thick and thin"));
		assertEquals(compact.getPayload().toString(), flattened.getPayload().toString());
	}


	public void testCompactRoundTrip_allEncryptionMethods()
		throws Exception {

		for (EncryptionMethod enc: HPKEEncrypter.SUPPORTED_ENCRYPTION_METHODS) {

			JWEObject jwe = new JWEObject(new JWEHeader(JWEAlgorithm.HPKE_9_KE, enc), new Payload(PLAIN_TEXT));
			jwe.encrypt(new HPKEEncrypter(key().toPublicJWK()));

			JWEObject parsed = JWEObject.parse(jwe.serialize());
			parsed.decrypt(new HPKEDecrypter(key()));
			assertEquals(PLAIN_TEXT, parsed.getPayload().toString());
		}
	}


	public void testJSONRoundTrip_singleRecipient()
		throws Exception {

		JWEHeader header = new JWEHeader(JWEAlgorithm.HPKE_9_KE, EncryptionMethod.A256GCM);
		JWEObjectJSON jwe = new JWEObjectJSON(header, new Payload(PLAIN_TEXT), null, new byte[]{'Y', 'W', 'F', 'k'});
		jwe.encrypt(new MultiEncrypter(new JWKSet(key().toPublicJWK())));

		for (String json: Arrays.asList(jwe.serializeFlattened(), jwe.serializeGeneral())) {
			JWEObjectJSON parsed = JWEObjectJSON.parse(json);
			parsed.decrypt(new MultiDecrypter(key()));
			assertEquals(PLAIN_TEXT, parsed.getPayload().toString());
		}
	}


	public void testJSONRoundTrip_multipleRecipients()
		throws Exception {

		XWingKey other = new XWingKeyGenerator().keyID("other").generate();
		OctetSequenceKey aesKey = new OctetSequenceKeyGenerator(256).keyID("aes").algorithm(JWEAlgorithm.A256KW).generate();

		JWEHeader header = new JWEHeader.Builder(EncryptionMethod.A256GCM).build();
		JWEObjectJSON jwe = new JWEObjectJSON(header, new Payload(PLAIN_TEXT));
		jwe.encrypt(new MultiEncrypter(new JWKSet(Arrays.asList(key().toPublicJWK(), other.toPublicJWK(), aesKey))));
		String json = jwe.serializeGeneral();

		for (JWK recipient: Arrays.asList(key(), other, aesKey)) {
			JWEObjectJSON parsed = JWEObjectJSON.parse(json);
			assertEquals(3, parsed.getRecipients().size());
			parsed.decrypt(new MultiDecrypter(recipient));
			assertEquals(PLAIN_TEXT, parsed.getPayload().toString());
		}
	}


	public void testRejectQuantumVulnerableCoRecipients()
		throws Exception {

		for (JWK vulnerable: Arrays.asList(
			new RSAKeyGenerator(2048).algorithm(JWEAlgorithm.RSA_OAEP_256).generate(),
			new ECKeyGenerator(Curve.P_256).algorithm(JWEAlgorithm.ECDH_ES_A256KW).generate(),
			new OctetKeyPairGenerator(Curve.X25519).algorithm(JWEAlgorithm.ECDH_ES_A256KW).generate())) {

			JWKSet keys = new JWKSet(Arrays.asList(vulnerable, key()));
			assertThrows(IllegalArgumentException.class, () -> new MultiEncrypter(keys));
		}
	}


	public void testDecryptWithOtherKey()
		throws Exception {

		JWEObject jwe = JWEObject.parse(HPKETestVector.COMPACT_JWE);
		JWEDecrypter decrypter = new HPKEDecrypter(new XWingKeyGenerator().generate());

		assertThrows(JOSEException.class, () -> jwe.decrypt(decrypter));
	}


	public void testRejectInvalidHeaders()
		throws Exception {

		JWEHeader valid = JWEObject.parse(HPKETestVector.COMPACT_JWE).getHeader();

		assertRejected(new JWEHeader(JWEAlgorithm.HPKE_9_KE, EncryptionMethod.A256GCM), "Missing or invalid JWE \"ek\" header parameter");
		assertRejected(withCustomParam(valid, "ek", 1), "Missing or invalid JWE \"ek\" header parameter");
		assertRejected(withCustomParam(valid, "ek", "AAAA"), "The HPKE encapsulated secret must be 1120 bytes long");
		assertRejected(withCustomParam(valid, "psk_id", "abc"), "The HPKE pre-shared key (PSK) mode is not supported");
		assertRejected(new JWEHeader.Builder(withCustomParam(valid, "exp", 1)).criticalParams(Collections.singleton("exp")).build(), "Unsupported critical header parameter(s)");
	}


	private static JWEHeader withCustomParam(final JWEHeader header, final String name, final Object value) {

		Map<String, Object> customParams = new HashMap<>(header.getCustomParams());
		customParams.put(name, value);
		return new JWEHeader.Builder(header).customParams(customParams).build();
	}


	private static void assertRejected(final JWEHeader header, final String message)
		throws Exception {

		JWEObject jwe = JWEObject.parse(HPKETestVector.COMPACT_JWE);
		HPKEDecrypter decrypter = new HPKEDecrypter(key());
		Base64URL encryptedKey = jwe.getEncryptedKey();
		Base64URL iv = jwe.getIV();
		Base64URL cipherText = jwe.getCipherText();
		Base64URL authTag = jwe.getAuthTag();
		byte[] aad = new byte[0];

		JOSEException e = assertThrows(JOSEException.class, () -> decrypter.decrypt(header, encryptedKey, iv, cipherText, authTag, aad));
		assertEquals(message, e.getMessage());
	}


	public void testEncrypterRejectsPSKMode()
		throws Exception {

		JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.HPKE_9_KE, EncryptionMethod.A256GCM).customParam("psk_id", "abc").build();
		JWEObject jwe = new JWEObject(header, new Payload(PLAIN_TEXT));
		HPKEEncrypter encrypter = new HPKEEncrypter(key());

		assertThrows(JOSEException.class, () -> jwe.encrypt(encrypter));
	}


	public void testMaxDecompressedPlainTextLength()
		throws Exception {

		JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.HPKE_9_KE, EncryptionMethod.A256GCM).compressionAlgorithm(CompressionAlgorithm.DEF).build();
		JWEObject jwe = new JWEObject(header, new Payload(new byte[1000]));
		jwe.encrypt(new HPKEEncrypter(key()));

		JWEObject parsed = JWEObject.parse(jwe.serialize());
		JWEDecrypter decrypter = new HPKEDecrypter(key().toPrivateKey(), null, Collections.singleton(new MaxDecompressedPlainTextLength(999)));

		assertThrows(JOSEException.class, () -> parsed.decrypt(decrypter));
	}


	public void testDecrypterRequiresPrivateKey()
		throws Exception {

		XWingKey publicKey = key().toPublicJWK();

		assertThrows(JOSEException.class, () -> new HPKEDecrypter(publicKey));
	}
}
