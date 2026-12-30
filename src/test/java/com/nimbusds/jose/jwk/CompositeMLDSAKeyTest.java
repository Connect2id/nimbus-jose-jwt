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

package com.nimbusds.jose.jwk;


import com.nimbusds.jose.CompositeMLDSATestVector;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.gen.CompositeMLDSAKeyGenerator;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import junit.framework.TestCase;

import java.security.PublicKey;
import java.security.SecureRandom;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Date;
import java.util.Map;

import static org.junit.Assert.assertThrows;


/**
 * Tests the composite ML-DSA JWK and its generator.
 *
 * @version 2026-12-30
 */
public class CompositeMLDSAKeyTest extends TestCase {


	public void testParseDraftVector()
		throws Exception {

		CompositeMLDSAKey key = (CompositeMLDSAKey) JWK.parse(CompositeMLDSATestVector.JWK);

		assertEquals(KeyType.AKP, key.getKeyType());
		assertEquals(JWSAlgorithm.ML_DSA_87_ES384, key.getAlgorithm());
		assertEquals(CompositeMLDSATestVector.PUB, key.getPub().toString());
		assertEquals(CompositeMLDSATestVector.PRIV, key.getPriv().toString());
		assertEquals(CompositeMLDSATestVector.KID, key.computeThumbprint().toString());
		assertEquals(2689 * 8, key.size());
		assertTrue(key.isPrivate());
		assertSame(key, key.toAlgorithmKeyPair().toCompositeMLDSAKey());
		assertEquals(key, JWK.parse(key.toJSONString()));
	}


	public void testToPublicJWK()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);
		CompositeMLDSAKey publicKey = key.toPublicJWK();

		assertFalse(publicKey.isPrivate());
		assertNull(publicKey.getPriv());
		assertNull(publicKey.toPrivateKey());
		assertFalse(publicKey.toJSONObject().containsKey("priv"));
		assertFalse(key.equals(publicKey));
		assertEquals(publicKey, JWK.parse(publicKey.toJSONString()));
	}


	public void testJCAConversion()
		throws Exception {

		CompositeMLDSAKey key = CompositeMLDSAKey.parse(CompositeMLDSATestVector.JWK);

		CompositeMLDSAKey converted = new CompositeMLDSAKey.Builder(key.toPublicKey())
			.privateKey(key.toPrivateKey())
			.keyID(key.getKeyID())
			.build();

		assertEquals(key, converted);
	}


	public void testGenerate()
		throws Exception {

		Date iat = new Date(1_000_000L);

		CompositeMLDSAKey key = new CompositeMLDSAKeyGenerator(JWSAlgorithm.ML_DSA_87_ES384)
			.keyUse(KeyUse.SIGNATURE)
			.issueTime(iat)
			.keyIDFromThumbprint(true)
			.secureRandom(new SecureRandom())
			.generate();

		assertTrue(key.isPrivate());
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertEquals(iat, key.getIssueTime());
		assertEquals(key.computeThumbprint().toString(), key.getKeyID());
		assertEquals(key, JWK.parse(key.toJSONString()));
	}


	public void testGeneratorRejectsOtherAlgorithm() {

		assertThrows(IllegalArgumentException.class, () -> new CompositeMLDSAKeyGenerator(JWSAlgorithm.ML_DSA_87));
	}


	public void testRejectMismatchedPrivateKey()
		throws Exception {

		CompositeMLDSAKey other = new CompositeMLDSAKeyGenerator(JWSAlgorithm.ML_DSA_87_ES384).generate();

		assertRejected("priv", other.getPriv());
	}


	public void testRejectInvalidParameters()
		throws Exception {

		byte[] pub = new Base64URL(CompositeMLDSATestVector.PUB).decode();
		byte[] priv = new Base64URL(CompositeMLDSATestVector.PRIV).decode();

		assertRejected("pub", null);
		assertRejected("pub", Base64URL.encode(Arrays.copyOf(pub, pub.length - 1)));
		assertRejected("pub", withFlippedBit(pub, pub.length - 1)); // point not on curve
		assertRejected("pub", withFlippedBit(pub, 2592)); // not an uncompressed point
		assertRejected("priv", new Base64URL(CompositeMLDSATestVector.PRIV + "="));
		assertRejected("priv", Base64URL.encode(Arrays.copyOf(priv, priv.length - 1)));
		assertRejected("priv", withFlippedBit(priv, 32)); // ECPrivateKey header
		assertRejected("priv", withFlippedBit(priv, priv.length - 1)); // curve OID
	}


	private static Base64URL withFlippedBit(final byte[] bytes, final int index) {

		byte[] modified = bytes.clone();
		modified[index] ^= 1;
		return Base64URL.encode(modified);
	}


	private static void assertRejected(final String name, final Base64URL value)
		throws ParseException {

		Map<String, Object> jsonObject = JWK.parse(CompositeMLDSATestVector.JWK).toJSONObject();
		jsonObject.put(name, value != null ? value.toString() : null);

		assertThrows(ParseException.class, () -> JWK.parse(jsonObject));
	}


	public void testRejectOtherPublicKey()
		throws Exception {

		PublicKey ecPublicKey = new ECKeyGenerator(Curve.P_384).generate().toPublicKey();

		assertThrows(IllegalArgumentException.class, () -> new CompositeMLDSAKey.Builder(ecPublicKey));
	}
}
