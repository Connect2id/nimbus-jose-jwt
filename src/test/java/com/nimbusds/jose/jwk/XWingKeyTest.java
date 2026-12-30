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


import com.nimbusds.jose.HPKETestVector;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.XWingKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import junit.framework.TestCase;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Date;
import java.util.Map;

import static org.junit.Assert.assertThrows;


/**
 * Tests the X-Wing JWK and its generator.
 *
 * @version 2026-12-30
 */
public class XWingKeyTest extends TestCase {


	public void testParseDraftVector()
		throws Exception {

		XWingKey key = (XWingKey) JWK.parse(HPKETestVector.JWK);

		assertEquals(KeyType.AKP, key.getKeyType());
		assertEquals(JWEAlgorithm.HPKE_9_KE, key.getAlgorithm());
		assertEquals(HPKETestVector.PUB, key.getPub().toString());
		assertEquals(HPKETestVector.PRIV, key.getPriv().toString());
		assertEquals(HPKETestVector.KID, key.computeThumbprint().toString());
		assertEquals(1216 * 8, key.size());
		assertTrue(key.isPrivate());
		assertSame(key, key.toAlgorithmKeyPair().toXWingKey());
		assertEquals(key, JWK.parse(key.toJSONString()));
	}


	public void testToPublicJWK()
		throws Exception {

		XWingKey key = XWingKey.parse(HPKETestVector.JWK);
		XWingKey publicKey = key.toPublicJWK();

		assertFalse(publicKey.isPrivate());
		assertNull(publicKey.getPriv());
		assertNull(publicKey.toPrivateKey());
		assertFalse(publicKey.toJSONObject().containsKey("priv"));
		assertFalse(key.equals(publicKey));
		assertEquals(publicKey, JWK.parse(publicKey.toJSONString()));
	}


	public void testJavaKeyConversion()
		throws Exception {

		XWingKey key = XWingKey.parse(HPKETestVector.JWK);

		XWingKey converted = new XWingKey.Builder(key.toPublicKey())
			.privateKey(key.toPrivateKey())
			.keyID(key.getKeyID())
			.build();

		assertEquals(key, converted);
		assertEquals(key.toPublicKey(), converted.toPublicKey());
		assertEquals(key.toPrivateKey(), converted.toPrivateKey());
	}


	public void testBuildFromSeed()
		throws Exception {

		XWingPrivateKey seed = new XWingPrivateKey(new Base64URL(HPKETestVector.PRIV).decode());

		XWingKey key = new XWingKey.Builder(seed)
			.keyID(HPKETestVector.KID)
			.build();

		assertEquals(HPKETestVector.PUB, key.getPub().toString());
		assertEquals(HPKETestVector.PRIV, key.getPriv().toString());
		assertEquals(HPKETestVector.KID, key.computeThumbprint().toString());
	}


	public void testGenerate()
		throws Exception {

		Date iat = new Date(1_000_000L);

		XWingKey key = new XWingKeyGenerator()
			.keyUse(KeyUse.ENCRYPTION)
			.issueTime(iat)
			.keyIDFromThumbprint(true)
			.secureRandom(new SecureRandom())
			.generate();

		assertTrue(key.isPrivate());
		assertEquals(KeyUse.ENCRYPTION, key.getKeyUse());
		assertEquals(iat, key.getIssueTime());
		assertEquals(key.computeThumbprint().toString(), key.getKeyID());
		assertEquals(key, JWK.parse(key.toJSONString()));
	}


	public void testRejectInvalidParameters()
		throws Exception {

		byte[] pub = new Base64URL(HPKETestVector.PUB).decode();
		byte[] priv = new Base64URL(HPKETestVector.PRIV).decode();
		byte[] unreducedPub = pub.clone();
		Arrays.fill(unreducedPub, 0, 3, (byte) 0xFF);

		assertRejected("pub", null);
		assertRejected("pub", Base64URL.encode(Arrays.copyOf(pub, pub.length - 1)));
		assertRejected("pub", Base64URL.encode(unreducedPub)); // ML-KEM coefficients not below the modulus
		assertRejected("priv", new Base64URL(HPKETestVector.PRIV + "="));
		assertRejected("priv", Base64URL.encode(Arrays.copyOf(priv, priv.length - 1)));
		assertRejected("priv", new XWingKeyGenerator().generate().getPriv()); // belongs to another public key
	}


	private static void assertRejected(final String name, final Base64URL value)
		throws ParseException {

		Map<String, Object> jsonObject = JWK.parse(HPKETestVector.JWK).toJSONObject();
		jsonObject.put(name, value != null ? value.toString() : null);

		assertThrows(ParseException.class, () -> JWK.parse(jsonObject));
	}


	public void testRejectOtherKeyTypes()
		throws Exception {

		ECKey ecKey = new ECKeyGenerator(Curve.P_256).generate();
		PublicKey ecPublicKey = ecKey.toPublicKey();
		PrivateKey ecPrivateKey = ecKey.toPrivateKey();

		assertThrows(IllegalArgumentException.class, () -> new XWingKey.Builder(ecPublicKey));
		assertThrows(IllegalArgumentException.class, () -> new XWingKey.Builder(ecPrivateKey));
	}
}
