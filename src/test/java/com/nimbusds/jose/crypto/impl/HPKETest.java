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

package com.nimbusds.jose.crypto.impl;


import com.nimbusds.jose.HPKETestVector;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.jwk.XWingKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import junit.framework.TestCase;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertThrows;


/**
 * Tests the HPKE implementation.
 *
 * @version 2026-12-30
 */
public class HPKETest extends TestCase {


	private static final byte[] INFO = {1, 2, 3};
	private static final byte[] AAD = {4, 5};
	private static final byte[] PLAIN_TEXT = {6, 7, 8, 9};


	private static final byte[] PUBLIC_KEY = new Base64URL(HPKETestVector.PUB).decode();
	private static final byte[] PRIVATE_KEY = new Base64URL(HPKETestVector.PRIV).decode();


	private static HPKE.Sealed seal()
		throws JOSEException {

		return HPKE.seal(PUBLIC_KEY, INFO, AAD, PLAIN_TEXT, new SecureRandom(), null);
	}


	public void testOpenDraftVector()
		throws Exception {

		JWEHeader header = JWEHeader.parse(new Base64URL(HPKETestVector.PROTECTED));
		byte[] encapsulatedSecret = new Base64URL((String) header.getCustomParam("ek")).decode();
		byte[] separator = {(byte) 0xFF};
		byte[] info = ByteUtils.concat(
			"JOSE-HPKE rcpt".getBytes(StandardCharsets.US_ASCII), separator,
			"A256GCM".getBytes(StandardCharsets.US_ASCII), separator);

		byte[] cek = HPKE.open(PRIVATE_KEY, encapsulatedSecret, info, new byte[0], new Base64URL(HPKETestVector.ENCRYPTED_KEY).decode(), null);

		assertEquals(32, cek.length);
	}


	public void testSealAndOpen()
		throws Exception {

		HPKE.Sealed sealed = seal();

		assertEquals(HPKE.ENCAPSULATED_SECRET_LENGTH, sealed.getEncapsulatedSecret().length);
		assertEquals(PLAIN_TEXT.length + 16, sealed.getCipherText().length);
		assertArrayEquals(PLAIN_TEXT, HPKE.open(PRIVATE_KEY, sealed.getEncapsulatedSecret(), INFO, AAD, sealed.getCipherText(), null));
	}


	public void testOpenRejectsModifiedInput()
		throws Exception {

		HPKE.Sealed sealed = seal();
		byte[] ek = sealed.getEncapsulatedSecret();
		byte[] cipherText = sealed.getCipherText();

		assertOpenFails(flip(ek, 0), INFO, AAD, cipherText); // ML-KEM half
		assertOpenFails(flip(ek, 1088), INFO, AAD, cipherText); // X25519 half
		assertOpenFails(ek, flip(INFO, 0), AAD, cipherText);
		assertOpenFails(ek, INFO, flip(AAD, 0), cipherText);
		assertOpenFails(ek, INFO, AAD, flip(cipherText, 0));
		assertOpenFails(ek, INFO, AAD, new byte[15]);
		assertOpenFails(Arrays.copyOf(ek, ek.length - 1), INFO, AAD, cipherText);
		assertOpenFails(Arrays.copyOf(ek, ek.length + 1), INFO, AAD, cipherText);
	}


	public void testRejectAllZeroX25519SharedSecret()
		throws Exception {

		byte[] publicKey = PUBLIC_KEY.clone();
		Arrays.fill(publicKey, 1184, publicKey.length, (byte) 0);
		SecureRandom secureRandom = new SecureRandom();
		assertThrows(JOSEException.class, () -> HPKE.seal(publicKey, INFO, AAD, PLAIN_TEXT, secureRandom, null));

		HPKE.Sealed sealed = seal();
		byte[] ek = sealed.getEncapsulatedSecret().clone();
		Arrays.fill(ek, 1088, ek.length, (byte) 0);
		assertOpenFails(ek, INFO, AAD, sealed.getCipherText());
	}


	public void testRejectTooLongInfo() {

		SecureRandom secureRandom = new SecureRandom();
		byte[] info = new byte[0x10000];

		assertThrows(JOSEException.class, () -> HPKE.seal(PUBLIC_KEY, info, AAD, PLAIN_TEXT, secureRandom, null));
	}


	private static byte[] flip(final byte[] bytes, final int index) {

		byte[] modified = bytes.clone();
		modified[index] ^= 1;
		return modified;
	}


	private static void assertOpenFails(final byte[] encapsulatedSecret, final byte[] info, final byte[] aad, final byte[] cipherText) {

		assertThrows(JOSEException.class, () -> HPKE.open(PRIVATE_KEY, encapsulatedSecret, info, aad, cipherText, null));
	}
}
