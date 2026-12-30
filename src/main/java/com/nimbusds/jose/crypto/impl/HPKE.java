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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jose.util.Container;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Arrays;


/**
 * Single-shot Hybrid Public Key Encryption (HPKE) in base mode with the
 * cipher suite MLKEM768-X25519 (X-Wing), SHAKE256 and AES-256-GCM.
 *
 * <p>Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-03">draft-ietf-hpke-hpke-03</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05">draft-ietf-hpke-pq-05</a>
 *
 * @version 2026-12-30
 */
public final class HPKE {


	/**
	 * The length of the encapsulated secret in bytes, an ML-KEM-768
	 * ciphertext followed by an X25519 public key.
	 */
	public static final int ENCAPSULATED_SECRET_LENGTH = 1088 + 32;


	private static final byte[] HPKE_V1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);


	private static final byte[] SECRET_LABEL = "secret".getBytes(StandardCharsets.US_ASCII);


	// "HPKE" || KEM MLKEM768-X25519 || KDF SHAKE256 || AEAD AES-256-GCM
	private static final byte[] SUITE_ID = {'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x11, 0x00, 0x02};


	private static final byte MODE_BASE = 0x00;


	// Nk, Nn and Nt of AES-256-GCM, Nh of SHAKE256
	private static final int KEY_LENGTH = 32;
	private static final int NONCE_LENGTH = 12;
	private static final int TAG_LENGTH = 16;
	private static final int EXPORTER_SECRET_LENGTH = 64;


	/**
	 * The output of an HPKE encryption.
	 */
	public static final class Sealed {


		private final byte[] encapsulatedSecret;


		private final byte[] cipherText;


		private Sealed(final byte[] encapsulatedSecret, final byte[] cipherText) {

			this.encapsulatedSecret = encapsulatedSecret;
			this.cipherText = cipherText;
		}


		public byte[] getEncapsulatedSecret() {

			return encapsulatedSecret;
		}


		public byte[] getCipherText() {

			return cipherText;
		}
	}


	/**
	 * Encrypts the specified plain text to the recipient's public key.
	 *
	 * @param publicKey    The recipient's raw X-Wing public key. Must not
	 *                     be {@code null}.
	 * @param info         The application-supplied information, shorter
	 *                     than 64 KiB. Must not be {@code null}.
	 * @param aad          The additional authenticated data. Must not be
	 *                     {@code null}.
	 * @param plainText    The plain text. Must not be {@code null}.
	 * @param secureRandom The secure random generator. Must not be
	 *                     {@code null}.
	 * @param provider     The JCA provider for AES-GCM, {@code null} to
	 *                     use the default one.
	 *
	 * @return The encapsulated secret and the cipher text with the
	 *         appended authentication tag.
	 *
	 * @throws JOSEException If the public key is invalid or encryption
	 *                       failed.
	 */
	public static Sealed seal(final byte[] publicKey,
				  final byte[] info,
				  final byte[] aad,
				  final byte[] plainText,
				  final SecureRandom secureRandom,
				  final Provider provider)
		throws JOSEException {

		final SecretWithEncapsulation encapsulation;
		try {
			encapsulation = new XWingKEMGenerator(secureRandom).generateEncapsulated(new XWingPublicKeyParameters(publicKey));
		} catch (RuntimeException e) {
			// Includes an all-zero X25519 shared secret
			throw new JOSEException("HPKE encapsulation failed: " + e.getMessage(), e);
		}

		final byte[] keyAndNonce = deriveKeyAndNonce(encapsulation.getSecret(), info);
		try {
			AuthenticatedCipherText result = AESGCM.encrypt(key(keyAndNonce), new Container<>(nonce(keyAndNonce)), plainText, aad, provider);
			return new Sealed(encapsulation.getEncapsulation(), ByteUtils.concat(result.getCipherText(), result.getAuthenticationTag()));
		} finally {
			Arrays.fill(keyAndNonce, (byte) 0);
			try {
				encapsulation.destroy();
			} catch (DestroyFailedException e) {
				// best effort
			}
		}
	}


	/**
	 * Decrypts the specified cipher text with the recipient's private key.
	 *
	 * @param privateKey         The recipient's X-Wing private key, a 32
	 *                           byte seed. Must not be {@code null}.
	 * @param encapsulatedSecret The encapsulated secret. Must not be
	 *                           {@code null}.
	 * @param info               The application-supplied information,
	 *                           shorter than 64 KiB. Must not be
	 *                           {@code null}.
	 * @param aad                The additional authenticated data. Must
	 *                           not be {@code null}.
	 * @param cipherText         The cipher text with the appended
	 *                           authentication tag. Must not be
	 *                           {@code null}.
	 * @param provider           The JCA provider for AES-GCM, {@code null}
	 *                           to use the default one.
	 *
	 * @return The plain text.
	 *
	 * @throws JOSEException If decryption failed.
	 */
	public static byte[] open(final byte[] privateKey,
				  final byte[] encapsulatedSecret,
				  final byte[] info,
				  final byte[] aad,
				  final byte[] cipherText,
				  final Provider provider)
		throws JOSEException {

		// BouncyCastle doesn't check the length
		if (encapsulatedSecret.length != ENCAPSULATED_SECRET_LENGTH) {
			throw new JOSEException("The HPKE encapsulated secret must be " + ENCAPSULATED_SECRET_LENGTH + " bytes long");
		}

		if (cipherText.length < TAG_LENGTH) {
			throw new JOSEException("The HPKE cipher text is too short");
		}

		final byte[] sharedSecret;
		try {
			sharedSecret = new XWingKEMExtractor(new XWingPrivateKeyParameters(privateKey)).extractSecret(encapsulatedSecret);
		} catch (RuntimeException e) {
			// Includes an all-zero X25519 shared secret
			throw new JOSEException("HPKE decapsulation failed: " + e.getMessage(), e);
		}

		final byte[] keyAndNonce = deriveKeyAndNonce(sharedSecret, info);
		try {
			final int tagOffset = cipherText.length - TAG_LENGTH;
			return AESGCM.decrypt(
				key(keyAndNonce),
				nonce(keyAndNonce),
				Arrays.copyOf(cipherText, tagOffset),
				aad,
				Arrays.copyOfRange(cipherText, tagOffset, cipherText.length),
				provider);
		} finally {
			Arrays.fill(keyAndNonce, (byte) 0);
		}
	}


	private static SecretKeySpec key(final byte[] keyAndNonce) {

		return new SecretKeySpec(keyAndNonce, 0, KEY_LENGTH, "AES");
	}


	// The nonce of the first and only message is the unmodified base nonce
	private static byte[] nonce(final byte[] keyAndNonce) {

		return Arrays.copyOfRange(keyAndNonce, KEY_LENGTH, KEY_LENGTH + NONCE_LENGTH);
	}


	// CombineSecrets_OneStage with an empty PSK and PSK ID, omits the trailing exporter secret. Wipes the shared secret.
	private static byte[] deriveKeyAndNonce(final byte[] sharedSecret, final byte[] info)
		throws JOSEException {

		byte[] labeledIKM = null;
		try {
			labeledIKM = ByteUtils.concat(
				uint16(0), // PSK
				uint16(sharedSecret.length), sharedSecret,
				HPKE_V1,
				SUITE_ID,
				uint16(SECRET_LABEL.length), SECRET_LABEL,
				uint16(KEY_LENGTH + NONCE_LENGTH + EXPORTER_SECRET_LENGTH),
				new byte[]{MODE_BASE},
				uint16(0), // PSK ID
				uint16(info.length), info);

			final SHAKEDigest shake = new SHAKEDigest(256);
			shake.update(labeledIKM, 0, labeledIKM.length);
			final byte[] keyAndNonce = new byte[KEY_LENGTH + NONCE_LENGTH];
			shake.doFinal(keyAndNonce, 0, keyAndNonce.length);
			return keyAndNonce;
		} finally {
			Arrays.fill(sharedSecret, (byte) 0);
			if (labeledIKM != null) {
				Arrays.fill(labeledIKM, (byte) 0);
			}
		}
	}


	private static byte[] uint16(final int value)
		throws JOSEException {

		if (value > 0xFFFF) {
			throw new JOSEException("The HPKE info is too long");
		}
		return new byte[]{(byte) (value >>> 8), (byte) value};
	}


	/**
	 * Prevents public instantiation.
	 */
	private HPKE() {
	}
}
