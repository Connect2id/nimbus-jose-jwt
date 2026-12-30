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


import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.HeaderParameterNames;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.util.ByteUtils;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;


/**
 * The base abstract class for Hybrid Public Key Encryption (HPKE) encrypters
 * and decrypters of {@link com.nimbusds.jose.JWEObject JWE objects}.
 *
 * <p>Supports the following key management algorithms:
 *
 * <ul>
 *     <li>{@link com.nimbusds.jose.JWEAlgorithm#HPKE_9_KE}
 * </ul>
 *
 * <p>Supports the following content encryption algorithms:
 *
 * <ul>
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A128CBC_HS256}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A192CBC_HS384}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A256CBC_HS512}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A128GCM}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A192GCM}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A256GCM}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A128CBC_HS256_DEPRECATED}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#A256CBC_HS512_DEPRECATED}
 *     <li>{@link com.nimbusds.jose.EncryptionMethod#XC20P}
 * </ul>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-6">draft-ietf-jose-hpke-encrypt-22, section 6</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02">draft-ietf-jose-hpke-pq-pqt-02</a>
 *
 * @version 2026-12-30
 */
public abstract class HPKECryptoProvider extends BaseJWEProvider {


	/**
	 * The supported JWE algorithms by the HPKE crypto provider class.
	 */
	public static final Set<JWEAlgorithm> SUPPORTED_ALGORITHMS = Collections.singleton(JWEAlgorithm.HPKE_9_KE);


	/**
	 * The supported encryption methods by the HPKE crypto provider class.
	 */
	public static final Set<EncryptionMethod> SUPPORTED_ENCRYPTION_METHODS = ContentCryptoProvider.SUPPORTED_ENCRYPTION_METHODS;


	/**
	 * The HPKE additional authenticated data, always empty for key
	 * encryption.
	 */
	protected static final byte[] HPKE_AAD = new byte[0];


	/**
	 * Creates a new HPKE encryption / decryption provider.
	 *
	 * @param cek The content encryption key (CEK) to use, {@code null} to
	 *            generate a CEK for each JWE.
	 */
	protected HPKECryptoProvider(final SecretKey cek) {

		super(SUPPORTED_ALGORITHMS, SUPPORTED_ENCRYPTION_METHODS, cek);
	}


	/**
	 * Ensures the algorithm and HPKE mode of the specified JWE header are
	 * supported.
	 *
	 * @param header The JWE header. Must not be {@code null}.
	 *
	 * @throws JOSEException If not supported.
	 */
	protected static void ensureSupported(final JWEHeader header)
		throws JOSEException {

		final JWEAlgorithm alg = JWEHeaderValidation.getAlgorithmAndEnsureNotNull(header);

		if (! SUPPORTED_ALGORITHMS.contains(alg)) {
			throw new JOSEException(AlgorithmSupportMessage.unsupportedJWEAlgorithm(alg, SUPPORTED_ALGORITHMS));
		}

		if (header.getIncludedParams().contains(HeaderParameterNames.PRE_SHARED_KEY_ID)) {
			throw new JOSEException("The HPKE pre-shared key (PSK) mode is not supported");
		}
	}


	/**
	 * Returns the {@code Recipient_structure} for the specified encryption
	 * method, without extra recipient information.
	 *
	 * @param enc The encryption method. Must not be {@code null}.
	 *
	 * @return The structure, to be used as the HPKE info.
	 */
	protected static byte[] composeRecipientStructure(final EncryptionMethod enc) {

		final byte[] separator = {(byte) 0xFF};
		return ByteUtils.concat(
			"JOSE-HPKE rcpt".getBytes(StandardCharsets.US_ASCII), separator,
			enc.getName().getBytes(StandardCharsets.US_ASCII), separator);
	}
}
