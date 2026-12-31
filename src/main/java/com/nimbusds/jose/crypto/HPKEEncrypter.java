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


import com.nimbusds.jose.HeaderParameterNames;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWECryptoParts;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.crypto.impl.AAD;
import com.nimbusds.jose.crypto.impl.ContentCryptoProvider;
import com.nimbusds.jose.crypto.impl.HPKE;
import com.nimbusds.jose.crypto.impl.HPKECryptoProvider;
import com.nimbusds.jose.jwk.XWingKey;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import javax.crypto.SecretKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;


/**
 * Hybrid Public Key Encryption (HPKE) encrypter of
 * {@link com.nimbusds.jose.JWEObject JWE objects}. Expects a public
 * {@link XWingKey}.
 *
 * <p>Experimental: The underlying specifications are still Internet-Drafts.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime.
 *
 * <p>This class is thread-safe.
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
@ThreadSafe
public class HPKEEncrypter extends HPKECryptoProvider implements JWEEncrypter {


	private final XWingKey publicKey;


	/**
	 * Creates a new HPKE encrypter.
	 *
	 * @param publicKey The public X-Wing key. Must not be {@code null}.
	 */
	public HPKEEncrypter(final XWingKey publicKey) {

		this(publicKey, null);
	}


	/**
	 * Creates a new HPKE encrypter.
	 *
	 * @param publicKey            The public X-Wing key. Must not be
	 *                             {@code null}.
	 * @param contentEncryptionKey The content encryption key (CEK) to use.
	 *                             If specified its algorithm must be "AES"
	 *                             or "ChaCha20" and its length must match
	 *                             the expected for the JWE encryption
	 *                             method ("enc"). If {@code null} a CEK
	 *                             will be generated for each JWE.
	 */
	public HPKEEncrypter(final XWingKey publicKey, final SecretKey contentEncryptionKey) {

		super(contentEncryptionKey);

		this.publicKey = publicKey.toPublicJWK();
	}


	public XWingKey getPublicKey() {

		return publicKey;
	}


	@Override
	public JWECryptoParts encrypt(final JWEHeader header, final byte[] clearText, final byte[] aad)
		throws JOSEException {

		return encrypt(header, clearText, aad, true);
	}


	/**
	 * Encrypts the plaintext and adds the HPKE encapsulated secret to the
	 * JWE header.
	 *
	 * <p>For JSON JWE, pass the AAD derived from the shared protected header
	 * and set {@code updateAAD} to {@code false} to preserve it when
	 * adding recipient header parameters.
	 *
	 * @param header    The JWE header. Must specify a supported algorithm
	 *                  and encryption method. Must not be {@code null}.
	 * @param clearText The plaintext to encrypt. Must not be {@code null}.
	 * @param aad       The additional authenticated data (AAD), or
	 *                  {@code null} to derive it from the resulting header.
	 * @param updateAAD {@code true} to recompute the AAD from the resulting
	 *                  header if the supplied AAD matches the original
	 *                  header's Base64URL encoding. {@code false} to
	 *                  preserve any supplied AAD.
	 *
	 * @return The resulting JWE crypto parts.
	 *
	 * @throws JOSEException If encryption fails.
	 */
	JWECryptoParts encrypt(final JWEHeader header,
			       final byte[] clearText,
			       final byte[] aad,
			       final boolean updateAAD)
		throws JOSEException {

		ensureSupported(header);

		final SecretKey cek = getCEK(header.getEncryptionMethod());

		final HPKE.Sealed sealedCEK = HPKE.seal(
			publicKey.toPublicKey().getEncoded(),
			composeRecipientStructure(header.getEncryptionMethod()),
			HPKE_AAD,
			cek.getEncoded(),
			getJCAContext().getSecureRandom(),
			getJCAContext().getKeyEncryptionProvider());

		// The custom parameters of a copied header are unmodifiable
		final Map<String, Object> customParams = new HashMap<>(header.getCustomParams());
		customParams.put(HeaderParameterNames.ENCAPSULATED_KEY, Base64URL.encode(sealedCEK.getEncapsulatedSecret()).toString());
		final JWEHeader updatedHeader = new JWEHeader.Builder(header)
			.customParams(customParams)
			.build();

		// for JWEObject we need update the AAD as well
		final byte[] updatedAAD = updateAAD && Arrays.equals(AAD.compute(header), aad) ? AAD.compute(updatedHeader) : aad;

		return ContentCryptoProvider.encrypt(updatedHeader, clearText, updatedAAD, cek, Base64URL.encode(sealedCEK.getCipherText()), getJCAContext());
	}
}
