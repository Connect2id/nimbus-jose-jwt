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


import com.nimbusds.jose.CriticalHeaderParamsAware;
import com.nimbusds.jose.HeaderParameterNames;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEDecrypterOption;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.KeyTypeException;
import com.nimbusds.jose.crypto.impl.ContentCryptoProvider;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.crypto.impl.HPKE;
import com.nimbusds.jose.crypto.impl.HPKECryptoProvider;
import com.nimbusds.jose.crypto.opts.OptionUtils;
import com.nimbusds.jose.jwk.XWingKey;
import com.nimbusds.jose.jwk.XWingPrivateKey;
import com.nimbusds.jose.util.Base64URL;
import net.jcip.annotations.ThreadSafe;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.PrivateKey;
import java.util.Collections;
import java.util.Set;


/**
 * Hybrid Public Key Encryption (HPKE) decrypter of
 * {@link com.nimbusds.jose.JWEObject JWE objects}. Expects a private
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
public class HPKEDecrypter extends HPKECryptoProvider implements JWEDecrypter, CriticalHeaderParamsAware {


	private final XWingPrivateKey privateKey;


	private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();


	private final Set<JWEDecrypterOption> opts;


	/**
	 * Creates a new HPKE decrypter.
	 *
	 * @param privateKey The private X-Wing key. Must not be {@code null}.
	 *
	 * @throws JOSEException If the key doesn't contain a private part.
	 */
	public HPKEDecrypter(final XWingKey privateKey)
		throws JOSEException {

		this(privateKey.toPrivateKey());
	}


	/**
	 * Creates a new HPKE decrypter.
	 *
	 * @param privateKey The private key. Must be an
	 *                   {@link XWingPrivateKey}.
	 *
	 * @throws JOSEException If the key type is not supported.
	 */
	public HPKEDecrypter(final PrivateKey privateKey)
		throws JOSEException {

		this(privateKey, null, null);
	}


	/**
	 * Creates a new HPKE decrypter.
	 *
	 * @param privateKey     The private key. Must be an
	 *                       {@link XWingPrivateKey}.
	 * @param defCritHeaders The names of the critical header parameters
	 *                       that are deferred to the application for
	 *                       processing, empty set or {@code null} if none.
	 * @param opts           The decryption options, empty or {@code null}
	 *                       if none.
	 *
	 * @throws JOSEException If the key type is not supported.
	 */
	public HPKEDecrypter(final PrivateKey privateKey,
			     final Set<String> defCritHeaders,
			     final Set<JWEDecrypterOption> opts)
		throws JOSEException {

		super(null);

		if (! (privateKey instanceof XWingPrivateKey)) {
			throw new KeyTypeException(XWingPrivateKey.class);
		}

		this.privateKey = (XWingPrivateKey) privateKey;
		this.opts = opts != null ? opts : Collections.<JWEDecrypterOption>emptySet();
		critPolicy.setDeferredCriticalHeaderParams(defCritHeaders);
	}


	public XWingPrivateKey getPrivateKey() {

		return privateKey;
	}


	@Override
	public Set<String> getProcessedCriticalHeaderParams() {

		return critPolicy.getProcessedCriticalHeaderParams();
	}


	@Override
	public Set<String> getDeferredCriticalHeaderParams() {

		return critPolicy.getDeferredCriticalHeaderParams();
	}


	@Override
	public byte[] decrypt(final JWEHeader header,
			      final Base64URL encryptedKey,
			      final Base64URL iv,
			      final Base64URL cipherText,
			      final Base64URL authTag,
			      final byte[] aad)
		throws JOSEException {

		if (encryptedKey == null) {
			throw new JOSEException("Missing JWE encrypted key");
		}

		if (iv == null) {
			throw new JOSEException("Missing JWE initialization vector (IV)");
		}

		if (authTag == null) {
			throw new JOSEException("Missing JWE authentication tag");
		}

		critPolicy.ensureHeaderPasses(header);

		ensureSupported(header);

		final Object encapsulatedSecret = header.getCustomParam(HeaderParameterNames.ENCAPSULATED_KEY);
		if (! (encapsulatedSecret instanceof String)) {
			throw new JOSEException("Missing or invalid JWE \"ek\" header parameter");
		}

		final SecretKey cek = new SecretKeySpec(
			HPKE.open(
				privateKey.getEncoded(),
				new Base64URL((String) encapsulatedSecret).decode(),
				composeRecipientStructure(header.getEncryptionMethod()),
				HPKE_AAD,
				encryptedKey.decode(),
				getJCAContext().getKeyEncryptionProvider()),
			"AES");

		return ContentCryptoProvider.decrypt(header, aad, encryptedKey, iv, cipherText, authTag, cek, getJCAContext(), OptionUtils.resolveMaxDecompressedPlainTextLength(opts));
	}
}
