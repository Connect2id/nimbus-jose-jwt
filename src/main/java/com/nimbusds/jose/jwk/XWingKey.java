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


import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

import java.net.URI;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;


/**
 * Public and private X-Wing (MLKEM768-X25519) {@link KeyType#AKP Algorithm Key
 * Pair} JSON Web Key (JWK).
 *
 * <p>Supported JWE algorithms:
 *
 * <ul>
 *     <li>{@link JWEAlgorithm#HPKE_9_KE HPKE-9-KE}
 * </ul>
 *
 * <p>Experimental: The underlying specification is still an Internet-Draft.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime. Loading from PEM
 * and key stores is not supported.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt-02">draft-ietf-jose-hpke-pq-pqt-02</a>
 *
 * @version 2026-12-30
 */
public final class XWingKey extends AlgorithmKeyPair {


	private static final long serialVersionUID = 1L;


	private final byte[] publicData;


	// null for a public JWK
	private final byte[] privateData;


	/**
	 * Builder for constructing X-Wing JWKs.
	 */
	public static class Builder {


		private final byte[] publicData;
		private byte[] privateData;
		private KeyUse use;
		private Set<KeyOperation> ops;
		private String kid;
		private URI x5u;
		private Base64URL x5t;
		private Base64URL x5t256;
		private List<Base64> x5c;
		private Date exp;
		private Date nbf;
		private Date iat;
		private KeyRevocation revocation;


		/**
		 * Creates a new X-Wing JWK builder.
		 *
		 * @param alg The X-Wing JWE algorithm. Must not be
		 *            {@code null}.
		 * @param pub The public {@code pub} parameter. Must not be
		 *            {@code null}.
		 *
		 * @throws IllegalArgumentException If the algorithm is not
		 *                                  supported or the public
		 *                                  key is invalid.
		 */
		public Builder(final JWEAlgorithm alg, final Base64URL pub) {

			if (! JWEAlgorithm.HPKE_9_KE.equals(Objects.requireNonNull(alg))) {
				throw new IllegalArgumentException("Unsupported X-Wing JWE algorithm: " + alg);
			}
			publicData = decodePublicData(Objects.requireNonNull(pub));
		}


		/**
		 * Creates a new X-Wing JWK builder.
		 *
		 * @param pub The public X-Wing key. Must be an
		 *            {@link XWingPublicKey}.
		 *
		 * @throws IllegalArgumentException If the key is not a valid
		 *                                  X-Wing key.
		 */
		public Builder(final PublicKey pub) {

			publicData = validatePublicData(requireType(pub, XWingPublicKey.class).getEncoded());
		}


		/**
		 * Creates a new builder for a private X-Wing JWK, deriving the
		 * public key from the private key (seed).
		 *
		 * @param priv The private X-Wing key. Must be an
		 *             {@link XWingPrivateKey}.
		 *
		 * @throws IllegalArgumentException If the key is not a valid
		 *                                  X-Wing key.
		 */
		public Builder(final PrivateKey priv) {

			privateData = requireType(priv, XWingPrivateKey.class).getEncoded();
			publicData = derivePublicData(privateData);
		}


		/**
		 * Creates a new X-Wing JWK builder.
		 *
		 * @param jwk The X-Wing JWK to start with. Must not
		 *            be {@code null}.
		 */
		public Builder(final XWingKey jwk) {

			publicData = jwk.publicData;
			privateData = jwk.privateData;
			use = jwk.getKeyUse();
			ops = jwk.getKeyOperations();
			kid = jwk.getKeyID();
			x5u = jwk.getX509CertURL();
			x5t = jwk.getX509CertThumbprint();
			x5t256 = jwk.getX509CertSHA256Thumbprint();
			x5c = jwk.getX509CertChain();
			exp = jwk.getExpirationTime();
			nbf = jwk.getNotBeforeTime();
			iat = jwk.getIssueTime();
			revocation = jwk.getKeyRevocation();
		}


		/**
		 * Sets the private {@code priv} parameter.
		 *
		 * @param priv The private parameter, {@code null} for a public
		 *             JWK.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the private key is
		 *                                  invalid or doesn't match
		 *                                  the public key.
		 */
		public Builder privateKey(final Base64URL priv) {

			return privateData(priv != null ? decodeCanonical(priv, JWKParameterNames.AKP_PRIVATE_KEY, XWingPrivateKey.LENGTH) : null);
		}


		/**
		 * Sets the private X-Wing key.
		 *
		 * @param priv The private key, {@code null} for a public JWK.
		 *             Must be an {@link XWingPrivateKey}.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the private key is
		 *                                  invalid or doesn't match
		 *                                  the public key.
		 */
		public Builder privateKey(final PrivateKey priv) {

			return privateData(priv != null ? requireType(priv, XWingPrivateKey.class).getEncoded() : null);
		}


		private Builder privateData(final byte[] privateData) {

			if (privateData != null && ! Arrays.equals(publicData, derivePublicData(privateData))) {
				throw new IllegalArgumentException("The X-Wing public and private keys do not match");
			}
			this.privateData = privateData;
			return this;
		}


		/**
		 * Sets the use ({@code use}) of the JWK.
		 *
		 * @param use The key use, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder keyUse(final KeyUse use) {

			this.use = use;
			return this;
		}


		/**
		 * Sets the operations ({@code key_ops}) of the JWK.
		 *
		 * @param ops The key operations, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder keyOperations(final Set<KeyOperation> ops) {

			this.ops = ops;
			return this;
		}


		/**
		 * Sets the ID ({@code kid}) of the JWK.
		 *
		 * @param kid The key ID, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder keyID(final String kid) {

			this.kid = kid;
			return this;
		}


		/**
		 * Sets the X.509 certificate URL ({@code x5u}) of the JWK.
		 *
		 * @param x5u The X.509 certificate URL, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertURL(final URI x5u) {

			this.x5u = x5u;
			return this;
		}


		/**
		 * Sets the X.509 certificate SHA-256 thumbprint
		 * ({@code x5t#S256}) of the JWK.
		 *
		 * @param x5t256 The X.509 certificate SHA-256 thumbprint,
		 *               {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertSHA256Thumbprint(final Base64URL x5t256) {

			this.x5t256 = x5t256;
			return this;
		}


		/**
		 * Sets the X.509 certificate chain ({@code x5c}) of the JWK.
		 * The first certificate's public key must match the JWK.
		 *
		 * @param x5c The chain of Base64-encoded DER certificates,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertChain(final List<Base64> x5c) {

			this.x5c = x5c;
			return this;
		}


		/**
		 * Sets the expiration time ({@code exp}) of the JWK.
		 *
		 * @param exp The expiration time, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder expirationTime(final Date exp) {

			this.exp = exp;
			return this;
		}


		/**
		 * Sets the not-before time ({@code nbf}) of the JWK.
		 *
		 * @param nbf The not-before time, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder notBeforeTime(final Date nbf) {

			this.nbf = nbf;
			return this;
		}


		/**
		 * Sets the issued-at time ({@code iat}) of the JWK.
		 *
		 * @param iat The issued-at time, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder issueTime(final Date iat) {

			this.iat = iat;
			return this;
		}


		/**
		 * Sets the revocation ({@code revoked}) of the JWK.
		 *
		 * @param revocation The key revocation, {@code null} if not
		 *                   specified.
		 *
		 * @return This builder.
		 */
		public Builder keyRevocation(final KeyRevocation revocation) {

			this.revocation = revocation;
			return this;
		}


		/**
		 * Builds a new X-Wing JWK.
		 *
		 * @return The X-Wing JWK.
		 *
		 * @throws IllegalArgumentException If the JWK parameters are
		 *                                  invalid or inconsistent.
		 */
		public XWingKey build() {

			return new XWingKey(this);
		}
	}


	private XWingKey(final Builder builder) {

		super(
			builder.use,
			builder.ops,
			JWEAlgorithm.HPKE_9_KE,
			builder.kid,
			builder.x5u,
			builder.x5t,
			builder.x5t256,
			builder.x5c,
			builder.exp,
			builder.nbf,
			builder.iat,
			builder.revocation,
			null
		);

		publicData = builder.publicData;
		privateData = builder.privateData;

		List<X509Certificate> chain = getParsedX509CertChain();
		if (chain != null && ! matches(chain.get(0))) {
			throw new IllegalArgumentException("The public subject key info of the first X.509 certificate in the chain must match the JWK type and public parameters");
		}
	}


	@Override
	public Base64URL getPub() {

		return Base64URL.encode(publicData);
	}


	@Override
	public Base64URL getPriv() {

		return privateData != null ? Base64URL.encode(privateData) : null;
	}


	@Override
	public boolean isPrivate() {

		return privateData != null;
	}


	@Override
	public int size() {

		return ByteUtils.bitLength(publicData);
	}


	@Override
	public PublicKey toPublicKey() {

		return new XWingPublicKey(publicData);
	}


	@Override
	public PrivateKey toPrivateKey() {

		return privateData != null ? new XWingPrivateKey(privateData) : null;
	}


	@Override
	public KeyPair toKeyPair() {

		return new KeyPair(toPublicKey(), toPrivateKey());
	}


	@Override
	public boolean matches(final X509Certificate cert) {

		try {
			return Arrays.equals(publicData, SubjectPublicKeyInfo.getInstance(cert.getPublicKey().getEncoded()).getPublicKeyData().getOctets());
		} catch (RuntimeException e) {
			return false; // not an encodable key
		}
	}


	@Override
	public XWingKey toPublicJWK() {

		return new Builder(this).privateKey((PrivateKey) null).build();
	}


	@Override
	public XWingKey toRevokedJWK(final KeyRevocation keyRevocation) {

		if (getKeyRevocation() != null) {
			throw new IllegalStateException("Already revoked");
		}

		return new Builder(this).keyRevocation(Objects.requireNonNull(keyRevocation)).build();
	}


	/**
	 * Parses an X-Wing JWK from the specified string.
	 *
	 * @param s The JSON object string to parse. Must not be {@code null}.
	 *
	 * @return The X-Wing JWK.
	 *
	 * @throws ParseException If the string couldn't be parsed to an
	 *                        X-Wing JWK.
	 */
	public static XWingKey parse(final String s)
		throws ParseException {

		return parse(JSONObjectUtils.parse(s));
	}


	/**
	 * Parses an X-Wing JWK from the specified JSON object
	 * representation.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The X-Wing JWK.
	 *
	 * @throws ParseException If the JSON object couldn't be parsed to an
	 *                        X-Wing JWK.
	 */
	public static XWingKey parse(final Map<String, Object> jsonObject)
		throws ParseException {

		if (! KEY_TYPE.getValue().equals(JSONObjectUtils.getString(jsonObject, JWKParameterNames.KEY_TYPE))) {
			throw new ParseException("The key type kty must be " + KEY_TYPE.getValue(), 0);
		}

		String algName = JSONObjectUtils.getString(jsonObject, JWKParameterNames.ALGORITHM);
		if (algName == null) {
			throw new ParseException("Missing algorithm \"alg\" parameter", 0);
		}

		Base64URL pub = JSONObjectUtils.getBase64URL(jsonObject, JWKParameterNames.AKP_PUBLIC_KEY);
		if (pub == null) {
			throw new ParseException("Missing public key \"pub\" parameter", 0);
		}

		Base64URL priv = JSONObjectUtils.getBase64URL(jsonObject, JWKParameterNames.AKP_PRIVATE_KEY);
		if (priv == null && jsonObject.containsKey(JWKParameterNames.AKP_PRIVATE_KEY)) {
			throw new ParseException("The private key \"priv\" parameter must not be null", 0);
		}

		try {
			Builder builder = new Builder(JWEAlgorithm.parse(algName), pub)
				.privateKey(priv)
				.keyUse(JWKMetadata.parseKeyUse(jsonObject))
				.keyOperations(JWKMetadata.parseKeyOperations(jsonObject))
				.keyID(JWKMetadata.parseKeyID(jsonObject))
				.x509CertURL(JWKMetadata.parseX509CertURL(jsonObject))
				.x509CertSHA256Thumbprint(JWKMetadata.parseX509CertSHA256Thumbprint(jsonObject))
				.x509CertChain(JWKMetadata.parseX509CertChain(jsonObject))
				.expirationTime(JWKMetadata.parseExpirationTime(jsonObject))
				.notBeforeTime(JWKMetadata.parseNotBeforeTime(jsonObject))
				.issueTime(JWKMetadata.parseIssueTime(jsonObject))
				.keyRevocation(JWKMetadata.parseKeyRevocation(jsonObject));
			builder.x5t = JWKMetadata.parseX509CertThumbprint(jsonObject);
			return builder.build();
		} catch (IllegalArgumentException | IllegalStateException e) {
			ParseException exception = new ParseException("Invalid X-Wing JWK: " + e.getMessage(), 0);
			exception.initCause(e);
			throw exception;
		}
	}


	@Override
	public boolean equals(final Object o) {

		if (this == o) {
			return true;
		}
		if (! (o instanceof XWingKey) || ! super.equals(o)) {
			return false;
		}
		XWingKey that = (XWingKey) o;
		return Arrays.equals(publicData, that.publicData) && MessageDigest.isEqual(privateData, that.privateData);
	}


	@Override
	public int hashCode() {

		return Objects.hash(super.hashCode(), Arrays.hashCode(publicData), isPrivate());
	}


	private static byte[] decodePublicData(final Base64URL pub) {

		return validatePublicData(decodeCanonical(pub, JWKParameterNames.AKP_PUBLIC_KEY, XWingPublicKey.LENGTH));
	}


	private static byte[] decodeCanonical(final Base64URL value, final String name, final int length) {

		byte[] decoded = value.decode();
		if (decoded.length != length || ! Base64URL.encode(decoded).toString().equals(value.toString())) {
			throw new IllegalArgumentException("The X-Wing " + name + " parameter must encode " + length + " bytes in canonical unpadded base64url");
		}
		return decoded;
	}


	private static <T> T requireType(final Object key, final Class<T> type) {

		if (! type.isInstance(Objects.requireNonNull(key))) {
			throw new IllegalArgumentException("The key must be an instance of " + type.getName());
		}
		return type.cast(key);
	}


	private static byte[] validatePublicData(final byte[] publicData) {

		new XWingPublicKeyParameters(publicData); // throws an IllegalArgumentException if the ML-KEM modulus check fails
		return publicData;
	}


	private static byte[] derivePublicData(final byte[] seed) {

		return new XWingPrivateKeyParameters(seed).getPublicKeyParameters().getEncoded();
	}
}
