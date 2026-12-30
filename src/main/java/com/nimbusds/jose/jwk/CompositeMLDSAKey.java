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


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;


/**
 * Public and private composite ML-DSA {@link KeyType#AKP Algorithm Key Pair}
 * JSON Web Key (JWK).
 *
 * <p>Supported JWS algorithms:
 *
 * <ul>
 *     <li>{@link JWSAlgorithm#ML_DSA_87_ES384 ML-DSA-87-ES384}
 * </ul>
 *
 * <p>The component keys must not be used on their own or in any other
 * composite key.
 *
 * <p>Experimental: The underlying specification is still an Internet-Draft.
 * Requires BouncyCastle ({@code bcprov-jdk18on}) at runtime. Private keys must
 * be exportable. Loading from PEM and key stores is not supported.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07">draft-ietf-jose-pq-composite-sigs-07</a>
 *
 * @version 2026-12-30
 */
public final class CompositeMLDSAKey extends AlgorithmKeyPair {


	private static final long serialVersionUID = 1L;


	// id-MLDSA87-ECDSA-P384-SHA512, RFC 10073
	private static final String MLDSA87_ECDSA_P384_OID = "1.3.6.1.5.5.7.6.49";


	private static final int MLDSA_SEED_LENGTH = 32;
	private static final int MLDSA87_PUBLIC_KEY_LENGTH = 2592;
	private static final int P384_COORDINATE_LENGTH = 48;


	// ML-DSA-87 public key || uncompressed P-384 point
	private static final int PUBLIC_KEY_LENGTH = MLDSA87_PUBLIC_KEY_LENGTH + 1 + 2 * P384_COORDINATE_LENGTH;


	// The DER ECPrivateKey (RFC 5915) with the secp384r1 OID and without the public key is constant around the private value
	private static final byte[] EC_PRIVATE_KEY_PREFIX = {0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30};
	private static final byte[] EC_PRIVATE_KEY_SUFFIX = {(byte) 0xA0, 0x07, 0x06, 0x05, 0x2B, (byte) 0x81, 0x04, 0x00, 0x22};


	// ML-DSA seed || ECPrivateKey
	private static final int PRIVATE_KEY_LENGTH = MLDSA_SEED_LENGTH + EC_PRIVATE_KEY_PREFIX.length + P384_COORDINATE_LENGTH + EC_PRIVATE_KEY_SUFFIX.length;


	private final byte[] publicData;


	// null for a public JWK
	private final byte[] privateData;


	/**
	 * Builder for constructing composite ML-DSA JWKs.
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
		 * Creates a new composite ML-DSA JWK builder.
		 *
		 * @param alg The composite ML-DSA JWS algorithm. Must not be
		 *            {@code null}.
		 * @param pub The public {@code pub} parameter. Must not be
		 *            {@code null}.
		 *
		 * @throws IllegalArgumentException If the algorithm is not
		 *                                  supported or the public
		 *                                  key is invalid.
		 */
		public Builder(final JWSAlgorithm alg, final Base64URL pub) {

			if (! JWSAlgorithm.ML_DSA_87_ES384.equals(Objects.requireNonNull(alg))) {
				throw new IllegalArgumentException("Unsupported composite ML-DSA JWS algorithm: " + alg);
			}
			publicData = decodePublicData(Objects.requireNonNull(pub));
		}


		/**
		 * Creates a new composite ML-DSA JWK builder.
		 *
		 * @param pub The public composite ML-DSA key. Must not be
		 *            {@code null}.
		 *
		 * @throws IllegalArgumentException If the key is not a valid
		 *                                  composite ML-DSA key.
		 */
		public Builder(final PublicKey pub) {

			publicData = extractPublicData(Objects.requireNonNull(pub));
		}


		/**
		 * Creates a new composite ML-DSA JWK builder.
		 *
		 * @param jwk The composite ML-DSA JWK to start with. Must not
		 *            be {@code null}.
		 */
		public Builder(final CompositeMLDSAKey jwk) {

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

			return privateData(priv != null ? decodeCanonical(priv, JWKParameterNames.AKP_PRIVATE_KEY, PRIVATE_KEY_LENGTH) : null);
		}


		/**
		 * Sets the private composite ML-DSA key.
		 *
		 * @param priv The private key, {@code null} for a public JWK.
		 *             Must be exportable as PKCS#8.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the private key is
		 *                                  invalid or doesn't match
		 *                                  the public key.
		 */
		public Builder privateKey(final PrivateKey priv) {

			return privateData(priv != null ? extractPrivateData(priv) : null);
		}


		private Builder privateData(final byte[] privateData) {

			if (privateData != null && ! Arrays.equals(publicData, derivePublicData(privateData))) {
				throw new IllegalArgumentException("The composite ML-DSA public and private keys do not match");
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
		 * Builds a new composite ML-DSA JWK.
		 *
		 * @return The composite ML-DSA JWK.
		 *
		 * @throws IllegalArgumentException If the JWK parameters are
		 *                                  invalid or inconsistent.
		 */
		public CompositeMLDSAKey build() {

			return new CompositeMLDSAKey(this);
		}
	}


	private CompositeMLDSAKey(final Builder builder) {

		super(
			builder.use,
			builder.ops,
			JWSAlgorithm.ML_DSA_87_ES384,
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
	public PublicKey toPublicKey()
		throws JOSEException {

		return toPublicKey(null);
	}


	/**
	 * Returns the public key using the specified JCA provider.
	 *
	 * @param provider The JCA provider, {@code null} to use BouncyCastle.
	 *
	 * @return The public key.
	 *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	public PublicKey toPublicKey(final Provider provider)
		throws JOSEException {

		try {
			byte[] encoded = new SubjectPublicKeyInfo(algorithmIdentifier(), publicData).getEncoded(ASN1Encoding.DER);
			return createKeyFactory(provider).generatePublic(new X509EncodedKeySpec(encoded));
		} catch (GeneralSecurityException | IOException | RuntimeException e) {
			throw new JOSEException("Couldn't convert composite ML-DSA public key: " + e.getMessage(), e);
		}
	}


	@Override
	public PrivateKey toPrivateKey()
		throws JOSEException {

		return toPrivateKey(null);
	}


	/**
	 * Returns the private key using the specified JCA provider.
	 *
	 * @param provider The JCA provider, {@code null} to use BouncyCastle.
	 *
	 * @return The private key, {@code null} for a public JWK.
	 *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	public PrivateKey toPrivateKey(final Provider provider)
		throws JOSEException {

		if (privateData == null) {
			return null;
		}

		try {
			byte[] encoded = new PrivateKeyInfo(algorithmIdentifier(), privateData).getEncoded(ASN1Encoding.DER);
			return createKeyFactory(provider).generatePrivate(new PKCS8EncodedKeySpec(encoded));
		} catch (GeneralSecurityException | IOException | RuntimeException e) {
			throw new JOSEException("Couldn't convert composite ML-DSA private key", e);
		}
	}


	@Override
	public KeyPair toKeyPair()
		throws JOSEException {

		return new KeyPair(toPublicKey(), toPrivateKey());
	}


	@Override
	public boolean matches(final X509Certificate cert) {

		try {
			return Arrays.equals(publicData, extractPublicData(cert.getPublicKey()));
		} catch (RuntimeException e) {
			return false; // not a composite ML-DSA key
		}
	}


	@Override
	public CompositeMLDSAKey toPublicJWK() {

		return new Builder(this).privateKey((PrivateKey) null).build();
	}


	@Override
	public CompositeMLDSAKey toRevokedJWK(final KeyRevocation keyRevocation) {

		if (getKeyRevocation() != null) {
			throw new IllegalStateException("Already revoked");
		}

		return new Builder(this).keyRevocation(Objects.requireNonNull(keyRevocation)).build();
	}


	/**
	 * Parses a composite ML-DSA JWK from the specified string.
	 *
	 * @param s The JSON object string to parse. Must not be {@code null}.
	 *
	 * @return The composite ML-DSA JWK.
	 *
	 * @throws ParseException If the string couldn't be parsed to a
	 *                        composite ML-DSA JWK.
	 */
	public static CompositeMLDSAKey parse(final String s)
		throws ParseException {

		return parse(JSONObjectUtils.parse(s));
	}


	/**
	 * Parses a composite ML-DSA JWK from the specified JSON object
	 * representation.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The composite ML-DSA JWK.
	 *
	 * @throws ParseException If the JSON object couldn't be parsed to a
	 *                        composite ML-DSA JWK.
	 */
	public static CompositeMLDSAKey parse(final Map<String, Object> jsonObject)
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
			Builder builder = new Builder(JWSAlgorithm.parse(algName), pub)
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
			ParseException exception = new ParseException("Invalid composite ML-DSA JWK: " + e.getMessage(), 0);
			exception.initCause(e);
			throw exception;
		}
	}


	@Override
	public boolean equals(final Object o) {

		if (this == o) {
			return true;
		}
		if (! (o instanceof CompositeMLDSAKey) || ! super.equals(o)) {
			return false;
		}
		CompositeMLDSAKey that = (CompositeMLDSAKey) o;
		return Arrays.equals(publicData, that.publicData) && MessageDigest.isEqual(privateData, that.privateData);
	}


	@Override
	public int hashCode() {

		return Objects.hash(super.hashCode(), Arrays.hashCode(publicData), isPrivate());
	}


	private static byte[] decodePublicData(final Base64URL pub) {

		return validatePublicData(decodeCanonical(pub, JWKParameterNames.AKP_PUBLIC_KEY, PUBLIC_KEY_LENGTH));
	}


	private static byte[] decodeCanonical(final Base64URL value, final String name, final int length) {

		byte[] decoded = value.decode();
		if (decoded.length != length || ! Base64URL.encode(decoded).toString().equals(value.toString())) {
			throw new IllegalArgumentException("The composite ML-DSA " + name + " parameter must encode " + length + " bytes in canonical unpadded base64url");
		}
		return decoded;
	}


	private static byte[] extractPublicData(final PublicKey publicKey) {

		SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());
		if (info == null) {
			throw new IllegalArgumentException("The composite ML-DSA public key must be exportable");
		}
		ensureSupported(info.getAlgorithm());
		return validatePublicData(info.getPublicKeyData().getOctets());
	}


	private static byte[] validatePublicData(final byte[] publicData) {

		if (publicData.length != PUBLIC_KEY_LENGTH || publicData[MLDSA87_PUBLIC_KEY_LENGTH] != 0x04) {
			throw new IllegalArgumentException("Invalid composite ML-DSA public key");
		}
		// Throws an IllegalArgumentException if the point is not on the curve
		secp384r1().getCurve().decodePoint(Arrays.copyOfRange(publicData, MLDSA87_PUBLIC_KEY_LENGTH, PUBLIC_KEY_LENGTH));
		return publicData;
	}


	// Always re-encodes the EC private key, because PKCS#8 encoders may add the EC public key
	private static byte[] extractPrivateData(final PrivateKey privateKey) {

		PrivateKeyInfo info = PrivateKeyInfo.getInstance(privateKey.getEncoded());
		if (info == null) {
			throw new IllegalArgumentException("The composite ML-DSA private key must be exportable");
		}
		ensureSupported(info.getPrivateKeyAlgorithm());

		byte[] octets = info.getPrivateKey().getOctets();
		if (octets.length <= MLDSA_SEED_LENGTH) {
			throw new IllegalArgumentException("Invalid composite ML-DSA private key");
		}

		BigInteger d = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(Arrays.copyOfRange(octets, MLDSA_SEED_LENGTH, octets.length)).getKey();
		if (d.bitLength() > P384_COORDINATE_LENGTH * 8) {
			throw new IllegalArgumentException("Invalid composite ML-DSA private key");
		}

		return ByteUtils.concat(
			Arrays.copyOf(octets, MLDSA_SEED_LENGTH),
			EC_PRIVATE_KEY_PREFIX,
			org.bouncycastle.util.BigIntegers.asUnsignedByteArray(P384_COORDINATE_LENGTH, d),
			EC_PRIVATE_KEY_SUFFIX);
	}


	// Also validates the encoding and range of the private data
	private static byte[] derivePublicData(final byte[] privateData) {

		final int dOffset = MLDSA_SEED_LENGTH + EC_PRIVATE_KEY_PREFIX.length;
		final int suffixOffset = dOffset + P384_COORDINATE_LENGTH;

		if (! Arrays.equals(EC_PRIVATE_KEY_PREFIX, Arrays.copyOfRange(privateData, MLDSA_SEED_LENGTH, dOffset)) ||
			! Arrays.equals(EC_PRIVATE_KEY_SUFFIX, Arrays.copyOfRange(privateData, suffixOffset, privateData.length))) {
			throw new IllegalArgumentException("Invalid EC private key encoding in composite ML-DSA private key");
		}

		X9ECParameters curve = secp384r1();
		BigInteger d = new BigInteger(1, Arrays.copyOfRange(privateData, dOffset, suffixOffset));
		if (d.signum() == 0 || d.compareTo(curve.getN()) >= 0) {
			throw new IllegalArgumentException("Invalid EC private key in composite ML-DSA private key");
		}

		try {
			MLDSAPrivateKey mldsaKey = (MLDSAPrivateKey) KeyFactory.getInstance("ML-DSA", BouncyCastleProviderSingleton.getInstance())
				.generatePrivate(new MLDSAPrivateKeySpec(MLDSAParameterSpec.ml_dsa_87, Arrays.copyOf(privateData, MLDSA_SEED_LENGTH)));
			return ByteUtils.concat(
				mldsaKey.getPublicKey().getPublicData(),
				new FixedPointCombMultiplier().multiply(curve.getG(), d).normalize().getEncoded(false));
		} catch (GeneralSecurityException e) {
			throw new IllegalArgumentException("Invalid ML-DSA seed in composite ML-DSA private key", e);
		}
	}


	private static void ensureSupported(final AlgorithmIdentifier algorithm) {

		if (! MLDSA87_ECDSA_P384_OID.equals(algorithm.getAlgorithm().getId())) {
			throw new IllegalArgumentException("Unsupported composite ML-DSA key algorithm: " + algorithm.getAlgorithm());
		}
	}


	private static AlgorithmIdentifier algorithmIdentifier() {

		return new AlgorithmIdentifier(new ASN1ObjectIdentifier(MLDSA87_ECDSA_P384_OID));
	}


	private static X9ECParameters secp384r1() {

		return CustomNamedCurves.getByName("secp384r1");
	}


	private static KeyFactory createKeyFactory(final Provider provider)
		throws GeneralSecurityException {

		return KeyFactory.getInstance(MLDSA87_ECDSA_P384_OID, provider != null ? provider : BouncyCastleProviderSingleton.getInstance());
	}
}
