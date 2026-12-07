/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2024, Connect2id Ltd and contributors.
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


import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.Requirement;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.crypto.impl.MLDSA;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;


/**
 * ML-DSA {@link JWK} implementation for signing and verification flows that
 * need to transport ML-DSA public keys as JOSE JWKs.
 *
 * <p>The current JWK JSON representation uses the more generic
 * {@code kty=AKP} shape with {@code pub}/{@code priv} members and keeps
 * parsing compatibility with the earlier internal {@code kty=ML-DSA} form
 * that existed before the extraction into this standalone module.
 *
 * @author Robert Stupp
 * @author Vladimir Dzhuvinov
 * @version 2026-12-07
 */
public final class MLDSAKey extends AlgorithmKeyPair {


	private static final long serialVersionUID = 1L;


	/**
	 * The key operations for private signing keys.
	 */
	public static final Set<KeyOperation> KEY_OPS_SIGN = Collections.singleton(KeyOperation.SIGN);


	/**
	 * The key operations for public verification keys.
	 */
	public static final Set<KeyOperation> KEY_OPS_VERIFY = Collections.singleton(KeyOperation.VERIFY);


	static final KeyType LEGACY_KEY_TYPE = new KeyType("ML-DSA", Requirement.OPTIONAL);
	static final String PUBLIC_KEY_PARAMETER = JWKParameterNames.AKP_PUBLIC_KEY;
	static final String PRIVATE_KEY_PARAMETER = JWKParameterNames.AKP_PRIVATE_KEY;
	private static final byte[] KEY_PAIR_VALIDATION_INPUT =
		"nimbus-mldsa-key-pair-check".getBytes(StandardCharsets.UTF_8);


	private volatile PrivateKey privateKey;
	private volatile byte[] privateData;
	private volatile PublicKey publicKey;
	private volatile byte[] publicData;


	/**
	 * Builder for constructing ML-DSA JWKs.
	 */
	public static class Builder {


		private PrivateKey priv;
		private byte[] privateData;
		private final PublicKey pub;
		private byte[] publicData;
		private KeyUse use;
		private Set<KeyOperation> ops;
		private final JWSAlgorithm alg;
		private String kid;
		private URI x5u;
		@Deprecated
		private Base64URL x5t;
		private Base64URL x5t256;
		private List<Base64> x5c;
		private Date exp;
		private Date nbf;
		private Date iat;
		private KeyRevocation revocation;
		private KeyStore ks;


		/**
		 * Creates a new ML-DSA JWK builder.
		 *
		 * @param alg The ML-DSA JWS algorithm that identifies the
		 *            parameter set. Must not be {@code null}.
		 * @param pub The public {@code pub} parameter, represented as
		 *            the Base64URL encoding of the raw ML-DSA public
		 *            key bytes. Must not be {@code null}.
		 *
		 * @throws IllegalArgumentException If the algorithm is outside
		 *                                  the ML-DSA family.
		 */
		public Builder(final JWSAlgorithm alg, final Base64URL pub) {

			Objects.requireNonNull(alg, "alg");
			if (! JWSAlgorithm.Family.ML_DSA.contains(alg)) {
				throw new IllegalArgumentException("The algorithm must be an ML-DSA JWS algorithm");
			}
			this.alg = alg;
			this.publicData = Objects.requireNonNull(pub, "pub").decode();
			this.pub = null;
		}


		/**
		 * Creates a new ML-DSA JWK builder. The public key determines
		 * the ML-DSA algorithm.
		 *
		 * @param pub The public ML-DSA key to represent. Must not be
		 *            {@code null}.
		 *
		 * @throws IllegalArgumentException If the key's ML-DSA
		 *                                  algorithm cannot be determined.
		 */
		public Builder(final PublicKey pub) {

			this(pub, inferJWSAlgorithmForMLDSAOrThrow(pub));
		}


		/**
		 * Creates a new ML-DSA JWK builder with the already inferred
		 * public key algorithm.
		 *
		 * @param pub The public ML-DSA key to represent.
		 * @param alg The ML-DSA algorithm inferred from the key.
		 */
		private Builder(final PublicKey pub, final JWSAlgorithm alg) {

			this.pub = pub;
			this.alg = alg;
		}


		/**
		 * Creates a new ML-DSA JWK builder.
		 *
		 * @param mldsaJWK The ML-DSA JWK to start with. Must not be
		 *                 {@code null}.
		 */
		public Builder(final MLDSAKey mldsaJWK) {

			priv = mldsaJWK.privateKey;
			privateData = mldsaJWK.privateData;
			pub = mldsaJWK.publicKey;
			publicData = mldsaJWK.publicData;
			use = mldsaJWK.getKeyUse();
			ops = mldsaJWK.getKeyOperations();
			alg = (JWSAlgorithm)mldsaJWK.getAlgorithm();
			kid = mldsaJWK.getKeyID();
			x5u = mldsaJWK.getX509CertURL();
			x5t = mldsaJWK.getX509CertThumbprint();
			x5t256 = mldsaJWK.getX509CertSHA256Thumbprint();
			x5c = mldsaJWK.getX509CertChain();
			exp = mldsaJWK.getExpirationTime();
			nbf = mldsaJWK.getNotBeforeTime();
			iat = mldsaJWK.getIssueTime();
			revocation = mldsaJWK.getKeyRevocation();
			ks = mldsaJWK.getKeyStore();
		}


		/**
		 * Sets the private ML-DSA key. A non-null key replaces any
		 * private key material copied from an existing JWK. For a
		 * non-exportable key that reports only the {@code ML-DSA}
		 * family name, the public key supplies the parameter set.
		 *
		 * @param priv The private key with the same ML-DSA algorithm as
		 *             the public key, or {@code null} to clear the private
		 *             key reference.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the private key uses an
		 *                                  unsupported algorithm or a
		 *                                  different ML-DSA parameter set.
		 */
		public Builder privateKey(final PrivateKey priv) {

			JWSAlgorithm privateAlgorithm = inferJWSAlgorithmForMLDSA(priv);
			if (priv != null && privateAlgorithm == null) {
				if (! "ML-DSA".equalsIgnoreCase(priv.getAlgorithm()) || priv.getEncoded() != null) {
					throw new IllegalArgumentException("Invalid ML-DSA private key");
				}
				privateAlgorithm = alg;
			}
			return privateKey(priv, privateAlgorithm);
		}


		/**
		 * Sets the private key using its already resolved ML-DSA algorithm.
		 *
		 * @param priv             The private key, or {@code null} to
		 *                         clear the private key reference.
		 * @param privateAlgorithm The private key algorithm, or
		 *                         {@code null} if there is no private key.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the private key algorithm
		 *                                  differs from the public key's.
		 */
		private Builder privateKey(final PrivateKey priv, final JWSAlgorithm privateAlgorithm) {

			if (priv != null) {
				validateKeyPairAlgorithms(privateAlgorithm, alg);
				this.privateData = null;
			}
			this.priv = priv;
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
		 * Checks the requested algorithm against the ML-DSA algorithm
		 * established when this builder was created.
		 *
		 * @param alg The ML-DSA JWS algorithm, or {@code null} to keep
		 *            the algorithm already established.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the algorithm does not
		 *                                  match the key's algorithm.
		 */
		public Builder algorithm(final Algorithm alg) {

			if (alg != null && (! (alg instanceof JWSAlgorithm) || ! this.alg.equals(alg))) {
				throw new IllegalArgumentException("The JWS algorithm must match the ML-DSA key algorithm");
			}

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
		 * Sets the X.509 certificate SHA-1 thumbprint ({@code x5t}) of
		 * the JWK.
		 *
		 * @param x5t The X.509 certificate SHA-1 thumbprint,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
                @Deprecated
		public Builder x509CertThumbprint(final Base64URL x5t) {

			this.x5t = x5t;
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
		 * Sets the underlying key store.
		 *
		 * @param keyStore Reference to the underlying key store,
		 *                 {@code null} if none.
		 *
		 * @return This builder.
		 */
		public Builder keyStore(final KeyStore keyStore) {

			this.ks = keyStore;
			return this;
		}


		/**
		 * Builds a new ML-DSA JWK.
		 *
		 * @return The ML-DSA JWK.
		 *
		 * @throws IllegalArgumentException If the JWK parameters are
		 *                                  invalid or inconsistent.
		 */
		public MLDSAKey build() {

			return new MLDSAKey(
				priv,
				privateData,
				pub,
				publicData,
				use,
				ops,
				alg,
				kid,
				x5u,
				x5t,
				x5t256,
				x5c,
				exp,
				nbf,
				iat,
				revocation,
				ks
			);
		}
	}


	/**
	 * Creates a new ML-DSA JWK from the specified key pair.
	 *
	 * @param keyPair The ML-DSA key pair. Must not be {@code null}.
	 */
	public MLDSAKey(final KeyPair keyPair) {

		this(keyPair.getPrivate(), keyPair.getPublic());
	}


	/**
	 * Creates a new private ML-DSA JWK from the specified keys.
	 *
	 * @param privateKey The ML-DSA private key. Must not be {@code null}.
	 * @param publicKey  The ML-DSA public key. Must not be {@code null}.
	 */
	public MLDSAKey(final PrivateKey privateKey, final PublicKey publicKey) {

		this(
                        Objects.requireNonNull(privateKey),
                        null,
                        Objects.requireNonNull(publicKey),
                        null,
                        KeyUse.SIGNATURE,
                        KEY_OPS_SIGN,
                        inferAndValidateJWSAlgorithmForMLDSA(privateKey, publicKey),
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
		);
	}


	/**
	 * Creates a new public ML-DSA JWK from the specified key.
	 *
	 * @param publicKey The ML-DSA public key. Must not be {@code null}.
	 */
	public MLDSAKey(final PublicKey publicKey) {

		this(
                        null,
                        null,
                        Objects.requireNonNull(publicKey),
                        null,
                        KeyUse.SIGNATURE,
                        KEY_OPS_VERIFY,
                        inferJWSAlgorithmForMLDSAOrThrow(publicKey),
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
		);
	}


	private MLDSAKey(final PrivateKey privateKey,
			 final byte[] privateData,
			 final PublicKey publicKey,
			 final byte[] publicData,
			 final KeyUse keyUse,
			 final Set<KeyOperation> keyOps,
			 final JWSAlgorithm jwsAlgorithm,
			 final String keyId,
			 final URI x509CertURL,
			 final Base64URL x509CertThumbprint,
			 final Base64URL x509CertSHA256Thumbprint,
			 final List<Base64> x509CertChain,
			 final Date expirationTime,
			 final Date notBeforeTime,
			 final Date issueTime,
		final KeyRevocation keyRevocation,
		final KeyStore keyStore) {

		super(
			keyUse,
			keyOps,
			Objects.requireNonNull(jwsAlgorithm, "mlDsaJwsAlgorithm"),
			keyId,
			x509CertURL,
			x509CertThumbprint,
			x509CertSHA256Thumbprint,
			x509CertChain,
			expirationTime,
			notBeforeTime,
			issueTime,
			keyRevocation,
			keyStore
		);

		this.privateKey = privateKey;
		this.privateData = privateData != null ? Arrays.copyOf(privateData, privateData.length) : null;

		if (publicData == null && publicKey == null) {
			throw new IllegalArgumentException("ML-DSA keys require a public key representation");
		}

		this.publicKey = publicKey;
		this.publicData = publicData != null ? Arrays.copyOf(publicData, publicData.length) : null;

		if (getParsedX509CertChain() != null) {
			ensureMatches(getParsedX509CertChain());
		}
	}


	@Override
	public boolean isPrivate() {

		return privateKey != null || privateData != null;
	}


	@Override
	public PublicKey toPublicKey()
		throws JOSEException {

		return toPublicKey(null);
	}


	/**
	 * Returns the public key using the specified JCA provider.
	 *
	 * @param provider The provider, {@code null} to use BouncyCastle.
         *
	 * @return The public key.
         *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	public PublicKey toPublicKey(final Provider provider)
		throws JOSEException {

		return toMLDSAPublicKey(provider);
	}


	@Override
	public PrivateKey toPrivateKey()
		throws JOSEException {

		return toPrivateKey(null);
	}


	/**
	 * Returns the private key using the specified JCA provider. A
	 * non-exportable private key is returned as-is.
	 *
	 * @param provider The provider, {@code null} to use BouncyCastle.
         *
	 * @return The private key, or {@code null} for a public-only JWK.
         *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	public PrivateKey toPrivateKey(final Provider provider)
		throws JOSEException {

		if (! isPrivate()) {
			return null;
		}

		if (privateData == null && privateKey != null && privateKey.getEncoded() == null) {
			return privateKey;
		}

		return toMLDSAPrivateKey(provider);
	}


	@Override
	public KeyPair toKeyPair()
		throws JOSEException {

		return toKeyPair(null);
	}


	/**
	 * Returns the ML-DSA key pair using the specified JCA provider. A
	 * non-exportable private key is returned as-is.
	 *
	 * @param provider The JCA provider, {@code null} to use BouncyCastle.
	 *
	 * @return The key pair, with a {@code null} private key for a public-only
	 *         JWK.
	 *
	 * @throws JOSEException If a key cannot be obtained.
	 */
	public KeyPair toKeyPair(final Provider provider)
		throws JOSEException {

		return new KeyPair(toPublicKey(provider), toPrivateKey(provider));
	}


	@Override
	public boolean matches(final X509Certificate cert) {

		try {
			return Arrays.equals(publicDataBytes(), extractPublicData(cert.getPublicKey()));
		} catch (IllegalStateException e) {
			return false;
		}
	}


	private void ensureMatches(final List<X509Certificate> chain) {

		if (chain == null) {
			return;
		}

		if (! matches(chain.get(0))) {
			throw new IllegalArgumentException("The public subject key info of the first X.509 certificate in the chain must match the JWK type and public parameters");
		}
	}


	@SuppressWarnings("deprecation")
	@Override
	public MLDSAKey toPublicJWK() {

		return new MLDSAKey(
			null,
			null,
			publicKey,
			publicData,
			getKeyUse(),
			getKeyOperations(),
			(JWSAlgorithm)getAlgorithm(),
			getKeyID(),
			getX509CertURL(),
			getX509CertThumbprint(),
			getX509CertSHA256Thumbprint(),
			getX509CertChain(),
			getExpirationTime(),
			getNotBeforeTime(),
			getIssueTime(),
			getKeyRevocation(),
			getKeyStore()
		);
	}


	@SuppressWarnings("deprecation")
	@Override
	public MLDSAKey toRevokedJWK(final KeyRevocation keyRevocation) {

		if (getKeyRevocation() != null) {
			throw new IllegalStateException("Already revoked");
		}

		return new MLDSAKey(
			privateKey,
			privateData,
			publicKey,
			publicData,
			getKeyUse(),
			getKeyOperations(),
			(JWSAlgorithm)getAlgorithm(),
			getKeyID(),
			getX509CertURL(),
			getX509CertThumbprint(),
			getX509CertSHA256Thumbprint(),
			getX509CertChain(),
			getExpirationTime(),
			getNotBeforeTime(),
			getIssueTime(),
			Objects.requireNonNull(keyRevocation, "keyRevocation"),
			getKeyStore()
		);
	}


	@Override
	public int size() {

		return ByteUtils.bitLength(publicDataBytes());
	}



	/**
	 * Returns the ML-DSA private key.
	 *
	 * @param provider The JCA provider to use, {@code null} to use
	 *                 BouncyCastle.
	 *
	 * @return The ML-DSA private key.
	 *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	private MLDSAPrivateKey toMLDSAPrivateKey(final Provider provider)
		throws JOSEException {

		PrivateKey mldsaPrivateKey = privateKey;
		if (provider == null && mldsaPrivateKey instanceof MLDSAPrivateKey) {
			return (MLDSAPrivateKey)mldsaPrivateKey;
		}

		Provider jcaProvider = resolveJCAProvider(provider);

		try {
			KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA", jcaProvider);

			if (mldsaPrivateKey != null) {
				byte[] encoded = mldsaPrivateKey.getEncoded();

				if (encoded != null && encoded.length > 0) {
					// Generic JCA keys can still carry a valid ML-DSA PKCS#8 encoding
					// even if they do not expose the BC-specific MLDSAPrivateKey
					// interface. Prefer that canonical encoding when rehydrating such
					// wrapped / provider-agnostic keys.
					mldsaPrivateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
				}
			}

			if (mldsaPrivateKey == null) {
				byte[] privateKeyData = Objects.requireNonNull(
					privateDataBytes(),
					"ML-DSA private key material is required for signing"
				);

				mldsaPrivateKey = keyFactory.generatePrivate(
					new MLDSAPrivateKeySpec(mldsaParameterSpec(), privateKeyData, publicDataBytes())
				);
			}

			if (mldsaPrivateKey instanceof MLDSAPrivateKey) {
				if (provider == null) {
					privateKey = mldsaPrivateKey;
				}

				return (MLDSAPrivateKey)mldsaPrivateKey;
			}

			throw new JOSEException(
				"Provider returned unsupported ML-DSA private key implementation: " +
					mldsaPrivateKey.getClass().getName()
			);

		} catch (InvalidKeySpecException | NoSuchAlgorithmException e) {
			throw new JOSEException(e);
		}
	}




	/**
	 * Returns the ML-DSA public key.
	 *
	 * @param provider The JCA provider to use, {@code null} to use
	 *                 BouncyCastle.
	 *
	 * @return The ML-DSA public key.
	 *
	 * @throws JOSEException If the key cannot be obtained.
	 */
	private MLDSAPublicKey toMLDSAPublicKey(final Provider provider)
		throws JOSEException {

		PublicKey mldsaPublicKey = publicKey;
		if (provider == null && mldsaPublicKey instanceof MLDSAPublicKey) {
			return (MLDSAPublicKey)mldsaPublicKey;
		}

		Provider jcaProvider = resolveJCAProvider(provider);

		try {
			KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA", jcaProvider);

			if (mldsaPublicKey != null) {
				byte[] encoded = mldsaPublicKey.getEncoded();

				if (encoded != null && encoded.length > 0) {
					// Same rationale as the private-key branch above: generic /
					// wrapped JCA keys should still round-trip via their canonical
					// X.509 SubjectPublicKeyInfo encoding.
					mldsaPublicKey = keyFactory.generatePublic(new X509EncodedKeySpec(encoded));
				}
			}

			if (mldsaPublicKey == null) {
				mldsaPublicKey = keyFactory.generatePublic(
					new MLDSAPublicKeySpec(mldsaParameterSpec(), publicDataBytes())
				);
			}

			if (mldsaPublicKey instanceof MLDSAPublicKey) {
				if (provider == null) {
					publicKey = mldsaPublicKey;
				}

				return (MLDSAPublicKey)mldsaPublicKey;
			}

			throw new JOSEException(
				"Provider returned unsupported ML-DSA public key implementation: " +
					mldsaPublicKey.getClass().getName()
			);

		} catch (InvalidKeySpecException | NoSuchAlgorithmException e) {
			throw new JOSEException(e);
		}
	}


	/**
	 * Returns the ML-DSA parameter specification.
	 *
	 * @return The ML-DSA parameter specification.
	 *
	 * @throws JOSEException If the algorithm is unsupported.
	 */
	private MLDSAParameterSpec mldsaParameterSpec()
		throws JOSEException {

		String name = getAlgorithm().getName();

		if (JWSAlgorithm.ML_DSA_44.getName().equals(name)) {
			return MLDSAParameterSpec.ml_dsa_44;
		}

		if (JWSAlgorithm.ML_DSA_65.getName().equals(name)) {
			return MLDSAParameterSpec.ml_dsa_65;
		}

		if (JWSAlgorithm.ML_DSA_87.getName().equals(name)) {
			return MLDSAParameterSpec.ml_dsa_87;
		}

		throw new JOSEException("Unsupported JWS algorithm: " + getAlgorithm().getName());
	}


	/**
	 * Parses an ML-DSA JWK from the specified string.
	 *
	 * @param s The JSON object string to parse. Must not be {@code null}.
	 *
	 * @return The ML-DSA JWK.
	 *
	 * @throws ParseException If the string couldn't be parsed to an ML-DSA
	 *                        JWK.
	 */
	public static MLDSAKey parse(final String s)
		throws ParseException {

		return parse(JSONObjectUtils.parse(s));
	}


	/**
	 * Parses an ML-DSA JWK from the specified JSON object representation.
	 *
	 * @param jsonObject The JSON object to parse. Must not be {@code null}.
	 *
	 * @return The ML-DSA JWK.
	 *
	 * @throws ParseException If the JSON object couldn't be parsed to an
	 *                        ML-DSA JWK.
	 */
	public static MLDSAKey parse(final Map<String, Object> jsonObject)
		throws ParseException {

		String keyType = JSONObjectUtils.getString(jsonObject, "kty");

		if (! KEY_TYPE.getValue().equals(keyType) && ! LEGACY_KEY_TYPE.getValue().equals(keyType)) {
			throw new ParseException(
				String.format(
					"The key type kty must be %s or legacy %s",
					KEY_TYPE.getValue(),
					LEGACY_KEY_TYPE.getValue()
				),
				0
			);
		}

		JWSAlgorithm algorithm = parseAlgorithmOrThrow(jsonObject);
		Base64URL publicData = JSONObjectUtils.getBase64URL(jsonObject, PUBLIC_KEY_PARAMETER);

		if (publicData == null) {
			throw new ParseException("Missing public key \"" + PUBLIC_KEY_PARAMETER + "\" parameter", 0);
		}

		Base64URL privateData = JSONObjectUtils.getBase64URL(jsonObject, PRIVATE_KEY_PARAMETER);

		return new MLDSAKey(
			null,
			privateData == null ? null : privateData.decode(),
			null,
			publicData.decode(),
			JWKMetadata.parseKeyUse(jsonObject),
			JWKMetadata.parseKeyOperations(jsonObject),
			algorithm,
			JSONObjectUtils.getString(jsonObject, "kid"),
			JSONObjectUtils.getURI(jsonObject, "x5u"),
			JSONObjectUtils.getBase64URL(jsonObject, "x5t"),
			JSONObjectUtils.getBase64URL(jsonObject, "x5t#S256"),
			JWKMetadata.parseX509CertChain(jsonObject),
			JSONObjectUtils.getEpochSecondAsDate(jsonObject, "exp"),
			JSONObjectUtils.getEpochSecondAsDate(jsonObject, "nbf"),
			JSONObjectUtils.getEpochSecondAsDate(jsonObject, "iat"),
			JWKMetadata.parseKeyRevocation(jsonObject),
			null
		);
	}


	/**
	 * Parses a public ML-DSA JWK from the specified X.509 certificate. The
	 * subject public key determines the JWK, independently of the
	 * certificate signature algorithm.
	 *
	 * <p><strong>Important:</strong> Neither the X.509 certificate nor its
	 * signature is validated!
	 *
	 * <p>Sets the following JWK parameters:
	 *
	 * <ul>
	 *     <li>The ML-DSA algorithm from the subject public key.
	 *     <li>The JWK use inferred by {@link KeyUse#from}.
	 *     <li>The JWK ID from the X.509 serial number (in base 10).
	 *     <li>The JWK X.509 certificate chain (this certificate only).
	 *     <li>The JWK X.509 certificate SHA-256 thumbprint.
	 *     <li>The certificate validity dates as expiration and not-before
	 *         times.
	 * </ul>
	 *
	 * @param cert The X.509 certificate. Must not be {@code null}.
	 *
	 * @return The public ML-DSA JWK.
	 *
	 * @throws JOSEException If parsing failed.
	 */
	public static MLDSAKey parse(final X509Certificate cert)
		throws JOSEException {

		MLDSAKey key = parseIfMLDSA(cert, cert.getPublicKey());
		if (key == null) {
			throw new JOSEException("The public key of the X.509 certificate is not ML-DSA");
		}
		return key;
	}


	/**
	 * Parses an ML-DSA JWK using the subject public key already obtained
	 * from the certificate.
	 *
	 * @param cert      The X.509 certificate.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public ML-DSA JWK, or {@code null} if the public key's
	 *         ML-DSA algorithm cannot be determined.
	 *
	 * @throws JOSEException If parsing a recognised ML-DSA key failed.
	 */
	static MLDSAKey parseIfMLDSA(final X509Certificate cert, final PublicKey publicKey)
		throws JOSEException {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(publicKey);
		return alg == null ? null : parse(cert, publicKey, alg);
	}


	private static MLDSAKey parse(final X509Certificate cert,
				      final PublicKey publicKey,
				      final JWSAlgorithm algorithm)
		throws JOSEException {

		try {
			MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
			byte[] certificateBytes = cert.getEncoded();

			return new Builder(publicKey, algorithm)
				.keyUse(KeyUse.from(cert))
				.keyID(cert.getSerialNumber().toString(10))
				.x509CertChain(Collections.singletonList(Base64.encode(certificateBytes)))
				.x509CertSHA256Thumbprint(Base64URL.encode(sha256.digest(certificateBytes)))
				.expirationTime(cert.getNotAfter())
				.notBeforeTime(cert.getNotBefore())
				.build();

		} catch (NoSuchAlgorithmException e) {
			throw new JOSEException("Couldn't compute x5t#S256 parameter: " + e.getMessage(), e);
		} catch (CertificateEncodingException e) {
			throw new JOSEException("Couldn't encode x5c parameter: " + e.getMessage(), e);
		} catch (RuntimeException e) {
			throw new JOSEException("Couldn't parse X.509 certificate: " + e.getMessage(), e);
		}
	}


	/**
	 * Loads a public / private ML-DSA JWK from the specified JCA key
	 * store. Requires BouncyCastle.
	 *
	 * <p><strong>Important:</strong> The X.509 certificate is not
	 * validated!
	 *
	 * @param keyStore The key store. Must not be {@code null}.
	 * @param alias    The alias. Must not be {@code null}.
	 * @param pin      The pin to unlock the private key if any, empty or
	 *                 {@code null} if not required.
	 *
	 * @return The public / private ML-DSA JWK, {@code null} if no key with
	 *         the specified alias was found.
	 *
	 * @throws KeyStoreException On a key store exception.
	 * @throws JOSEException     If ML-DSA key loading failed.
	 */
	public static MLDSAKey load(final KeyStore keyStore,
				    final String alias,
				    final char[] pin)
		throws KeyStoreException, JOSEException {

		Certificate cert = keyStore.getCertificate(alias);

		if (! (cert instanceof X509Certificate)) {
			return null;
		}

		MLDSAKey key = loadIfMLDSA(keyStore, alias, pin, (X509Certificate)cert, cert.getPublicKey());
		if (key == null) {
			throw new JOSEException("Couldn't load ML-DSA JWK: The key algorithm is not ML-DSA");
		}
		return key;
	}


	/**
	 * Loads an ML-DSA JWK using the certificate and subject public key
	 * already obtained for the alias. Retrieves the private key only
	 * after recognising the public key's ML-DSA algorithm.
	 *
	 * @param keyStore  The key store.
	 * @param alias     The key store alias.
	 * @param pin       The PIN to unlock the private key, if required.
	 * @param cert      The X.509 certificate for the alias.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public or private ML-DSA JWK, or {@code null} if the
	 *         public key's ML-DSA algorithm cannot be determined.
	 *
	 * @throws KeyStoreException On a key store exception.
	 * @throws JOSEException     If loading a recognised ML-DSA key failed.
	 */
	static MLDSAKey loadIfMLDSA(final KeyStore keyStore,
				   final String alias,
				   final char[] pin,
				   final X509Certificate cert,
				   final PublicKey publicKey)
		throws KeyStoreException, JOSEException {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(publicKey);
		return alg == null ? null : load(keyStore, alias, pin, cert, publicKey, alg);
	}


	/**
	 * Loads an ML-DSA JWK for single-alias dispatch after RSA and EC have
	 * been ruled out. Reports an unsupported public key algorithm as a
	 * loading error.
	 *
	 * @param keyStore  The key store.
	 * @param alias     The key store alias.
	 * @param pin       The PIN to unlock the private key, if required.
	 * @param cert      The certificate already obtained for the alias.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public or private ML-DSA JWK, or {@code null} if a
	 *         recognised ML-DSA public key has a non-X.509 certificate.
	 *
	 * @throws KeyStoreException On a key store exception.
	 * @throws JOSEException     If the public key's ML-DSA algorithm cannot
	 *                           be determined or key loading failed.
	 */
	static MLDSAKey loadMLDSAOrReject(final KeyStore keyStore,
                                          final String alias,
                                          final char[] pin,
                                          final Certificate cert,
                                          final PublicKey publicKey)
		throws KeyStoreException, JOSEException {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(publicKey);
		if (alg == null) {
			throw new JOSEException("Unsupported public key algorithm: " + publicKey.getAlgorithm());
		}
		if (! (cert instanceof X509Certificate)) {
			return null;
		}
		return load(keyStore, alias, pin, (X509Certificate)cert, publicKey, alg);
	}


	private static MLDSAKey load(final KeyStore keyStore,
				     final String alias,
				     final char[] pin,
				     final X509Certificate cert,
				     final PublicKey publicKey,
				     final JWSAlgorithm algorithm)
		throws KeyStoreException, JOSEException {

		Builder builder = new Builder(parse(cert, publicKey, algorithm))
			.keyID(alias)
			.keyStore(keyStore);

		Key key;
		try {
			key = keyStore.getKey(alias, pin);
		} catch (UnrecoverableKeyException | NoSuchAlgorithmException e) {
			throw new JOSEException("Couldn't retrieve private ML-DSA key (bad pin?): " + e.getMessage(), e);
		}

		if (key instanceof PrivateKey) {
			PrivateKey privateKey = (PrivateKey)key;
			JWSAlgorithm privateAlg = inferJWSAlgorithmForMLDSA(privateKey);
			if (privateAlg != null) {
				try {
					builder.privateKey(privateKey, privateAlg);
				} catch (IllegalArgumentException e) {
					throw new JOSEException("Couldn't load ML-DSA JWK: " + e.getMessage(), e);
				}
				ensurePrivateKeyMatchesPublicKey(privateKey, publicKey, algorithm, keyStore.getProvider());
			}
		}

		return builder.build();
	}


	/**
	 * Creates an ML-DSA JWK from the public key and optional private key.
	 * The public key determines the ML-DSA algorithm. If a private key is
	 * supplied, its algorithm must match the public key's algorithm.
	 *
	 * @param publicKey  The public key.
	 * @param privateKey The private key, or {@code null} for a public JWK.
	 *
	 * @return The public or private ML-DSA JWK, or {@code null} if the
	 *         public key's ML-DSA algorithm cannot be determined.
	 *
	 * @throws JOSEException If construction failed for a recognised
	 *                       ML-DSA public key.
	 */
	static MLDSAKey fromKeysIfMLDSA(final PublicKey publicKey, final PrivateKey privateKey)
		throws JOSEException {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(publicKey);
		if (alg == null) {
			return null;
		}

		try {
			JWSAlgorithm privateAlg = privateKey == null ? null : inferJWSAlgorithmForMLDSAOrThrow(privateKey);
			return new Builder(publicKey, alg).privateKey(privateKey, privateAlg).build();
		} catch (IllegalArgumentException e) {
			throw new JOSEException("Invalid " + KeyType.AKP.getValue() + " key: " + e.getMessage(), e);
		}
	}


	@Override
	public boolean equals(final Object o) {

		if (this == o) {
			return true;
		}

		if (! (o instanceof MLDSAKey)) {
			return false;
		}

		MLDSAKey that = (MLDSAKey)o;
		if (! super.equals(o) || ! Arrays.equals(publicDataBytes(), that.publicDataBytes())) {
			return false;
		}

		boolean opaque = privateData == null && privateKey != null && privateKey.getEncoded() == null;
		boolean thatOpaque = that.privateData == null && that.privateKey != null && that.privateKey.getEncoded() == null;
		if (opaque || thatOpaque) {
			// Opaque private material can only be compared by handle identity.
			return opaque && thatOpaque && privateKey == that.privateKey;
		}

		return Arrays.equals(privateDataBytes(), that.privateDataBytes());
	}


	@Override
	public int hashCode() {

		// Avoid private-key extraction and remain stable across lazy conversion.
		return Objects.hash(
                        super.hashCode(),
                        Arrays.hashCode(publicDataBytes()),
                        isPrivate());
	}


	private static JWSAlgorithm inferJWSAlgorithmForMLDSA(final Key key) {

		if (key == null) {
			return null;
		}
		JWSAlgorithm alg = algorithmFromName(key.getAlgorithm());

		if (alg != null) {
			return alg;
		}

		byte[] encoded = key.getEncoded();

		if (encoded == null || encoded.length == 0) {
			return null;
		}

		try {
			ASN1ObjectIdentifier oid =
				key instanceof PrivateKey ?
					PrivateKeyInfo.getInstance(encoded).getPrivateKeyAlgorithm().getAlgorithm() :
					SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm().getAlgorithm();

			return algorithmFromOid(oid);

		} catch (Exception e) {
			return null;
		}
	}


	private static JWSAlgorithm inferJWSAlgorithmForMLDSAOrThrow(final PrivateKey privateKey) {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(Objects.requireNonNull(privateKey, "privateKey"));

		if (alg == null) {
			throw new IllegalArgumentException("Invalid ML-DSA private key");
		}

		return alg;
	}


	private static JWSAlgorithm inferJWSAlgorithmForMLDSAOrThrow(final PublicKey publicKey) {

		JWSAlgorithm alg = inferJWSAlgorithmForMLDSA(Objects.requireNonNull(publicKey, "publicKey"));

		if (alg == null) {
			throw new IllegalArgumentException("Invalid ML-DSA public key");
		}

		return alg;
	}


	private static JWSAlgorithm inferAndValidateJWSAlgorithmForMLDSA(final PrivateKey privateKey,
                                                                         final PublicKey publicKey) {

		JWSAlgorithm privateAlg = inferJWSAlgorithmForMLDSAOrThrow(privateKey);
		JWSAlgorithm publicAlg = inferJWSAlgorithmForMLDSAOrThrow(publicKey);
		validateKeyPairAlgorithms(privateAlg, publicAlg);
		return privateAlg;
	}


	private static void validateKeyPairAlgorithms(final JWSAlgorithm privateAlgorithm,
						      final JWSAlgorithm publicAlgorithm) {

		if (! privateAlgorithm.equals(publicAlgorithm)) {
			throw new IllegalArgumentException(
				String.format(
					"ML-DSA key pair algorithm mismatch: private=%s public=%s",
					privateAlgorithm.getName(),
					publicAlgorithm.getName()
				)
			);
		}
	}


	private static void ensurePrivateKeyMatchesPublicKey(final PrivateKey privateKey,
                                                             final PublicKey publicKey,
                                                             final JWSAlgorithm algorithm,
                                                             final Provider provider)
		throws JOSEException {

		MLDSAKey key = new Builder(publicKey, algorithm).privateKey(privateKey, algorithm).build();

		try {
			Signature signer = MLDSA.getSignerAndVerifier(algorithm, provider);
			signer.initSign(key.toPrivateKey(provider));
			signer.update(KEY_PAIR_VALIDATION_INPUT);
			byte[] signature = signer.sign();

			Signature verifier = MLDSA.getSignerAndVerifier(algorithm, null);
			verifier.initVerify(key.toPublicKey());
			verifier.update(KEY_PAIR_VALIDATION_INPUT);

			if (! verifier.verify(signature)) {
				throw new JOSEException("Couldn't load ML-DSA JWK: The private key doesn't match the public X.509 certificate");
			}

		} catch (GeneralSecurityException e) {
			throw new JOSEException("Couldn't load ML-DSA JWK: " + e.getMessage(), e);
		}
	}


	@Override
	public Base64URL getPub() {

		return Base64URL.encode(publicDataBytes());
	}


	private byte[] publicDataBytes() {

		byte[] data = publicData;

		if (data == null) {
			data = extractPublicData(publicKey);
			publicData = data;
		}

		return data;
	}


	@Override
	public Base64URL getPriv() {

		byte[] data = privateDataBytes();

		if (data != null) {
			return Base64URL.encode(data);
		}

		return null;
	}


	private byte[] privateDataBytes() {

		byte[] data = privateData;

		if (data == null && privateKey != null) {
			data = extractPrivateData(privateKey);
			privateData = data;
		}

		return data;
	}


	private static byte[] extractPublicData(final PublicKey publicKey) {

		if (publicKey instanceof MLDSAPublicKey) {
			return ((MLDSAPublicKey)publicKey).getPublicData();
		}

		try {
			return SubjectPublicKeyInfo.getInstance(
				Objects.requireNonNull(publicKey.getEncoded(), "publicKey.encoded")
			).getPublicKeyData().getOctets();

		} catch (Exception e) {
			throw new IllegalStateException("Unable to extract ML-DSA public key bytes", e);
		}
	}


	private static byte[] extractPrivateData(final PrivateKey privateKey) {

		if (privateKey instanceof MLDSAPrivateKey) {
			return ((MLDSAPrivateKey)privateKey).getPrivateData();
		}

		try {
			return PrivateKeyInfo.getInstance(
				Objects.requireNonNull(privateKey.getEncoded(), "privateKey.encoded")
			).getPrivateKey().getOctets();

		} catch (Exception e) {
			throw new IllegalStateException("Unable to extract ML-DSA private key bytes", e);
		}
	}


	private static JWSAlgorithm parseAlgorithmOrThrow(final Map<String, Object> jsonObject)
		throws ParseException {

		String algorithmName = JSONObjectUtils.getString(jsonObject, "alg");
		JWSAlgorithm alg = algorithmFromName(algorithmName);

		if (alg == null) {
			throw new ParseException("Unsupported ML-DSA JWS algorithm: " + algorithmName, 0);
		}

		return alg;
	}

	private static JWSAlgorithm algorithmFromName(final String alg) {

		if (alg == null) {
			return null;
		}

		if (JWSAlgorithm.ML_DSA_44.getName().equals(alg)) {
			return JWSAlgorithm.ML_DSA_44;
		}

		if (JWSAlgorithm.ML_DSA_65.getName().equals(alg)) {
			return JWSAlgorithm.ML_DSA_65;
		}

		if (JWSAlgorithm.ML_DSA_87.getName().equals(alg)) {
			return JWSAlgorithm.ML_DSA_87;
		}

		return null;
	}


	private static JWSAlgorithm algorithmFromOid(final ASN1ObjectIdentifier oid) {

		if (oid == null) {
			return null;
		}

		if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_44)) {
			return JWSAlgorithm.ML_DSA_44;
		}

		if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_65)) {
			return JWSAlgorithm.ML_DSA_65;
		}

		if (oid.equals(NISTObjectIdentifiers.id_ml_dsa_87)) {
			return JWSAlgorithm.ML_DSA_87;
		}

		if (oid.equals(BCObjectIdentifiers.dilithium2)) {
			return JWSAlgorithm.ML_DSA_44;
		}

		if (oid.equals(BCObjectIdentifiers.dilithium3)) {
			return JWSAlgorithm.ML_DSA_65;
		}

		if (oid.equals(BCObjectIdentifiers.dilithium5)) {
			return JWSAlgorithm.ML_DSA_87;
		}

		return null;
	}


	private static Provider resolveJCAProvider(final Provider provider) {

		return provider != null ? provider : BouncyCastleProviderSingleton.getInstance();
	}
}
