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


import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.ByteUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.*;


/**
 * {@link KeyType#OKP Octet key pair} JSON Web Key (JWK), used to represent
 * Edwards-curve keys. This class is immutable.
 *
 * <p>Supported curves:
 *
 * <ul>
 *     <li>{@link Curve#Ed25519 Ed25519}
 *     <li>{@link Curve#Ed448 Ed448}
 *     <li>{@link Curve#X25519 X25519}
 *     <li>{@link Curve#X448 X448}
 * </ul>
 *
 * <p>Example JSON object representation of a public OKP JWK:
 *
 * <pre>
 * {
 *   "kty" : "OKP",
 *   "crv" : "Ed25519",
 *   "x"   : "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
 *   "use" : "sig",
 *   "kid" : "1"
 * }
 * </pre>
 *
 * <p>Example JSON object representation of a private OKP JWK:
 *
 * <pre>
 * {
 *   "kty" : "OKP",
 *   "crv" : "Ed25519",
 *   "x"   : "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
 *   "d"   : "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
 *   "use" : "sig",
 *   "kid" : "1"
 * }
 * </pre>
 *
 * <p>Use the builder to create a new OKP JWK:
 *
 * <pre>
 * OctetKeyPair key = new OctetKeyPair.Builder(Curve.Ed25519, x)
 * 	.keyUse(KeyUse.SIGNATURE)
 * 	.keyID("1")
 * 	.build();
 * </pre>
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-12-07
 */
@Immutable
public class OctetKeyPair extends JWK implements AsymmetricJWK, CurveBasedJWK {
	
	
	private static final long serialVersionUID = 1L;
	
	
	/**
	 * Supported Edwards curves.
	 */
	public static final Set<Curve> SUPPORTED_CURVES = Collections.unmodifiableSet(
		new HashSet<>(Arrays.asList(Curve.Ed25519, Curve.Ed448, Curve.X25519, Curve.X448))
	);
	
	
	/**
	 * Builder for constructing Octet Key Pair JWKs.
	 *
	 * <p>Example usage:
	 *
	 * <pre>
	 * OctetKeyPair key = new OctetKeyPair.Builder(Curve.Ed25519, x)
	 *     .d(d)
	 *     .algorithm(JWSAlgorithm.EdDSA)
	 *     .keyID("1")
	 *     .build();
	 * </pre>
	 */
	public static class Builder {
		
		
		/**
		 * The curve name.
		 */
		private final Curve crv;
		
		
		/**
		 * The public 'x' parameter.
		 */
		private final Base64URL x;
		
		
		/**
		 * The private 'd' parameter, optional.
		 */
		private Base64URL d;


		/**
		 * The JCA private key reference, optional.
		 */
		private PrivateKey privateKey;
		
		
		/**
		 * The key use, optional.
		 */
		private KeyUse use;
		
		
		/**
		 * The key operations, optional.
		 */
		private Set<KeyOperation> ops;
		
		
		/**
		 * The intended JOSE algorithm for the key, optional.
		 */
		private Algorithm alg;
		
		
		/**
		 * The key ID, optional.
		 */
		private String kid;
		
		
		/**
		 * X.509 certificate URL, optional.
		 */
		private URI x5u;
		
		
		/**
		 * X.509 certificate SHA-1 thumbprint, optional.
		 */
		@Deprecated
		private Base64URL x5t;
		
		
		/**
		 * X.509 certificate SHA-256 thumbprint, optional.
		 */
		private Base64URL x5t256;
		
		
		/**
		 * The X.509 certificate chain, optional.
		 */
		private List<Base64> x5c;
		
		
		/**
		 * The key expiration time, optional.
		 */
		private Date exp;
		
		
		/**
		 * The key not-before time, optional.
		 */
		private Date nbf;
		
		
		/**
		 * The key issued-at time, optional.
		 */
		private Date iat;


		/**
		 * The key revocation, optional.
		 */
		private KeyRevocation revocation;
		
		
		/**
		 * Reference to the underlying key store, {@code null} if none.
		 */
		private KeyStore ks;
		
		
		/**
		 * Creates a new Octet Key Pair JWK builder.
		 *
		 * @param crv The cryptographic curve. Must not be
		 *            {@code null}.
		 * @param x   The public 'x' parameter. Must not be 
		 *            {@code null}.
		 */
		public Builder(final Curve crv, final Base64URL x) {
			
			this.crv = Objects.requireNonNull(crv, "The curve must not be null");
			this.x = Objects.requireNonNull(x, "The x coordinate must not be null");
		}
		
		
		/**
		 * Creates a new Octet Key Pair JWK builder.
		 *
		 * @param okpJWK The Octet Key Pair to start with. Must not be
		 *              {@code null}.
		 */
		public Builder(final OctetKeyPair okpJWK) {
			
			crv = okpJWK.crv;
			x = okpJWK.x;
			d = okpJWK.d;
			privateKey = okpJWK.privateKey;
			use = okpJWK.getKeyUse();
			ops = okpJWK.getKeyOperations();
			alg = okpJWK.getAlgorithm();
			kid = okpJWK.getKeyID();
			x5u = okpJWK.getX509CertURL();
			x5t = okpJWK.getX509CertThumbprint();
			x5t256 = okpJWK.getX509CertSHA256Thumbprint();
			x5c = okpJWK.getX509CertChain();
			exp = okpJWK.getExpirationTime();
			nbf = okpJWK.getNotBeforeTime();
			iat = okpJWK.getIssueTime();
			revocation = okpJWK.getKeyRevocation();
			ks = okpJWK.getKeyStore();
		}
		
		
		/**
		 * Sets the private 'd' parameter.
		 *
		 * @param d The private 'd' parameter, {@code null} if not 
		 *          specified (for a public key).
		 *
		 * @return This builder.
		 */
		public Builder d(final Base64URL d) {
			
			this.d = d;
			if (d != null) {
				privateKey = null;
			}
			return this;
		}


		/**
		 * Sets the private OKP key, typically for a key located in a
		 * PKCS#11 store that doesn't expose the private key parameters
		 * (such as a smart card or HSM).
		 *
		 * <p>A non-null reference replaces any previously supplied
                 * {@code d} value. Using a PKCS#11 key requires a compatible
                 * JCA provider.
		 *
		 * @param privateKey The private key reference, or {@code null}
                 *                   to clear the reference. The key algorithm
                 *                   must be the JWK curve name or its
                 *                   algorithm family ({@code EdDSA} or
                 *                   {@code XDH}).
		 *
		 * @return This builder.
		 */
		public Builder privateKey(final PrivateKey privateKey) {

			if (privateKey != null) {
				validatePrivateKey(crv, privateKey);
				d = null;
			}
			this.privateKey = privateKey;
			return this;
		}
		
		
		/**
		 * Sets the use ({@code use}) of the JWK.
		 *
		 * @param use The key use, {@code null} if not specified or if
		 *            the key is intended for signing as well as
		 *            encryption.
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
		 * @param ops The key operations, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder keyOperations(final Set<KeyOperation> ops) {
			
			this.ops = ops;
			return this;
		}
		
		
		/**
		 * Sets the intended JOSE algorithm ({@code alg}) for the JWK.
		 *
		 * @param alg The intended JOSE algorithm, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder algorithm(final Algorithm alg) {
			
			this.alg = alg;
			return this;
		}
		
		/**
		 * Sets the ID ({@code kid}) of the JWK. The key ID can be used
		 * to match a specific key. This can be used, for instance, to
		 * choose a key within a {@link JWKSet} during key rollover.
		 * The key ID may also correspond to a JWS/JWE {@code kid}
		 * header parameter value.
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
		 * Sets the ID ({@code kid}) of the JWK to its SHA-256 JWK
		 * thumbprint (RFC 7638). The key ID can be used to match a
		 * specific key. This can be used, for instance, to choose a
		 * key within a {@link JWKSet} during key rollover. The key ID
		 * may also correspond to a JWS/JWE {@code kid} header
		 * parameter value.
		 *
		 * @return This builder.
		 *
		 * @throws JOSEException If the SHA-256 hash algorithm is not
		 *                       supported.
		 */
		public Builder keyIDFromThumbprint()
			throws JOSEException {
			
			return keyIDFromThumbprint("SHA-256");
		}
		
		
		/**
		 * Sets the ID ({@code kid}) of the JWK to its JWK thumbprint
		 * (RFC 7638). The key ID can be used to match a specific key.
		 * This can be used, for instance, to choose a key within a
		 * {@link JWKSet} during key rollover. The key ID may also
		 * correspond to a JWS/JWE {@code kid} header parameter value.
		 *
		 * @param hashAlg The hash algorithm for the JWK thumbprint
		 *                computation. Must not be {@code null}.
		 *
		 * @return This builder.
		 *
		 * @throws JOSEException If the hash algorithm is not
		 *                       supported.
		 */
		public Builder keyIDFromThumbprint(final String hashAlg)
			throws JOSEException {
			
			// Put mandatory params in sorted order
			LinkedHashMap<String,String> requiredParams = new LinkedHashMap<>();
			requiredParams.put(JWKParameterNames.OKP_SUBTYPE, crv.toString());
			requiredParams.put(JWKParameterNames.KEY_TYPE, KeyType.OKP.getValue());
			requiredParams.put(JWKParameterNames.OKP_PUBLIC_KEY, x.toString());
			this.kid = ThumbprintUtils.compute(hashAlg, requiredParams).toString();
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
		 *
		 * @param x5c The X.509 certificate chain as a unmodifiable
		 *            list, {@code null} if not specified.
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
		 * Builds a new Octet Key Pair JWK.
		 *
		 * @return The Octet Key Pair JWK.
		 *
		 * @throws IllegalStateException If the JWK parameters were
		 *                               inconsistently specified.
		 */
		public OctetKeyPair build() {
			
			try {
				return new OctetKeyPair(crv, x, d, privateKey,
                                                        use, ops, alg, kid,
                                                        x5u, x5t, x5t256, x5c,
                                                        exp, nbf, iat, revocation,
                                                        ks);
				
			} catch (IllegalArgumentException e) {
				throw new IllegalStateException(e.getMessage(), e);
			}
		}
	}
	
	
	/**
	 * The curve name.
	 */
	private final Curve crv;
	
	
	/**
	 * The public 'x' parameter.
	 */
	private final Base64URL x;


	/**
	 * The public 'x' parameter, decoded from Base64.
	 * Cached for performance and to reduce the risk of side channel attacks
	 * against the Base64 decoding procedure.
	 */
	private final byte[] decodedX;


	/**
	 * The private 'd' parameter.
	 */
	private final Base64URL d;


	/**
	 * The private 'd' parameter, decoded from Base64.
	 * Cached for performance and to reduce the risk of side channel attacks
	 * against the Base64 decoding procedure.
	 */
	private final byte[] decodedD;


	/**
	 * The JCA private key reference, or {@code null}.
	 */
	private final PrivateKey privateKey;


	/**
	 * Creates a new public Octet Key Pair JSON Web Key (JWK) with the
	 * specified parameters.
	 *
	 * @param crv    The cryptographic curve. Must not be {@code null}.
	 * @param x      The public 'x' parameter. Must not be {@code null}.
	 * @param use    The key use, {@code null} if not specified or if the
	 *               key is intended for signing as well as encryption.
	 * @param ops    The key operations, {@code null} if not specified.
	 * @param alg    The intended JOSE algorithm for the key, {@code null}
	 *               if not specified.
	 * @param kid    The key ID, {@code null} if not specified.
	 * @param x5u    The X.509 certificate URL, {@code null} if not
	 *               specified.
	 * @param x5t    The X.509 certificate SHA-1 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5t256 The X.509 certificate SHA-256 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5c    The X.509 certificate chain, {@code null} if not
	 *               specified.
	 * @param ks     Reference to the underlying key store, {@code null} if
	 *               not specified.
	 */
	@Deprecated
	public OctetKeyPair(final Curve crv, final Base64URL x,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final KeyStore ks) {
		
		this(crv, x, use, ops, alg, kid, x5u, x5t, x5t256, x5c, null, null, null, ks);
	}
	
	
	/**
	 * Creates a new public / private Octet Key Pair JSON Web Key (JWK)
	 * with the specified parameters.
	 *
	 * @param crv    The cryptographic curve. Must not be {@code null}.
	 * @param x      The public 'x' parameter. Must not be {@code null}.
	 * @param d      The private 'd' parameter. Must not be {@code null}.
	 * @param use    The key use, {@code null} if not specified or if the
	 *               key is intended for signing as well as encryption.
	 * @param ops    The key operations, {@code null} if not specified.
	 * @param alg    The intended JOSE algorithm for the key, {@code null}
	 *               if not specified.
	 * @param kid    The key ID, {@code null} if not specified.
	 * @param x5u    The X.509 certificate URL, {@code null} if not
	 *               specified.
	 * @param x5t    The X.509 certificate SHA-1 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5t256 The X.509 certificate SHA-256 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5c    The X.509 certificate chain, {@code null} if not
	 *               specified.
	 * @param ks     Reference to the underlying key store, {@code null} if
	 *               not specified.
	 */
	@Deprecated
	public OctetKeyPair(final Curve crv, final Base64URL x, final Base64URL d,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final KeyStore ks) {
		
		this(crv, x, d, use, ops, alg, kid, x5u, x5t, x5t256, x5c, null, null, null, ks);
	}


	/**
	 * Creates a new public Octet Key Pair JSON Web Key (JWK) with the
	 * specified parameters.
	 *
	 * @param crv    The cryptographic curve. Must not be {@code null}.
	 * @param x      The public 'x' parameter. Must not be {@code null}.
	 * @param use    The key use, {@code null} if not specified or if the
	 *               key is intended for signing as well as encryption.
	 * @param ops    The key operations, {@code null} if not specified.
	 * @param alg    The intended JOSE algorithm for the key, {@code null}
	 *               if not specified.
	 * @param kid    The key ID, {@code null} if not specified.
	 * @param x5u    The X.509 certificate URL, {@code null} if not
	 *               specified.
	 * @param x5t    The X.509 certificate SHA-1 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5t256 The X.509 certificate SHA-256 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5c    The X.509 certificate chain, {@code null} if not
	 *               specified.
	 * @param exp    The key expiration time, {@code null} if not
	 *               specified.
	 * @param nbf    The key not-before time, {@code null} if not
	 *               specified.
	 * @param iat    The key issued-at time, {@code null} if not specified.
	 * @param ks     Reference to the underlying key store, {@code null} if
	 *               not specified.
	 */
	@Deprecated
	public OctetKeyPair(final Curve crv, final Base64URL x,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final Date exp, final Date nbf, final Date iat,
			    final KeyStore ks) {
		
		this(crv, x, use, ops, alg, kid, x5u, x5t, x5t256, x5c, exp, nbf, iat, null, ks);
	}


	// JWK public
	/**
	 * Creates a new public Octet Key Pair JSON Web Key (JWK) with the
	 * specified parameters.
	 *
	 * @param crv        The cryptographic curve. Must not be {@code null}.
	 * @param x          The public 'x' parameter. Must not be
	 *                   {@code null}.
	 * @param use        The key use, {@code null} if not specified or if
	 *                   the key is intended for signing as well as
	 *                   encryption.
	 * @param ops        The key operations, {@code null} if not specified.
	 * @param alg        The intended JOSE algorithm for the key,
	 *                   {@code null} if not specified.
	 * @param kid        The key ID, {@code null} if not specified.
	 * @param x5u        The X.509 certificate URL, {@code null} if not
	 *                   specified.
	 * @param x5t        The X.509 certificate SHA-1 thumbprint,
	 *                   {@code null} if not specified.
	 * @param x5t256     The X.509 certificate SHA-256 thumbprint,
	 *                   {@code null} if not specified.
	 * @param x5c        The X.509 certificate chain, {@code null} if not
	 *                   specified.
	 * @param exp        The key expiration time, {@code null} if not
	 *                   specified.
	 * @param nbf        The key not-before time, {@code null} if not
	 *                   specified.
	 * @param iat        The key issued-at time, {@code null} if not
	 *                   specified.
	 * @param revocation The key revocation, {@code null} if not specified.
	 * @param ks         Reference to the underlying key store,
	 *                   {@code null} if not specified.
	 */
	public OctetKeyPair(final Curve crv, final Base64URL x,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final Date exp, final Date nbf, final Date iat, final KeyRevocation revocation,
			    final KeyStore ks) {

		this(crv, x, null, null, use, ops, alg, kid, x5u, x5t, x5t256, x5c, exp, nbf, iat, revocation, ks);
	}
	
	
	/**
	 * Creates a new public / private Octet Key Pair JSON Web Key (JWK)
	 * with the specified parameters.
	 *
	 * @param crv    The cryptographic curve. Must not be {@code null}.
	 * @param x      The public 'x' parameter. Must not be {@code null}.
	 * @param d      The private 'd' parameter. Must not be {@code null}.
	 * @param use    The key use, {@code null} if not specified or if the
	 *               key is intended for signing as well as encryption.
	 * @param ops    The key operations, {@code null} if not specified.
	 * @param alg    The intended JOSE algorithm for the key, {@code null}
	 *               if not specified.
	 * @param kid    The key ID, {@code null} if not specified.
	 * @param x5u    The X.509 certificate URL, {@code null} if not
	 *               specified.
	 * @param x5t    The X.509 certificate SHA-1 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5t256 The X.509 certificate SHA-256 thumbprint, {@code null}
	 *               if not specified.
	 * @param x5c    The X.509 certificate chain, {@code null} if not
	 *               specified.
	 * @param exp    The key expiration time, {@code null} if not
	 *               specified.
	 * @param nbf    The key not-before time, {@code null} if not
	 *               specified.
	 * @param iat    The key issued-at time, {@code null} if not specified.
	 * @param ks     Reference to the underlying key store, {@code null} if
	 *               not specified.
	 */
	@Deprecated
	public OctetKeyPair(final Curve crv, final Base64URL x, final Base64URL d,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final Date exp, final Date nbf, final Date iat,
			    final KeyStore ks) {
		
		this(crv, x, d, use, ops, alg, kid, x5u, x5t, x5t256, x5c, exp, nbf, iat, null, ks);
	}


	// JWK public + private
	/**
	 * Creates a new public / private Octet Key Pair JSON Web Key (JWK)
	 * with the specified parameters.
	 *
	 * @param crv        The cryptographic curve. Must not be {@code null}.
	 * @param x          The public 'x' parameter. Must not be
	 *                   {@code null}.
	 * @param d          The private 'd' parameter. Must not be
	 *                   {@code null}.
	 * @param use        The key use, {@code null} if not specified or if
	 *                   the key is intended for signing as well as
	 *                   encryption.
	 * @param ops        The key operations, {@code null} if not specified.
	 * @param alg        The intended JOSE algorithm for the key,
	 *                   {@code null} if not specified.
	 * @param kid        The key ID, {@code null} if not specified.
	 * @param x5u        The X.509 certificate URL, {@code null} if not
	 *                   specified.
	 * @param x5t        The X.509 certificate SHA-1 thumbprint,
	 *                   {@code null} if not specified.
	 * @param x5t256     The X.509 certificate SHA-256 thumbprint,
	 *                   {@code null} if not specified.
	 * @param x5c        The X.509 certificate chain, {@code null} if not
	 *                   specified.
	 * @param exp        The key expiration time, {@code null} if not
	 *                   specified.
	 * @param nbf        The key not-before time, {@code null} if not
	 *                   specified.
	 * @param iat        The key issued-at time, {@code null} if not
	 *                   specified.
	 * @param revocation The key revocation, {@code null} if not specified.
	 * @param ks         Reference to the underlying key store,
	 *                   {@code null} if not specified.
	 */
	@Deprecated
	public OctetKeyPair(final Curve crv, final Base64URL x, final Base64URL d,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final Date exp, final Date nbf, final Date iat, final KeyRevocation revocation,
			    final KeyStore ks) {

		this(crv, x, Objects.requireNonNull(d, "The " + JWKParameterNames.OKP_PRIVATE_KEY + " parameter must not be null"),
			null, use, ops, alg, kid, x5u, x5t, x5t256, x5c, exp, nbf, iat, revocation, ks);
	}


	/**
	 * Creates an Octet Key Pair JSON Web Key (JWK). Supply either the
	 * private {@code d} value or a JCA private key reference for a private
	 * JWK, or omit both for a public JWK.
	 *
	 * @param crv        The cryptographic curve. Must not be {@code null}.
	 * @param x          The public {@code x} value. Must not be
         *                   {@code null}.
	 * @param d          The private {@code d} value, or {@code null}.
	 * @param privateKey The matching JCA private key reference, or
	 *                   {@code null}. Its algorithm must be the JWK curve
	 *                   name or its family ({@code EdDSA} or {@code XDH}).
	 * @param use        The key use, or {@code null} if unspecified.
	 * @param ops        The key operations, or {@code null} if
         *                   unspecified.
	 * @param alg        The intended JOSE algorithm, or {@code null}.
	 * @param kid        The key ID, or {@code null}.
	 * @param x5u        The X.509 certificate URL, or {@code null}.
	 * @param x5t        The X.509 certificate SHA-1 thumbprint, or
         *                   {@code null}.
	 * @param x5t256     The X.509 certificate SHA-256 thumbprint, or
         *                   {@code null}.
	 * @param x5c        The X.509 certificate chain, or {@code null}.
	 * @param exp        The key expiration time, or {@code null}.
	 * @param nbf        The key not-before time, or {@code null}.
	 * @param iat        The key issued-at time, or {@code null}.
	 * @param revocation The key revocation, or {@code null}.
	 * @param ks         The underlying key store, or {@code null}.
	 */
	public OctetKeyPair(final Curve crv, final Base64URL x, final Base64URL d, final PrivateKey privateKey,
			    final KeyUse use, final Set<KeyOperation> ops, final Algorithm alg, final String kid,
			    final URI x5u, final Base64URL x5t, final Base64URL x5t256, final List<Base64> x5c,
			    final Date exp, final Date nbf, final Date iat, final KeyRevocation revocation,
			    final KeyStore ks) {

		super(KeyType.OKP, use, ops, alg, kid, x5u, x5t, x5t256, x5c, exp, nbf, iat, revocation, ks);

		Objects.requireNonNull(crv, "The curve must not be null");
		if (! SUPPORTED_CURVES.contains(crv)) {
			throw new IllegalArgumentException("Unknown / unsupported curve: " + crv);
		}
		this.crv = crv;

		this.x = Objects.requireNonNull(x, "The " + JWKParameterNames.OKP_PUBLIC_KEY + " parameter must not be null");
		decodedX = x.decode();

		if (privateKey != null) {
			if (d != null) {
				throw new IllegalArgumentException("Specify either the private d value or a JCA private key reference");
			}
			validatePrivateKey(crv, privateKey);
		}

		this.d = d;
		decodedD = d == null ? null : d.decode();
		this.privateKey = privateKey;
	}


	private static void validatePrivateKey(final Curve crv, final PrivateKey privateKey) {

		String algorithm = privateKey.getAlgorithm();
		String family = Curve.X25519.equals(crv) || Curve.X448.equals(crv) ? "XDH" : "EdDSA";
		if (! crv.getName().equalsIgnoreCase(algorithm) && ! family.equalsIgnoreCase(algorithm)) {
			throw new IllegalArgumentException("Expected a " + family + " private key for curve " + crv);
		}
	}
	
	
	@Override
	public Curve getCurve() {
		
		return crv;
	}
	
	
	/**
	 * Gets the public 'x' parameter.
	 *
	 * @return The public 'x' parameter.
	 */
	public Base64URL getX() {
		
		return x;
	}


	/**
	 * Gets the public 'x' parameter, decoded from Base64.
	 *
	 * @return The public 'x' parameter in bytes.
	 */
	public byte[] getDecodedX() {

		return decodedX.clone();
	}


	/**
	 * Gets the private 'd' parameter.
	 *
	 * @return The private 'd' coordinate, {@code null} if absent.
	 */
	public Base64URL getD() {
		
		return d;
	}


	/**
	 * Gets the private 'd' parameter, decoded from Base64.
	 *
	 * @return The private 'd' coordinate in bytes, {@code null} if absent.
	 */
	public byte[] getDecodedD() {

		return decodedD == null ? null : decodedD.clone();
	}


	/**
	 * Exports the OKP public key using the default JCA provider.
	 *
	 * @return The public key.
	 *
	 * @throws JOSEException If the curve or key is unsupported by the
	 *                       JCA provider.
	 */
	@Override
	public PublicKey toPublicKey()
		throws JOSEException {

		byte[] encoded = encodePublicKey();
		try {
			return KeyFactory.getInstance(crv.getName())
                                         .generatePublic(new X509EncodedKeySpec(encoded));
		} catch (GeneralSecurityException e) {
			throw new JOSEException("Couldn't export " + crv + " public key", e);
		}
	}


	private byte[] encodePublicKey()
                throws JOSEException {

		int keyLength = getKeyLength();

		if (decodedX.length != keyLength) {
			throw new JOSEException("Invalid public key length for curve " + crv);
		}

		// RFC 8410 SubjectPublicKeyInfo with no algorithm parameters.
		byte[] prefix = {
			0x30, (byte)(keyLength + 10),
			0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, getOIDSuffix(),
			0x03, (byte)(keyLength + 1), 0x00
		};
		byte[] encoded = Arrays.copyOf(prefix, prefix.length + keyLength);
		System.arraycopy(decodedX, 0, encoded, prefix.length, keyLength);
		return encoded;
	}
	

	@Override
	public PrivateKey toPrivateKey()
		throws JOSEException {

		return toPrivateKey(null);
	}


	/**
	 * Returns the JCA private key reference or imports the private
         * {@code d} value using the specified JCA provider.
	 *
	 * @param provider The provider for importing the key, or {@code null}
	 *                 for default provider lookup. Ignored for a stored
	 *                 JCA key reference.
	 *
	 * @return The private key, or {@code null} for a public JWK.
         *
	 * @throws JOSEException If the private key cannot be imported.
	 */
	public PrivateKey toPrivateKey(final Provider provider)
		throws JOSEException {

		if (decodedD == null) {
			return privateKey;
		}

		int keyLength = getKeyLength();
		if (decodedD.length != keyLength) {
			throw new JOSEException("Invalid private key length for curve " + crv);
		}

		// RFC 8410 PKCS#8 PrivateKeyInfo with a nested CurvePrivateKey OCTET STRING.
		byte[] prefix = {
			0x30, (byte)(keyLength + 14),
			0x02, 0x01, 0x00,
			0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, getOIDSuffix(),
			0x04, (byte)(keyLength + 2), 0x04, (byte)keyLength
		};
		byte[] encoded = Arrays.copyOf(prefix, prefix.length + keyLength);
		System.arraycopy(decodedD, 0, encoded, prefix.length, keyLength);

		try {
			KeyFactory factory = provider == null ?
				KeyFactory.getInstance(crv.getName()) :
				KeyFactory.getInstance(crv.getName(), provider);
			return factory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
		} catch (GeneralSecurityException e) {
			throw new JOSEException("Couldn't export " + crv + " private key", e);
		} finally {
			Arrays.fill(encoded, (byte)0);
		}
	}


	/**
	 * Returns the raw public or private key length for this curve.
	 *
	 * @return The key length in bytes.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5">RFC 8032, Section 5.1.5 (Ed25519)</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc8032.html#section-5.2.5">RFC 8032, Section 5.2.5 (Ed448)</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc8032.html#section-5.2.2">RFC 8032, Section 5.2.2 (Ed448 point encoding)</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc7748.html#section-5">RFC 7748, Section 5 (X25519 and X448)</a>
	 */
	private int getKeyLength() {

		if (Curve.Ed448.equals(crv)) {
			return 57;
		} else if (Curve.X448.equals(crv)) {
			return 56;
		}
		return 32;
	}


	private byte getOIDSuffix() {

		if (Curve.Ed25519.equals(crv)) {
			return 0x70;
		} else if (Curve.Ed448.equals(crv)) {
			return 0x71;
		} else if (Curve.X25519.equals(crv)) {
			return 0x6e;
		}
		return 0x6f;
	}
	

	@Override
	public KeyPair toKeyPair()
		throws JOSEException {

		return new KeyPair(toPublicKey(), toPrivateKey());
	}
	
	
	@Override
	public boolean matches(final X509Certificate cert) {

		if (cert == null) {
			return false;
		}

		try {
			PublicKey publicKey = cert.getPublicKey();
			return publicKey != null && Arrays.equals(encodePublicKey(), publicKey.getEncoded());
		} catch (JOSEException e) {
			return false;
		}
	}
	
	
	@Override
	public LinkedHashMap<String,?> getRequiredParams() {
		
		// Put mandatory params in sorted order
		LinkedHashMap<String,String> requiredParams = new LinkedHashMap<>();
		requiredParams.put(JWKParameterNames.OKP_SUBTYPE, crv.toString());
		requiredParams.put(JWKParameterNames.KEY_TYPE, getKeyType().getValue());
		requiredParams.put(JWKParameterNames.OKP_PUBLIC_KEY, x.toString());
		return requiredParams;
	}
	
	
	@Override
	public boolean isPrivate() {
		
		return d != null || privateKey != null;
	}
	
	
	/**
	 * Returns a copy of this Octet Key Pair JWK with any private values
	 * removed.
	 *
	 * @return The copied public Octet Key Pair JWK.
	 */
	@Override
	public OctetKeyPair toPublicJWK() {
		
		return new OctetKeyPair(
			getCurve(), getX(),
			getKeyUse(), getKeyOperations(), getAlgorithm(), getKeyID(),
			getX509CertURL(), getX509CertThumbprint(), getX509CertSHA256Thumbprint(), getX509CertChain(),
			getExpirationTime(), getNotBeforeTime(), getIssueTime(), getKeyRevocation(),
			getKeyStore());
	}


	@Override
	public OctetKeyPair toRevokedJWK(final KeyRevocation keyRevocation) {

		if (getKeyRevocation() != null) {
			throw new IllegalStateException("Already revoked");
		}

		return new OctetKeyPair.Builder(this)
			.keyRevocation(Objects.requireNonNull(keyRevocation))
			.build();
	}


	@Override
	public Map<String, Object> toJSONObject() {
		
		Map<String, Object> o = super.toJSONObject();
		
		// Append OKP specific attributes
		o.put(JWKParameterNames.OKP_SUBTYPE, crv.toString());
		o.put(JWKParameterNames.OKP_PUBLIC_KEY, x.toString());
		
		if (d != null) {
			o.put(JWKParameterNames.OKP_PRIVATE_KEY, d.toString());
		}
		
		return o;
	}
	
	
	@Override
	public int size() {
		
		return ByteUtils.bitLength(x.decode());
	}
	
	
	/**
	 * Parses a public / private Octet Key Pair JWK from the specified JSON
	 * object string representation.
	 *
	 * @param s The JSON object string to parse. Must not be {@code null}.
	 *
	 * @return The public / private Octet Key Pair JWK.
	 *
	 * @throws ParseException If the string couldn't be parsed to an Octet
	 *                        Key Pair JWK.
	 */
	public static OctetKeyPair parse(final String s)
		throws ParseException {
		
		return parse(JSONObjectUtils.parse(s));
	}


	/**
	 * Parses a public Ed25519 or Ed448 Octet Key Pair JWK from the
	 * specified X.509 certificate. The subject public key determines the
	 * JWK, independently of the certificate signature algorithm.
	 *
	 * <p><strong>Important:</strong> Neither the X.509 certificate nor its
	 * signature is validated!
	 *
	 * <p>Sets the following JWK parameters:
	 *
	 * <ul>
	 *     <li>The curve from the subject public key algorithm OID.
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
	 * @return The public Octet Key Pair JWK.
	 *
	 * @throws JOSEException If parsing failed.
	 */
	public static OctetKeyPair parse(final X509Certificate cert)
		throws JOSEException {

		try {
			return parse(cert, cert.getPublicKey());
		} catch (RuntimeException e) {
			throw new JOSEException("Couldn't parse X.509 certificate: " + e.getMessage(), e);
		}
	}


	/**
	 * Parses an Ed25519 or Ed448 JWK using the subject public key already
	 * obtained from the certificate. The key encoding determines the
	 * curve and supplies the public key bytes.
	 *
	 * @param cert      The X.509 certificate.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public Ed25519 or Ed448 JWK.
	 *
	 * @throws JOSEException If the public key encoding is invalid or
	 *                       unsupported, or certificate parsing failed.
	 */
	static OctetKeyPair parse(final X509Certificate cert, final PublicKey publicKey)
		throws JOSEException {

		return parse(cert, publicKey, true);
	}


	/**
	 * Parses a public EdDSA JWK using the subject public key already
	 * obtained from the X.509 certificate.
	 *
	 * @param cert      The X.509 certificate.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public EdDSA JWK, or {@code null} if the subject public
	 *         key encoding does not identify an Ed25519 or Ed448 key.
	 *
	 * @throws JOSEException If reading the subject public key encoding
	 *                       failed or parsing failed for a recognised EdDSA key.
	 */
	static OctetKeyPair parseIfEdDSA(final X509Certificate cert, final PublicKey publicKey)
		throws JOSEException {

		return parse(cert, publicKey, false);
	}


	private static OctetKeyPair parse(final X509Certificate cert,
					 final PublicKey publicKey,
					 final boolean requireEdDSA)
		throws JOSEException {

		try {
			byte[] encoded = publicKey == null ? null : publicKey.getEncoded();
			if (encoded == null || encoded.length < 12 ||
				encoded[0] != 0x30 || (encoded[1] & 0xff) != encoded.length - 2 ||
				encoded[2] != 0x30 || encoded[3] != 0x05 ||
				encoded[4] != 0x06 || encoded[5] != 0x03 ||
				encoded[6] != 0x2b || encoded[7] != 0x65 ||
				encoded[9] != 0x03 || (encoded[10] & 0xff) != encoded.length - 11 ||
				encoded[11] != 0) {
				if (! requireEdDSA) {
					return null;
				}
				throw new JOSEException("Invalid RFC 8410 subject public key encoding");
			}
			Curve curve;
			int length;
			String oid = "1.3.101." + (encoded[8] & 0xff);
			if (Curve.Ed25519.getOID().equals(oid)) {
				curve = Curve.Ed25519;
				length = 32;
			} else if (Curve.Ed448.getOID().equals(oid)) {
				curve = Curve.Ed448;
				length = 57;
			} else {
				if (! requireEdDSA) {
					return null;
				}
				throw new JOSEException("Unsupported RFC 8410 subject public key OID: " + oid);
			}
			if (encoded.length != length + 12) {
				throw new JOSEException("Invalid public key length for curve " + curve);
			}
			MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
			byte[] certificateBytes = cert.getEncoded();
			return new Builder(curve, Base64URL.encode(Arrays.copyOfRange(encoded, 12, encoded.length)))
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
	 * Loads a public / private Ed25519 or Ed448 Octet Key Pair JWK from
	 * the specified JCA key store.
	 *
	 * <p><strong>Important:</strong> The X.509 certificate is not validated!
	 *
	 * @param keyStore The key store. Must not be {@code null}.
	 * @param alias    The alias. Must not be {@code null}.
	 * @param pin      The pin to unlock the private key if any, empty or
	 *                 {@code null} if not required.
	 *
	 * @return The public / private JWK, or {@code null} if no X.509
	 *         certificate exists for the alias.
	 *
	 * @throws KeyStoreException On a key store exception.
	 * @throws JOSEException     If key loading failed.
	 */
	public static OctetKeyPair load(final KeyStore keyStore, final String alias, final char[] pin)
		throws KeyStoreException, JOSEException {

		Certificate cert = keyStore.getCertificate(alias);
		if (!(cert instanceof X509Certificate)) {
			return null;
		}

		return load(keyStore, alias, pin, parse((X509Certificate)cert));
	}


	/**
	 * Loads an EdDSA JWK using the certificate and subject public key
	 * already obtained for the alias. Retrieves the private key only
	 * after recognising an Ed25519 or Ed448 subject public key.
	 *
	 * @param keyStore  The key store.
	 * @param alias     The key store alias.
	 * @param pin       The PIN to unlock the private key, if required.
	 * @param cert      The X.509 certificate for the alias.
	 * @param publicKey The certificate's subject public key.
	 *
	 * @return The public or private EdDSA JWK, or {@code null} if the
	 *         subject public key encoding does not identify an Ed25519
	 *         or Ed448 key.
	 *
	 * @throws KeyStoreException On a key store exception.
	 * @throws JOSEException     If reading the subject public key encoding
	 *                           failed or loading a recognised EdDSA key failed.
	 */
	static OctetKeyPair loadIfEdDSA(final KeyStore keyStore,
					final String alias,
					final char[] pin,
					final X509Certificate cert,
					final PublicKey publicKey)
		throws KeyStoreException, JOSEException {

		OctetKeyPair publicJWK = parseIfEdDSA(cert, publicKey);
		return publicJWK == null ? null : load(keyStore, alias, pin, publicJWK);
	}


	private static OctetKeyPair load(final KeyStore keyStore,
					 final String alias,
					 final char[] pin,
					 final OctetKeyPair publicJWK)
		throws KeyStoreException, JOSEException {

		Key key;
		try {
			key = keyStore.getKey(alias, pin);
		} catch (UnrecoverableKeyException | NoSuchAlgorithmException e) {
			throw new JOSEException("Couldn't retrieve private OKP key (bad pin?): " + e.getMessage(), e);
		}

		try {
			Builder builder = new Builder(publicJWK).keyID(alias).keyStore(keyStore);
			if (key instanceof PrivateKey) {
				builder.privateKey((PrivateKey)key);
			}
			return builder.build();
		} catch (IllegalArgumentException e) {
			throw new JOSEException("Couldn't load OKP JWK: " + e.getMessage(), e);
		}
	}
	
	
	/**
	 * Parses a public / private Octet Key Pair JWK from the specified JSON
	 * object representation.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The public / private Octet Key Pair JWK.
	 *
	 * @throws ParseException If the JSON object couldn't be parsed to an
	 *                        Octet Key Pair JWK.
	 */
	public static OctetKeyPair parse(final Map<String, Object> jsonObject)
		throws ParseException {
		
		// Check the key type
		if (! KeyType.OKP.equals(JWKMetadata.parseKeyType(jsonObject))) {
			throw new ParseException("The key type " + JWKParameterNames.KEY_TYPE + " must be " + KeyType.OKP.getValue(), 0);
		}
		
		// Parse the mandatory parameters
		Curve crv;
		try {
			crv = Curve.parse(JSONObjectUtils.getString(jsonObject, JWKParameterNames.OKP_SUBTYPE));
		} catch (IllegalArgumentException e) {
			throw new ParseException(e.getMessage(), 0);
		}
		
		Base64URL x = JSONObjectUtils.getBase64URL(jsonObject, JWKParameterNames.OKP_PUBLIC_KEY);
		
		// Get the optional private key
		Base64URL d = JSONObjectUtils.getBase64URL(jsonObject, JWKParameterNames.OKP_PRIVATE_KEY);
		
		try {
			if (d == null) {
				// Public key
				return new OctetKeyPair(crv, x,
					JWKMetadata.parseKeyUse(jsonObject),
					JWKMetadata.parseKeyOperations(jsonObject),
					JWKMetadata.parseAlgorithm(jsonObject),
					JWKMetadata.parseKeyID(jsonObject),
					JWKMetadata.parseX509CertURL(jsonObject),
					JWKMetadata.parseX509CertThumbprint(jsonObject),
					JWKMetadata.parseX509CertSHA256Thumbprint(jsonObject),
					JWKMetadata.parseX509CertChain(jsonObject),
					JWKMetadata.parseExpirationTime(jsonObject),
					JWKMetadata.parseNotBeforeTime(jsonObject),
					JWKMetadata.parseIssueTime(jsonObject),
					JWKMetadata.parseKeyRevocation(jsonObject),
					null);
				
			} else {
				// Key pair
				return new OctetKeyPair(crv, x, d, null,
					JWKMetadata.parseKeyUse(jsonObject),
					JWKMetadata.parseKeyOperations(jsonObject),
					JWKMetadata.parseAlgorithm(jsonObject),
					JWKMetadata.parseKeyID(jsonObject),
					JWKMetadata.parseX509CertURL(jsonObject),
					JWKMetadata.parseX509CertThumbprint(jsonObject),
					JWKMetadata.parseX509CertSHA256Thumbprint(jsonObject),
					JWKMetadata.parseX509CertChain(jsonObject),
					JWKMetadata.parseExpirationTime(jsonObject),
					JWKMetadata.parseNotBeforeTime(jsonObject),
					JWKMetadata.parseIssueTime(jsonObject),
					JWKMetadata.parseKeyRevocation(jsonObject),
					null);
			}
			
		} catch (Exception ex) {
			
			// Conflicting 'use' and 'key_ops'
			throw new ParseException(ex.getMessage(), 0);
		}
	}

	
	@Override
	public boolean equals(Object o) {
		if (this == o) return true;
		if (!(o instanceof OctetKeyPair)) return false;
		if (!super.equals(o)) return false;
		OctetKeyPair that = (OctetKeyPair) o;
		return Objects.equals(crv, that.crv) &&
				Objects.equals(x, that.x) &&
				Arrays.equals(decodedX, that.decodedX) &&
				Objects.equals(d, that.d) &&
				Arrays.equals(decodedD, that.decodedD) &&
				Objects.equals(privateKey, that.privateKey);
	}

	
	@Override
	public int hashCode() {
		// Use the fields checked by equals even if a subclass overrides isPrivate().
		return Objects.hash(super.hashCode(), crv, x, d != null || privateKey != null);
	}
}
