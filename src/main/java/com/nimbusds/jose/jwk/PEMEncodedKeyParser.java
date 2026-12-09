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
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.util.Base64URL;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jcajce.interfaces.EdDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.XDHPrivateKey;
import org.bouncycastle.openssl.PEMException;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.security.*;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;


/**
 * PEM-encoded public / private key parser. Requires Bouncy Castle.
 *
 * @author Stefan Larsson
 * @author Vladimir Dzhuvinov
 * @version 2026-12-09
 */
class PEMEncodedKeyParser {

	/**
	 * Lazy holder for the shared PEM converter.
	 *
	 * <p>The Bouncy Castle provider binding is deferred to avoid changing
         * the runtime when the {@link PEMEncodedKeyParser} class is
         * initialized. This matters because the parser already requires
         * Bouncy Castle PEM classes, but older code didn't force early
         * initialization of the plain Bouncy Castle JCA provider singleton.
	 *
	 * <p>If the plain Bouncy Castle provider is available, the converter
         * is still explicitly bound to it. That preserves ML-DSA support, but
         * it is a partial observable behavior change versus the previous
         * provider-neutral converter because RSA / EC PEM conversion will now
         * prefer Bouncy Castle key implementations when available.
	 */
	private static final class PemConverterHolder {
		// JcaPEMKeyConverter looks threadsafe
		static final JcaPEMKeyConverter pemConverter = buildPemConverter();

		private static JcaPEMKeyConverter buildPemConverter() {
			JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
			try {
				converter.setProvider(BouncyCastleProviderSingleton.getInstance());
			} catch (NoClassDefFoundError ignore) {
				// ignore c
			}
			return converter;
		}
	}


	private PEMEncodedKeyParser() {
		// prevent construction of utility class
	}
	
	
	/**
	 * Parses PEM-encoded X.509 certificates, public keys and unencrypted
	 * private keys into JCA key pairs.
	 *
	 * <p>Each certificate or public key yields a pair whose private key is
	 * {@code null}. For a certificate, the parser extracts the subject public
	 * key without validating the certificate or its signature.
	 *
	 * <p>For PKCS#8 private keys, the parser derives the public key for RSA
	 * CRT, ML-DSA, Ed25519, Ed448, X25519 and X448 keys. Other PKCS#8 private
	 * keys return a pair whose public key is {@code null}.
	 *
	 * @param pemEncodedKeys The PEM-encoded input. Must not be {@code null}.
	 *
	 * @return One key pair per certificate or key object, in input order,
	 *         or an empty list if no certificates or keys were found.
	 *
	 * @throws JOSEException If PEM parsing or key conversion fails.
	 */
	static List<KeyPair> parseKeys(final String pemEncodedKeys)
		throws JOSEException {
		
		// Strips the "---- {BEGIN,END} {CERTIFICATE,PUBLIC/PRIVATE KEY} -----"-like header and footer lines,
		// base64-decodes the body,
		// then uses the proper key specification format to turn it into a JCA Key instance
		final Reader pemReader = new StringReader(pemEncodedKeys);
		final PEMParser parser = new PEMParser(pemReader);
		final List<KeyPair> keys = new ArrayList<>();
		
		try {
			Object pemObj;
			do {
				pemObj = parser.readObject();
				
				// if public key, use as-is
				if (pemObj instanceof SubjectPublicKeyInfo) {
					keys.add(toKeyPair((SubjectPublicKeyInfo) pemObj));
					continue;
				}
				
				// if certificate, use the public key which is signed
				if (pemObj instanceof X509CertificateHolder) {
					keys.add(toKeyPair((X509CertificateHolder) pemObj));
					continue;
				}
				
				// if EC private key given, it arrives here as a keypair
				if (pemObj instanceof PEMKeyPair) {
					keys.add(toKeyPair((PEMKeyPair) pemObj));
					continue;
				}
				
				// if a PKCS#8 private key is given, recover the public key when supported
				if (pemObj instanceof PrivateKeyInfo) {
					keys.add(toKeyPair((PrivateKeyInfo) pemObj));
					// continue implicitly
				}
			} while (pemObj != null);
			
			return keys;
		} catch (Exception e) {
			throw new JOSEException(e.getMessage(), e);
		}
	}
	
	
	private static KeyPair toKeyPair(final SubjectPublicKeyInfo spki) 
		throws PEMException {
		
		return new KeyPair(PemConverterHolder.pemConverter.getPublicKey(spki), null);
	}
	
	
	private static KeyPair toKeyPair(final X509CertificateHolder pemObj) 
		throws PEMException {
		
		final SubjectPublicKeyInfo spki = pemObj.getSubjectPublicKeyInfo();
		return new KeyPair(PemConverterHolder.pemConverter.getPublicKey(spki), null);
	}
	
	
	private static KeyPair toKeyPair(final PEMKeyPair pair) 
		throws PEMException {
		
		return PemConverterHolder.pemConverter.getKeyPair(pair);
	}
	
	
	private static KeyPair toKeyPair(final PrivateKeyInfo pki)
		throws PEMException, NoSuchAlgorithmException, InvalidKeySpecException {
		
		final PrivateKey privateKey = PemConverterHolder.pemConverter.getPrivateKey(pki);
		
		// If it's RSA, we can use the modulus and public exponents as BigIntegers to create a public key
		if (privateKey instanceof RSAPrivateCrtKey) {
			final RSAPublicKeySpec publicKeySpec =
				new RSAPublicKeySpec(((RSAPrivateCrtKey) privateKey).getModulus(),
					((RSAPrivateCrtKey) privateKey).getPublicExponent());
			
			final KeyFactory keyFactory = KeyFactory.getInstance("RSA");
			final PublicKey publicKey = keyFactory.generatePublic(publicKeySpec);
			return new KeyPair(publicKey, privateKey);
		}

		if (privateKey instanceof MLDSAPrivateKey) {
			return new KeyPair(((MLDSAPrivateKey)privateKey).getPublicKey(), privateKey);
		}
		
		return new KeyPair(deriveOKPPublicKey(privateKey), privateKey);
	}


	private static PublicKey deriveOKPPublicKey(final PrivateKey privateKey) {

		if (privateKey instanceof EdDSAPrivateKey) {
			return ((EdDSAPrivateKey) privateKey).getPublicKey();
		}
		if (privateKey instanceof XDHPrivateKey) {
			return ((XDHPrivateKey) privateKey).getPublicKey();
		}
		return null;
	}


	/**
	 * Converts a JCA key pair obtained from PEM input to an OKP JWK.
	 * Supports Ed25519, Ed448, X25519 and X448.
	 *
	 * <p>The public key's X.509 SubjectPublicKeyInfo encoding supplies the
	 * curve OID and the raw {@code x} value. If a private key is present,
	 * its derived public key must have the same encoding as the supplied
	 * public key. The private key's PKCS#8 encoding supplies the raw
	 * {@code d} value.
	 *
	 * @param pair The key pair. The pair and its public key must not be
	 *             {@code null}. Its private key may be {@code null}.
	 *
	 * @return The public or private OKP JWK, or {@code null} if the public
	 *         key has no encoding or its OID does not identify a supported
	 *         OKP curve.
	 *
	 * @throws JOSEException If a key encoding is invalid, the private key
	 *                       has no encoding, or the private key cannot
	 *                       supply a public key matching the supplied one.
	 */
	static OctetKeyPair toOctetKeyPair(final KeyPair pair)
		throws JOSEException {

		try {
			final byte[] encodedPublicKey = pair.getPublic().getEncoded();
			if (encodedPublicKey == null) {
				return null;
			}
			final SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(encodedPublicKey);
			final Curve curve = Curve.forOID(spki.getAlgorithm().getAlgorithm().getId());
			if (! OctetKeyPair.SUPPORTED_CURVES.contains(curve)) {
				return null;
			}

			final OctetKeyPair.Builder builder = new OctetKeyPair.Builder(
				curve, Base64URL.encode(spki.getPublicKeyData().getOctets()));
			final PrivateKey privateKey = pair.getPrivate();
			if (privateKey == null) {
				return builder.build();
			}

			final PublicKey derivedPublicKey = deriveOKPPublicKey(privateKey);
			if (derivedPublicKey == null || ! Arrays.equals(encodedPublicKey, derivedPublicKey.getEncoded())) {
				throw new JOSEException("PEM-encoded OKP public and private keys do not match");
			}

			final byte[] encodedPrivateKey = privateKey.getEncoded();
			if (encodedPrivateKey == null) {
				throw new JOSEException("Missing PEM-encoded OKP private key data");
			}
			try {
				final PrivateKeyInfo pki = PrivateKeyInfo.getInstance(encodedPrivateKey);
				final byte[] d = ASN1OctetString.getInstance(pki.parsePrivateKey()).getOctets();
				try {
					return builder.d(Base64URL.encode(d)).build();
				} finally {
					Arrays.fill(d, (byte) 0);
				}
			} finally {
				Arrays.fill(encodedPrivateKey, (byte) 0);
			}
		} catch (IOException | IllegalArgumentException e) {
			throw new JOSEException("Invalid PEM-encoded OKP key: " + e.getMessage(), e);
		}
	}
}
