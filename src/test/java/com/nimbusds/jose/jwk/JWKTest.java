/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2026, Connect2id Ltd.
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


import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.gen.*;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.IOUtils;
import com.nimbusds.jose.util.X509CertUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.util.DateUtils;
import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.encoders.Hex;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.math.BigInteger;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.Charset;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.Collections;
import java.util.Date;

import static org.junit.Assert.assertArrayEquals;


/**
 * Tests the base JWK class.
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-12-09
 */
public class JWKTest extends TestCase {
	

	public void testMIMEType() {

		assertEquals("application/jwk+json; charset=UTF-8", JWK.MIME_TYPE);
	}
	
	
	private void validateJWKFromX509Cert(final JWK jwk, final KeyType expectedKeyType) {
		
		assertEquals(expectedKeyType, jwk.getKeyType());
		if (KeyType.AKP.equals(expectedKeyType)) {
			assertNotNull(jwk.getAlgorithm());
		} else {
			assertNull(jwk.getAlgorithm());
		}
		assertNull(jwk.getKeyUse());
		assertNull(jwk.getKeyOperations());
		assertEquals(1, jwk.getX509CertChain().size());
		assertNull(jwk.getX509CertThumbprint());
		assertNotNull(jwk.getX509CertSHA256Thumbprint());
		assertNotNull(jwk.getExpirationTime());
		assertNotNull(jwk.getNotBeforeTime());
		assertNull(jwk.getIssueTime());
		assertFalse(jwk.isPrivate());
		
		if (KeyType.RSA.equals(expectedKeyType)) {
			assertTrue(jwk instanceof RSAKey);
		} else if (KeyType.EC.equals(expectedKeyType)) {
			assertTrue(jwk instanceof ECKey);
		} else if (KeyType.AKP.equals(expectedKeyType)) {
			assertTrue(jwk instanceof MLDSAKey);
		} else {
			fail();
		}
	}
	
	
	public void testParseRSAJWKFromX509Cert()
		throws Exception {
		
		String pemEncodedCert = IOUtils.readFileToString(new File("src/test/resources/sample-certs/ietf.crt"), Charset.forName("UTF-8"));
		X509Certificate cert = X509CertUtils.parse(pemEncodedCert);
		JWK jwk = JWK.parse(cert);
		validateJWKFromX509Cert(jwk, KeyType.RSA);
	}
	
	
	public void testParseECJWKFromX509Cert()
		throws Exception {
		
		String pemEncodedCert = IOUtils.readFileToString(new File("src/test/resources/sample-certs/wikipedia.crt"), Charset.forName("UTF-8"));
		X509Certificate cert = X509CertUtils.parse(pemEncodedCert);
		JWK jwk = JWK.parse(cert);
		validateJWKFromX509Cert(jwk, KeyType.EC);
		assertEquals(Curve.P_256, ((ECKey)jwk).getCurve());
	}
	
	
	public void testParseRSAJWKFromX509Cert_pem()
		throws Exception {
		
		String pemEncodedCert = IOUtils.readFileToString(new File("src/test/resources/sample-certs/ietf.crt"), Charset.forName("UTF-8"));
		JWK jwk = JWK.parseFromPEMEncodedX509Cert(pemEncodedCert);
		validateJWKFromX509Cert(jwk, KeyType.RSA);
	}
	
	
	public void testParseECJWKFromX509Cert_pem()
		throws Exception {
		
		String pemEncodedCert = IOUtils.readFileToString(new File("src/test/resources/sample-certs/wikipedia.crt"), Charset.forName("UTF-8"));
		JWK jwk = JWK.parseFromPEMEncodedX509Cert(pemEncodedCert);
		validateJWKFromX509Cert(jwk, KeyType.EC);
		assertEquals(Curve.P_256, ((ECKey)jwk).getCurve());
	}


	public void testParseMLDSAJWKFromX509Cert()
		throws Exception {

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair);

		JWK jwk = JWK.parse(cert);
		validateJWKFromX509Cert(jwk, KeyType.AKP);
		assertEquals(JWSAlgorithm.ML_DSA_65, jwk.getAlgorithm());
		assertTrue(((MLDSAKey)jwk).matches(cert));
	}


	public void testParseMLDSAJWKFromX509Cert_pem()
		throws Exception {

                KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
                String pemEncodedCert = MLDSATestSupport.toPEM(MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair));

                JWK jwk = JWK.parseFromPEMEncodedX509Cert(pemEncodedCert);
                validateJWKFromX509Cert(jwk, KeyType.AKP);
                assertEquals(JWSAlgorithm.ML_DSA_65, jwk.getAlgorithm());
        }


	private X509Certificate mixedCertificate(final PublicKey subject, final PrivateKey signer, final String signatureAlgorithm)
		throws Exception {

		Provider provider = BouncyCastleProviderSingleton.getInstance();
		X500Name name = new X500Name("CN=subject");
		JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(12345),
			new Date(1700000000000L), new Date(1800000000000L), name, subject);
		builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
		return new JcaX509CertificateConverter().setProvider(provider).getCertificate(
			builder.build(new JcaContentSignerBuilder(signatureAlgorithm).setProvider(provider).build(signer)));
	}


	public void testEdSubjectWithRSASignature() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
		rsa.initialize(2048);
		KeyPair signer = rsa.generateKeyPair();
		for (Curve curve : new Curve[]{Curve.Ed25519, Curve.Ed448}) {
			byte[] raw = curve.equals(Curve.Ed25519) ?
				new Base64URL("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").decode() :
				Hex.decode("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
			PublicKey subject = KeyFactory.getInstance(curve.getName(), provider).generatePublic(new X509EncodedKeySpec(
				new SubjectPublicKeyInfo(new AlgorithmIdentifier(curve.equals(Curve.Ed25519) ?
					EdECObjectIdentifiers.id_Ed25519 : EdECObjectIdentifiers.id_Ed448), raw).getEncoded()));
			X509Certificate cert = mixedCertificate(subject, signer.getPrivate(), "SHA256withRSA");
			cert.verify(signer.getPublic());
			OctetKeyPair jwk = (OctetKeyPair)JWK.parse(cert);
			assertEquals(curve, jwk.getCurve());
			assertArrayEquals(raw, jwk.getDecodedX());
			assertEquals(KeyType.OKP, jwk.getKeyType());
			assertFalse(jwk.isPrivate());
			assertNull(jwk.getAlgorithm());
			assertEquals(KeyUse.SIGNATURE, jwk.getKeyUse());
			assertEquals("12345", jwk.getKeyID());
			assertEquals(Collections.singletonList(Base64.encode(cert.getEncoded())), jwk.getX509CertChain());
			assertEquals(Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())), jwk.getX509CertSHA256Thumbprint());
			assertEquals(cert.getNotBefore(), jwk.getNotBeforeTime());
			assertEquals(cert.getNotAfter(), jwk.getExpirationTime());
			assertEquals(jwk, JWK.parse(jwk.toJSONString()));
			String pem = "-----BEGIN CERTIFICATE-----\n" + Base64.encode(cert.getEncoded()) + "\n-----END CERTIFICATE-----";
			assertEquals(jwk, JWK.parseFromPEMEncodedX509Cert(pem));
		}
	}


	public void testOctetKeyPairMatchesX509Certificate() throws Exception {

		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPair signer = KeyPairGenerator.getInstance("Ed25519", provider).generateKeyPair();

		for (Curve curve : new Curve[]{Curve.Ed25519, Curve.Ed448}) {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(curve.getName(), provider);
			X509Certificate cert = mixedCertificate(generator.generateKeyPair().getPublic(), signer.getPrivate(), "Ed25519");
			X509Certificate otherCert = mixedCertificate(generator.generateKeyPair().getPublic(), signer.getPrivate(), "Ed25519");
			OctetKeyPair parsed = OctetKeyPair.parse(cert);
			assertTrue(parsed.matches(cert));

			OctetKeyPair withoutChain = new OctetKeyPair.Builder(curve, parsed.getX()).build();
			assertTrue(withoutChain.matches(cert));
			assertFalse(withoutChain.matches(otherCert));

			OctetKeyPair withOtherChain = new OctetKeyPair.Builder(withoutChain)
				.x509CertChain(Collections.singletonList(Base64.encode(otherCert.getEncoded())))
				.build();
			assertTrue(withOtherChain.matches(cert));
			assertFalse(withOtherChain.matches(otherCert));
		}
	}


	public void testEdCertificatesWithoutBouncyCastle() throws Exception {

		URL library = JWK.class.getProtectionDomain().getCodeSource().getLocation();
		try (URLClassLoader loader = new URLClassLoader(new URL[]{library}, ClassLoader.getSystemClassLoader().getParent())) {
			assertNull(loader.getResource("org/bouncycastle/asn1/ASN1Primitive.class"));
			Class<?> jwkClass = loader.loadClass(JWK.class.getName());
			Class<?> jwkSetClass = loader.loadClass(JWKSet.class.getName());
			Class<?> passwordLookupClass = loader.loadClass(PasswordLookup.class.getName());
			CertificateFactory certificates = CertificateFactory.getInstance("X.509", "SUN");

			for (Curve curve : new Curve[]{Curve.Ed25519, Curve.Ed448}) {
				KeyPair pair = KeyPairGenerator.getInstance(curve.getName(), "SunEC").generateKeyPair();
				byte[] der = mixedCertificate(pair.getPublic(), pair.getPrivate(), curve.getName()).getEncoded();
				X509Certificate cert = (X509Certificate)certificates.generateCertificate(new ByteArrayInputStream(der));
				Object jwk = jwkClass.getMethod("parse", X509Certificate.class).invoke(null, cert);
				assertEquals(curve.getName(), jwk.getClass().getMethod("getCurve").invoke(jwk).toString());
				assertEquals(Boolean.TRUE, jwk.getClass().getMethod("matches", X509Certificate.class).invoke(jwk, cert));

				String pem = "-----BEGIN CERTIFICATE-----\n" + Base64.encode(der) + "\n-----END CERTIFICATE-----";
				assertEquals(jwk, jwkClass.getMethod("parseFromPEMEncodedX509Cert", String.class).invoke(null, pem));

				KeyStore keyStore = KeyStore.getInstance("PKCS12", "SUN");
				keyStore.load(null, null);
				keyStore.setCertificateEntry("ed", cert);
				Object set = jwkSetClass.getMethod("load", KeyStore.class, passwordLookupClass).invoke(null, keyStore, null);
				Object storedJWK = jwkSetClass.getMethod("getKeyByKeyId", String.class).invoke(set, "ed");
				assertNotNull(storedJWK);
				assertEquals(curve.getName(), storedJWK.getClass().getMethod("getCurve").invoke(storedJWK).toString());
			}
		}
	}


	public void testRSAAndECSubjectsWithEdSignature() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPair signer = KeyPairGenerator.getInstance("Ed25519", provider).generateKeyPair();
		for (String algorithm : new String[]{"RSA", "EC"}) {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
			generator.initialize(algorithm.equals("RSA") ? 2048 : 256);
			X509Certificate cert = mixedCertificate(generator.generateKeyPair().getPublic(), signer.getPrivate(), "Ed25519");
			cert.verify(signer.getPublic(), provider);
			JWK jwk = JWK.parse(cert);
			assertEquals(algorithm.equals("RSA") ? KeyType.RSA : KeyType.EC, jwk.getKeyType());
			assertEquals(KeyUse.SIGNATURE, jwk.getKeyUse());
			assertEquals("12345", jwk.getKeyID());
			String pem = "-----BEGIN CERTIFICATE-----\n" + Base64.encode(cert.getEncoded()) + "\n-----END CERTIFICATE-----";
			assertEquals(jwk, JWK.parseFromPEMEncodedX509Cert(pem));
		}
	}


	public void testUnsupportedCertificateSubject() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPair subject = KeyPairGenerator.getInstance("X25519", provider).generateKeyPair();
		KeyPair signer = KeyPairGenerator.getInstance("Ed25519", provider).generateKeyPair();
		X509Certificate cert = mixedCertificate(subject.getPublic(), signer.getPrivate(), "Ed25519");
		try {
			JWK.parse(cert);
			fail("Expected unsupported subject key to be rejected");
		} catch (JOSEException expected) {
			assertNotNull(expected.getMessage());
		}
	}
	
	
	public void testLoadRSAJWKFromKeyStore()
		throws Exception {
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		char[] password = "secret".toCharArray();
		keyStore.load(null, password);
		
		// Generate key pair
		KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
		gen.initialize(1024);
		KeyPair kp = gen.generateKeyPair();
		RSAPublicKey publicKey = (RSAPublicKey)kp.getPublic();
		RSAPrivateKey privateKey = (RSAPrivateKey)kp.getPrivate();
		
		// Generate certificate
		X500Name issuer = new X500Name("cn=c2id");
		BigInteger serialNumber = new BigInteger(64, new SecureRandom());
		Date now = new Date();
		Date nbf = new Date(now.getTime() - 1000L);
		Date exp = new Date(now.getTime() + 365*24*60*60*1000L); // in 1 year
		X500Name subject = new X500Name("cn=c2id");
		JcaX509v3CertificateBuilder x509certBuilder = new JcaX509v3CertificateBuilder(
			issuer,
			serialNumber,
			nbf,
			exp,
			subject,
			publicKey
		);
		KeyUsage keyUsage = new KeyUsage(KeyUsage.nonRepudiation);
		x509certBuilder.addExtension(Extension.keyUsage, true, keyUsage);
		JcaContentSignerBuilder signerBuilder = new JcaContentSignerBuilder("SHA256withRSA");
		X509CertificateHolder certHolder = x509certBuilder.build(signerBuilder.build(privateKey));
		X509Certificate cert = X509CertUtils.parse(certHolder.getEncoded());
		
		// Store
		keyStore.setKeyEntry("1", privateKey, "1234".toCharArray(), new Certificate[]{cert});
		
		// Load
		RSAKey rsaKey = (RSAKey) JWK.load(keyStore, "1", "1234".toCharArray());
		assertNotNull(rsaKey);
		assertEquals(KeyUse.SIGNATURE, rsaKey.getKeyUse());
		assertEquals("1", rsaKey.getKeyID());
		assertEquals(1, rsaKey.getX509CertChain().size());
		assertNull(rsaKey.getX509CertThumbprint());
		assertNotNull(rsaKey.getX509CertSHA256Thumbprint());
		assertEquals(DateUtils.toSecondsSinceEpoch(exp), DateUtils.toSecondsSinceEpoch(rsaKey.getExpirationTime()));
		assertEquals(DateUtils.toSecondsSinceEpoch(nbf), DateUtils.toSecondsSinceEpoch(rsaKey.getNotBeforeTime()));
		assertTrue(rsaKey.isPrivate());
		
		// Try to load with bad pin
		try {
			JWK.load(keyStore, "1", "".toCharArray());
			fail();
		} catch (JOSEException e) {
			assertTrue(e.getMessage().startsWith("Couldn't retrieve private RSA key (bad pin?): "));
			assertTrue(e.getCause() instanceof UnrecoverableKeyException);
		}
	}
	
	
	public void testLoadECJWKFromKeyStore()
		throws Exception {
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		char[] password = "secret".toCharArray();
		keyStore.load(null, password);
		
		// Generate key pair
		KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
		gen.initialize(Curve.P_521.toECParameterSpec());
		KeyPair kp = gen.generateKeyPair();
		ECPublicKey publicKey = (ECPublicKey)kp.getPublic();
		ECPrivateKey privateKey = (ECPrivateKey)kp.getPrivate();
		
		// Generate certificate
		X500Name issuer = new X500Name("cn=c2id");
		BigInteger serialNumber = new BigInteger(64, new SecureRandom());
		Date now = new Date();
		Date nbf = new Date(now.getTime() - 1000L);
		Date exp = new Date(now.getTime() + 365*24*60*60*1000L); // in 1 year
		X500Name subject = new X500Name("cn=c2id");
		JcaX509v3CertificateBuilder x509certBuilder = new JcaX509v3CertificateBuilder(
			issuer,
			serialNumber,
			nbf,
			exp,
			subject,
			publicKey
		);
		KeyUsage keyUsage = new KeyUsage(KeyUsage.nonRepudiation);
		x509certBuilder.addExtension(Extension.keyUsage, true, keyUsage);
		JcaContentSignerBuilder signerBuilder = new JcaContentSignerBuilder("SHA256withECDSA");
		X509CertificateHolder certHolder = x509certBuilder.build(signerBuilder.build(privateKey));
		X509Certificate cert = X509CertUtils.parse(certHolder.getEncoded());
		
		// Store
		keyStore.setKeyEntry("1", privateKey, "1234".toCharArray(), new java.security.cert.Certificate[]{cert});
		
		// Load
		ECKey ecKey = (ECKey)JWK.load(keyStore, "1", "1234".toCharArray());
		assertNotNull(ecKey);
		assertEquals(Curve.P_521, ecKey.getCurve());
		assertEquals(KeyUse.SIGNATURE, ecKey.getKeyUse());
		assertEquals("1", ecKey.getKeyID());
		assertEquals(1, ecKey.getX509CertChain().size());
		assertNull(ecKey.getX509CertThumbprint());
		assertNotNull(ecKey.getX509CertSHA256Thumbprint());
		assertEquals(DateUtils.toSecondsSinceEpoch(exp), DateUtils.toSecondsSinceEpoch(ecKey.getExpirationTime()));
		assertEquals(DateUtils.toSecondsSinceEpoch(nbf), DateUtils.toSecondsSinceEpoch(ecKey.getNotBeforeTime()));
		assertTrue(ecKey.isPrivate());
		
		// Try to load with bad pin
		try {
			JWK.load(keyStore, "1", "".toCharArray());
			fail();
		} catch (JOSEException e) {
			assertTrue(e.getMessage().startsWith("Couldn't retrieve private EC key (bad pin?): "));
			assertTrue(e.getCause() instanceof UnrecoverableKeyException);
		}
	}
	
	
	public void testLoadSecretKeyFromKeyStore()
		throws Exception {
		
		KeyStore keyStore = KeyStore.getInstance("JCEKS");
		
		char[] password = "secret".toCharArray();
		keyStore.load(null, password);
		
		KeyGenerator gen = KeyGenerator.getInstance("AES");
		gen.init(128);
		SecretKey secretKey = gen.generateKey();
		
		keyStore.setEntry("1", new KeyStore.SecretKeyEntry(secretKey), new KeyStore.PasswordProtection("1234".toCharArray()));
		
		OctetSequenceKey octJWK = (OctetSequenceKey)JWK.load(keyStore, "1", "1234".toCharArray());
		assertNotNull(octJWK);
		assertEquals("1", octJWK.getKeyID());
		assertArrayEquals(secretKey.getEncoded(), octJWK.toByteArray());
	}


	public void testLoadMLDSAJWKFromKeyStore()
		throws Exception {

		KeyStore keyStore = KeyStore.getInstance("BKS", MLDSATestSupport.provider());

		char[] password = "secret".toCharArray();
		keyStore.load(null, password);

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair);

		keyStore.setKeyEntry("1", keyPair.getPrivate(), "1234".toCharArray(), new Certificate[] {cert});

		MLDSAKey mldsaKey = (MLDSAKey)JWK.load(keyStore, "1", "1234".toCharArray());
		assertNotNull(mldsaKey);
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertEquals("1", mldsaKey.getKeyID());
		assertEquals(1, mldsaKey.getX509CertChain().size());
		assertNull(mldsaKey.getX509CertThumbprint());
		assertNotNull(mldsaKey.getX509CertSHA256Thumbprint());
		assertTrue(mldsaKey.isPrivate());

		try {
			JWK.load(keyStore, "1", "".toCharArray());
			fail();
		} catch (JOSEException e) {
			assertTrue(e.getMessage().startsWith("Couldn't retrieve private ML-DSA key (bad pin?): "));
			assertTrue(e.getCause() instanceof UnrecoverableKeyException);
		}
	}
	
	
	public void testLoadJWK_notFound()
		throws Exception {
		
		KeyStore keyStore = KeyStore.getInstance("JCEKS");
		
		char[] password = "secret".toCharArray();
		keyStore.load(null, password);
		
		assertNull(JWK.load(keyStore, "no-such-key-id", "".toCharArray()));
	}
	
	
	public void testParseOKP()
		throws Exception {
		
		String json = "{\"kty\":\"OKP\",\"crv\":\"X448\",\"kid\":\"Dave\",\"x\":\"PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk\"}";
		
		JWK jwk = JWK.parse(json);
		assertEquals(KeyType.OKP, jwk.getKeyType());
		
		OctetKeyPair okp = (OctetKeyPair)jwk;
		
		assertEquals(Curve.X448, okp.getCurve());
		assertEquals("PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk", okp.getX().toString());
		assertEquals("Dave", okp.getKeyID());
		assertFalse(okp.isPrivate());
	}


	public void testParseMLDSA()
		throws Exception {

		MLDSAKey original = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65));

		JWK jwk = JWK.parse(original.toJSONString());
		assertEquals(KeyType.AKP, jwk.getKeyType());
		assertTrue(jwk instanceof AlgorithmKeyPair);
		assertTrue(jwk instanceof MLDSAKey);
		assertEquals(original, jwk);
	}


	public void testRejectsUnregisteredMLDSAKeyType() {

		try {
			JWK.parse("{\"kty\":\"ML-DSA\",\"alg\":\"ML-DSA-65\"}");
			fail();
		} catch (ParseException e) {
			assertEquals("Unsupported key type \"kty\" parameter: ML-DSA", e.getMessage());
		}
	}


	public void testParseAKPRejectsMissingAlgorithm() {

		try {
			JWK.parse("{\"kty\":\"AKP\",\"pub\":\"AQI\"}");
			fail();
		} catch (ParseException e) {
			assertEquals("Missing algorithm \"alg\" parameter for AKP key type", e.getMessage());
		}
	}


	public void testParseAKPRejectsUnsupportedAlgorithm() {

		try {
			JWK.parse("{\"kty\":\"AKP\",\"alg\":\"FN-DSA-512\",\"pub\":\"AQI\"}");
			fail();
		} catch (ParseException e) {
			assertEquals("Unsupported algorithm \"alg\" parameter for AKP key type: FN-DSA-512", e.getMessage());
		}
	}

	public void testParsePemRsaPublicKey() throws JOSEException {
		RSAKey rsaKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PUBLIC_KEY_PEM);
		assertEquals(KeyType.RSA, rsaKey.getKeyType());
		assertFalse(rsaKey.isPrivate());
	}

	public void testParsePemRsaPublicKeyFromCert() throws JOSEException {
		RSAKey rsaKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_CERT_PEM);
		assertEquals(KeyType.RSA, rsaKey.getKeyType());
		assertFalse(rsaKey.isPrivate());
	}

	public void testParsePemRsaPrivateKey() throws JOSEException {
		RSAKey rsaKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PRIVATE_KEY_PEM);
		assertEquals(KeyType.RSA, rsaKey.getKeyType());
		assertTrue(rsaKey.isPrivate());
		assertNotNull(rsaKey.getModulus());
		assertNotNull(rsaKey.getPrivateExponent());
		assertNotNull(rsaKey.getFirstCRTCoefficient());
		assertNotNull(rsaKey.getFirstFactorCRTExponent());
		assertNotNull(rsaKey.getFirstPrimeFactor());
	}

	public void testParsePemRsaPrivateKeyPlusCert() throws JOSEException {
		RSAKey rsaKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_CERT_PEM + "\r\n" + SamplePEMEncodedObjects.RSA_PRIVATE_KEY_PEM);
		assertEquals(KeyType.RSA, rsaKey.getKeyType());
		assertTrue(rsaKey.isPrivate());
	}


	public void testParsePemEcPublicKey() throws JOSEException {
		ECKey ecKey = (ECKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.EC_PUBLIC_KEY_PEM);
		assertEquals(KeyType.EC, ecKey.getKeyType());
		assertFalse(ecKey.isPrivate());
	}

	public void testParsePemEcPublicKeyFromCert() throws JOSEException {
		ECKey ecKey = (ECKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.EC_CERT_PEM);
		assertEquals(KeyType.EC, ecKey.getKeyType());
		assertFalse(ecKey.isPrivate());
	}

	public void testParsePemEcPrivateKey() throws JOSEException {
		ECKey ecKey = (ECKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.EC_PRIVATE_KEY_PEM);
		assertEquals(KeyType.EC, ecKey.getKeyType());
		assertTrue(ecKey.isPrivate());
		assertNotNull(ecKey.getD());
	}

	public void testParsePemEcPrivateKeyPlusCert() throws JOSEException {
		ECKey ecKey = (ECKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.EC_CERT_PEM + "\r\n" + SamplePEMEncodedObjects.EC_PRIVATE_KEY_PEM);
		assertEquals(KeyType.EC, ecKey.getKeyType());
		assertTrue(ecKey.isPrivate());
	}

	public void testParsePemOctetKeyPairs() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPair signer = KeyPairGenerator.getInstance("Ed25519", provider).generateKeyPair();
		for (Curve curve : OctetKeyPair.SUPPORTED_CURVES) {
			KeyPair keyPair = KeyPairGenerator.getInstance(curve.getName(), provider).generateKeyPair();
			SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded());
			PrivateKeyInfo pki = PrivateKeyInfo.getInstance(keyPair.getPrivate().getEncoded());
			PrivateKeyInfo privateOnly = new PrivateKeyInfo(pki.getPrivateKeyAlgorithm(), pki.parsePrivateKey());
			String publicPEM = MLDSATestSupport.toPEM(keyPair.getPublic());
			String privatePEM = MLDSATestSupport.toPEM(privateOnly);
			String certPEM = MLDSATestSupport.toPEM(mixedCertificate(keyPair.getPublic(), signer.getPrivate(), "Ed25519"));

			KeyPair parsedPair = PEMEncodedKeyParser.parseKeys(privatePEM).get(0);
			assertArrayEquals(keyPair.getPublic().getEncoded(), parsedPair.getPublic().getEncoded());
			assertNotNull(parsedPair.getPrivate());

			OctetKeyPair publicJWK = JWK.parseFromPEMEncodedObjects(publicPEM).toOctetKeyPair();
			assertEquals(curve, publicJWK.getCurve());
			assertArrayEquals(spki.getPublicKeyData().getOctets(), publicJWK.getDecodedX());
			assertFalse(publicJWK.isPrivate());
			assertEquals(publicJWK, JWK.parseFromPEMEncodedObjects(certPEM));

			OctetKeyPair privateJWK = JWK.parseFromPEMEncodedObjects(privatePEM).toOctetKeyPair();
			assertEquals(publicJWK, privateJWK.toPublicJWK());
			assertArrayEquals(ASN1OctetString.getInstance(pki.parsePrivateKey()).getOctets(), privateJWK.getDecodedD());
			assertEquals(privateJWK, JWK.parseFromPEMEncodedObjects(MLDSATestSupport.toPEM(keyPair.getPrivate())));
			assertEquals(privateJWK, JWK.parseFromPEMEncodedObjects(publicPEM + privatePEM));
			assertEquals(privateJWK, JWK.parseFromPEMEncodedObjects(privatePEM + publicPEM));
			assertEquals(privateJWK, JWK.parseFromPEMEncodedObjects(certPEM + privatePEM));
		}
	}

	public void testParsePemRejectsMismatchedOctetKeyPair() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519", provider);
		String publicPEM = MLDSATestSupport.toPEM(generator.generateKeyPair().getPublic());
		String privatePEM = MLDSATestSupport.toPEM(generator.generateKeyPair().getPrivate());
		try {
			JWK.parseFromPEMEncodedObjects(publicPEM + privatePEM);
			fail("Expected mismatched OKP keys to be rejected");
		} catch (JOSEException e) {
			assertEquals("PEM-encoded OKP public and private keys do not match", e.getMessage());
		}
	}

	public void testParsePemMLDSAPublicKey() throws Exception {
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey mldsaKey = (MLDSAKey) JWK.parseFromPEMEncodedObjects(MLDSATestSupport.toPEM(keyPair.getPublic()));
		assertEquals(KeyType.AKP, mldsaKey.getKeyType());
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertFalse(mldsaKey.isPrivate());
	}

	public void testParsePemMLDSAPublicKeyFromCert() throws Exception {
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey mldsaKey = (MLDSAKey) JWK.parseFromPEMEncodedObjects(
			MLDSATestSupport.toPEM(MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair)));
		assertEquals(KeyType.AKP, mldsaKey.getKeyType());
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertFalse(mldsaKey.isPrivate());
	}

	public void testParsePemMLDSAPrivateKey() throws Exception {
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey mldsaKey = (MLDSAKey) JWK.parseFromPEMEncodedObjects(MLDSATestSupport.toPEM(keyPair.getPrivate()));
		assertEquals(KeyType.AKP, mldsaKey.getKeyType());
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertTrue(mldsaKey.isPrivate());
	}

	public void testParsePemMLDSAPrivateKeyPlusCert() throws Exception {
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey mldsaKey = (MLDSAKey) JWK.parseFromPEMEncodedObjects(
			MLDSATestSupport.toPEM(MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair))
				+ "\r\n"
				+ MLDSATestSupport.toPEM(keyPair.getPrivate()));
		assertEquals(KeyType.AKP, mldsaKey.getKeyType());
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertTrue(mldsaKey.isPrivate());
	}

	public void testParsePemRejectsMismatchedMLDSAKeyPair() throws Exception {
		JWSAlgorithm algorithm = JWSAlgorithm.ML_DSA_65;
		KeyPair pair = MLDSATestSupport.generateKeyPair(algorithm);
		PublicKey unrelatedPublicKey = MLDSATestSupport.generateKeyPair(algorithm).getPublic();
		String pem = MLDSATestSupport.toPEM(unrelatedPublicKey) + MLDSATestSupport.toPEM(pair.getPrivate());
		try {
			JWK.parseFromPEMEncodedObjects(pem);
			fail("Expected mismatched ML-DSA keys to be rejected");
		} catch (JOSEException e) {
			assertEquals("Invalid AKP key: ML-DSA public and private keys do not match", e.getMessage());
		}
	}

	public void testPemRoundTripSignVerify() throws JOSEException, ParseException {
		RSAKey signingKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PRIVATE_KEY_PEM);
		RSAKey validationKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PUBLIC_KEY_PEM);

		JWSSigner signer = new RSASSASigner(signingKey);

		// Prepare JWT with claims set
		JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
				.subject("alice")
				.issuer("https://c2id.com")
				.expirationTime(new Date(new Date().getTime() + 60 * 1000))
				.build();

		SignedJWT signedJWT = new SignedJWT(
				new JWSHeader(JWSAlgorithm.RS256),
				claimsSet);

		// Compute the RSA signature
		signedJWT.sign(signer);

		String s = signedJWT.serialize();

		// On the consumer side, parse the JWS and verify its RSA signature
		signedJWT = SignedJWT.parse(s);

		JWSVerifier verifier = new RSASSAVerifier(validationKey);
		assertTrue(signedJWT.verify(verifier));
	}

	public void testPemRoundTripSignVerifyMismatch()
			throws JOSEException, ParseException, NoSuchAlgorithmException {

		KeyPairGenerator keyGenerator = KeyPairGenerator.getInstance("RSA");
		keyGenerator.initialize(2048);

		KeyPair kp = keyGenerator.genKeyPair();
		RSAPublicKey wrongValidationKey = (RSAPublicKey)kp.getPublic();

		RSAKey signingKey = (RSAKey) JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PRIVATE_KEY_PEM);

		JWSSigner signer = new RSASSASigner(signingKey);

		// Prepare JWT with claims set
		JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
				.subject("alice")
				.issuer("https://c2id.com")
				.expirationTime(new Date(new Date().getTime() + 60 * 1000))
				.build();

		SignedJWT signedJWT = new SignedJWT(
				new JWSHeader(JWSAlgorithm.RS256),
				claimsSet);

		// Compute the RSA signature
		signedJWT.sign(signer);

		String s = signedJWT.serialize();

		// On the consumer side, parse the JWS and verify its RSA signature
		signedJWT = SignedJWT.parse(s);

		JWSVerifier verifier = new RSASSAVerifier(wrongValidationKey);
		assertFalse(signedJWT.verify(verifier));
	}
	
	
	public void testParseFromSamplePEM_ecPrivateKeyOnly() throws JOSEException {
		
		String pem = "-----BEGIN PRIVATE KEY-----\r\n" +
			"MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgggR65IgPRgD" +
			"X5Nc52PRJVdXPiv1v8l6c77a8e6fYOk6hRANCAATEu19KZ8mYcyInK6" +
			"k3yGC4bTbjw9/v/32vppEmvKWgZK/2KVOKS+e9IZVVn+bTvtYXLhWGO" +
			"fgrRBuOvV9d0tJm\r\n" +
			"-----END PRIVATE KEY-----";
		
		try {
			JWK.parseFromPEMEncodedObjects(pem);
			fail();
		} catch (JOSEException e) {
			assertEquals("Missing PEM-encoded public key to construct JWK", e.getMessage());
		}
	}
	
	
	public void testCastMethods()
		throws Exception {
		
		JWK jwk = new RSAKeyGenerator(2048).generate();
		RSAKey rsaKey = jwk.toRSAKey();
		assertEquals(jwk, rsaKey);
		
		jwk = new ECKeyGenerator(Curve.P_256).generate();
		ECKey ecKey = jwk.toECKey();
		assertEquals(jwk, ecKey);
		
		jwk = new OctetSequenceKeyGenerator(128).generate();
		OctetSequenceKey oct = jwk.toOctetSequenceKey();
		assertEquals(jwk, oct);
		
		jwk = new OctetKeyPairGenerator(Curve.Ed25519).generate();
		OctetKeyPair okp = jwk.toOctetKeyPair();
		assertEquals(jwk, okp);

		jwk = new MLDSAKeyGenerator(JWSAlgorithm.ML_DSA_65)
			.provider(MLDSATestSupport.provider())
			.generate();
		AlgorithmKeyPair akp = jwk.toAlgorithmKeyPair();
		assertEquals(jwk, akp);
		MLDSAKey mldsaKey = jwk.toAlgorithmKeyPair().toMLDSAKey();
		assertEquals(jwk, mldsaKey);
		}
	
	
	public void testAsymmetricHashCodesUsePrivateKeyPresence() throws Exception {
		RSAKey rsa = JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.RSA_PRIVATE_KEY_PEM).toRSAKey();
		ECKey ec = JWK.parseFromPEMEncodedObjects(SamplePEMEncodedObjects.EC_PRIVATE_KEY_PEM).toECKey();
		OctetKeyPair okp = new OctetKeyPairGenerator(Curve.Ed25519).generate();
		MLDSAKey mldsa = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65));

		assertPrivateKeyHash(rsa, new RSAKey.Builder(rsa.toPublicJWK()).privateKey(opaqueKey("RSA")).build());
		assertPrivateKeyHash(ec, new ECKey.Builder(ec.toPublicJWK()).privateKey(opaqueKey("EC")).build());
		assertPrivateKeyHash(okp, new OctetKeyPair.Builder(okp.toPublicJWK()).privateKey(opaqueKey("Ed25519")).build());
		assertPrivateKeyHash(mldsa, new MLDSAKey.Builder(mldsa.toPublicJWK())
			.privateKey(opaqueKey(JWSAlgorithm.ML_DSA_65.getName()))
			.build());
	}


	private static void assertPrivateKeyHash(final JWK rawKey, final JWK opaqueKey) {
		assertFalse(rawKey.equals(opaqueKey));
		assertEquals(rawKey.hashCode(), opaqueKey.hashCode());
		assertTrue(rawKey.toPublicJWK().hashCode() != rawKey.hashCode());
	}


	private static PrivateKey opaqueKey(final String algorithm) {
		return new PrivateKey() {
			@Override
			public String getAlgorithm() {
				return algorithm;
			}

			@Override
			public String getFormat() {
				return null;
			}

			@Override
			public byte[] getEncoded() {
				return null;
			}

			@Override
			public int hashCode() {
				throw new AssertionError("The JWK must not hash the private key");
			}
		};
	}


	// https://bitbucket.org/connect2id/nimbus-jose-jwt/issues/355/parsing-of-key_ops-from-jwk-output
	public void testParseKeyOps()
		throws Exception {
		
		RSAKey rsaKey = new RSAKeyGenerator(2048)
			.keyOperations(Collections.singleton(KeyOperation.VERIFY))
			.generate();
		
		RSAKey parsed = RSAKey.parse(rsaKey.toJSONObject());
		
		assertEquals(rsaKey.getKeyOperations(), parsed.getKeyOperations());
	}
	
	
	public void testParseMissingKty() {
		
		try {
			JWK.parse(Collections.<String, Object>emptyMap());
			fail();
		} catch (ParseException e) {
			assertEquals("Missing key type \"kty\" parameter", e.getMessage());
		}
	}


	public void testNonCompliantJSON() {
		try {
			JWKSet.parse("{keys: [{kty: RSA, e: AQAB, kid: eee9f17a3b598fd86417a980b591fbe6, alg: RS384, n: wJq2RHIA-7RT6q4go7wjcbHdW7ck7Kz22A8wf-kN7Wi5CWvhFG2_Y7nQp1lDpb2IKMQr }]}");
			fail();
		} catch (ParseException e) {
			assertEquals("Invalid JSON object", e.getMessage());
		}
	}
}
