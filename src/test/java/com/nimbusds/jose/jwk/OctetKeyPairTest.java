/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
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
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.util.DateUtils;
import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assert;

import javax.crypto.KeyAgreement;
import java.net.URI;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.*;

import static org.junit.Assert.assertNotEquals;
import static org.mockito.Mockito.*;


/**
 * Tests the Octet Key Pair JWK class.
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-12-07
 */
public class OctetKeyPairTest extends TestCase {


	private X509Certificate createCertificate(final PublicKey subject, final PrivateKey signer, final String algorithm)
		throws Exception {

		Provider provider = BouncyCastleProviderSingleton.getInstance();
		X500Name name = new X500Name("CN=subject");
		JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(12345),
			new Date(1700000000000L), new Date(1800000000000L), name, subject);
		builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
		return new JcaX509CertificateConverter().setProvider(provider).getCertificate(
			builder.build(new JcaContentSignerBuilder(algorithm).setProvider(provider).build(signer)));
	}


	public void testLoadFromKeyStore() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		char[] pin = "1234".toCharArray();
		for (Curve curve : new Curve[]{Curve.Ed25519, Curve.Ed448}) {
			KeyPair pair = KeyPairGenerator.getInstance(curve.getName(), provider).generateKeyPair();
			X509Certificate cert = createCertificate(pair.getPublic(), pair.getPrivate(), curve.getName());
			KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
			keyStore.load(null, "secret".toCharArray());
			keyStore.setKeyEntry("private", pair.getPrivate(), pin, new java.security.cert.Certificate[]{cert});
			keyStore.setCertificateEntry("public", cert);

			for (String alias : new String[]{"private", "public"}) {
				OctetKeyPair jwk = OctetKeyPair.load(keyStore, alias, pin);
				assertNotNull(jwk);
				assertEquals(KeyType.OKP, jwk.getKeyType());
				assertEquals(curve, jwk.getCurve());
				assertTrue(Arrays.equals(SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded()).getPublicKeyData().getBytes(), jwk.getDecodedX()));
				assertEquals(KeyUse.SIGNATURE, jwk.getKeyUse());
				assertEquals(alias, jwk.getKeyID());
				assertEquals(keyStore, jwk.getKeyStore());
				assertEquals(Collections.singletonList(Base64.encode(cert.getEncoded())), jwk.getX509CertChain());
				assertEquals(Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())), jwk.getX509CertSHA256Thumbprint());
				assertEquals(cert.getNotBefore(), jwk.getNotBeforeTime());
				assertEquals(cert.getNotAfter(), jwk.getExpirationTime());
				assertEquals(alias.equals("private"), jwk.isPrivate());
				if (alias.equals("private")) {
					assertTrue(Arrays.equals(pair.getPrivate().getEncoded(), jwk.toPrivateKey().getEncoded()));
				} else {
					assertNull(jwk.toPrivateKey());
				}
			}

			try {
				OctetKeyPair.load(keyStore, "private", "wrong".toCharArray());
				fail();
			} catch (JOSEException e) {
				assertTrue(e.getMessage().startsWith("Couldn't retrieve private OKP key (bad pin?): "));
				assertTrue(e.getCause() instanceof UnrecoverableKeyException);
			}
		}
	}


	public void testLoadFromKeyStore_missingAlias() throws Exception {
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		keyStore.load(null, "secret".toCharArray());
		assertNull(OctetKeyPair.load(keyStore, "missing", null));
	}


	public void testLoadFromKeyStore_unsupportedCertificate() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		KeyPair subject = KeyPairGenerator.getInstance("X25519", provider).generateKeyPair();
		KeyPair signer = KeyPairGenerator.getInstance("Ed25519", provider).generateKeyPair();
		X509Certificate cert = createCertificate(subject.getPublic(), signer.getPrivate(), "Ed25519");
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		keyStore.load(null, "secret".toCharArray());
		keyStore.setCertificateEntry("unsupported", cert);
		try {
			OctetKeyPair.load(keyStore, "unsupported", null);
			fail();
		} catch (JOSEException e) {
			assertTrue(e.getMessage().contains("Unsupported"));
		}
	}


	public void testParseEdCertificates() throws Exception {
		Provider provider = BouncyCastleProviderSingleton.getInstance();
		for (Curve curve : new Curve[]{Curve.Ed25519, Curve.Ed448}) {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(curve.getName(), provider);
			KeyPair pair = generator.generateKeyPair();
			byte[] expected = curve.equals(Curve.Ed25519) ? EXAMPLE_OKP_ED25519.X.decode() : Hex.decode(
				"5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778" +
				"edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
			ASN1ObjectIdentifier oid = curve.equals(Curve.Ed25519) ? EdECObjectIdentifiers.id_Ed25519 : EdECObjectIdentifiers.id_Ed448;
			PublicKey subjectKey = KeyFactory.getInstance(curve.getName(), provider).generatePublic(
				new X509EncodedKeySpec(new SubjectPublicKeyInfo(new AlgorithmIdentifier(oid), expected).getEncoded()));
			X500Name name = new X500Name("CN=subject");
			Date notBefore = new Date(1700000000000L);
			Date notAfter = new Date(1800000000000L);
			JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
				name, BigInteger.valueOf(12345), notBefore, notAfter, name, subjectKey);
			builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
			X509Certificate cert = new JcaX509CertificateConverter().setProvider(provider).getCertificate(
				builder.build(new JcaContentSignerBuilder(curve.getName()).setProvider(provider).build(pair.getPrivate())));
			OctetKeyPair jwk = OctetKeyPair.parse(cert);
			assertEquals(KeyType.OKP, jwk.getKeyType());
			assertEquals(curve, jwk.getCurve());
			assertTrue(Arrays.equals(expected, jwk.getDecodedX()));
			assertFalse(jwk.isPrivate());
			assertNull(jwk.getAlgorithm());
			assertEquals(KeyUse.SIGNATURE, jwk.getKeyUse());
			assertEquals("12345", jwk.getKeyID());
			assertEquals(Collections.singletonList(Base64.encode(cert.getEncoded())), jwk.getX509CertChain());
			assertEquals(Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())), jwk.getX509CertSHA256Thumbprint());
			assertEquals(notBefore, jwk.getNotBeforeTime());
			assertEquals(notAfter, jwk.getExpirationTime());
			assertEquals(jwk, OctetKeyPair.parse(jwk.toJSONString()));
		}
	}


	public void testParseCertificateRejectsInvalidSPKI() throws Exception {
		X509Certificate cert = mock(X509Certificate.class);
		PublicKey publicKey = mock(PublicKey.class);
		when(cert.getPublicKey()).thenReturn(publicKey);
		byte[] valid = new byte[44];
		byte[] prefix = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
		System.arraycopy(prefix, 0, valid, 0, prefix.length);
		for (int index : new int[]{0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11}) {
			byte[] malformed = valid.clone();
			malformed[index] ^= 1;
			when(publicKey.getEncoded()).thenReturn(malformed);
			Assert.assertThrows(JOSEException.class, () -> OctetKeyPair.parse(cert));
		}
		byte[] unsupported = valid.clone();
		unsupported[8] = 0x6e;
		when(publicKey.getEncoded()).thenReturn(unsupported, null, Arrays.copyOf(valid, 43));
		for (int i = 0; i < 3; i++) {
			Assert.assertThrows(JOSEException.class, () -> OctetKeyPair.parse(cert));
		}
		byte[] wrongLength = Arrays.copyOf(valid, 43);
		wrongLength[1] = 41;
		wrongLength[10] = 32;
		when(publicKey.getEncoded()).thenReturn(wrongLength);
		Assert.assertThrows(JOSEException.class, () -> OctetKeyPair.parse(cert));
		byte[] withParameters = new byte[46];
		System.arraycopy(valid, 0, withParameters, 0, 9);
		withParameters[1] = 44;
		withParameters[3] = 7;
		withParameters[9] = 0x05;
		System.arraycopy(valid, 9, withParameters, 11, valid.length - 9);
		when(publicKey.getEncoded()).thenReturn(withParameters);
		Assert.assertThrows(JOSEException.class, () -> OctetKeyPair.parse(cert));
		when(publicKey.getEncoded()).thenReturn(valid);
		when(cert.getEncoded()).thenThrow(new CertificateEncodingException("failure"));
		JOSEException exception = Assert.assertThrows(JOSEException.class, () -> OctetKeyPair.parse(cert));
		assertEquals("Couldn't encode x5c parameter: failure", exception.getMessage());
		assertTrue(exception.getCause() instanceof CertificateEncodingException);
	}


	// From https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A.1
	private static final class EXAMPLE_OKP_ED25519 {
		public static final Curve CRV = Curve.Ed25519;
		public static final Base64URL X = new Base64URL("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
		public static final Base64URL D = new Base64URL("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A");
	}
	
	// From https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A.7
	private static final class EXAMPLE_OKP_X448 {
		public static final Curve CRV = Curve.X448;
		public static final Base64URL X = new Base64URL("PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk");
	}
	
	
	private static final Date EXP = DateUtils.fromSecondsSinceEpoch(13_000_000L);
	private static final Date NBF = DateUtils.fromSecondsSinceEpoch(12_000_000L);
	private static final Date IAT = DateUtils.fromSecondsSinceEpoch(11_000_000L);
	private static final KeyRevocation KEY_REVOCATION = new KeyRevocation(DateUtils.fromSecondsSinceEpoch(12_600_000L), null);
	

	public void testParseRFCPrivateKeyExample()
		throws Exception {
		
		String json = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\"," +
			"\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"," +
			"\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
		
		OctetKeyPair okp = OctetKeyPair.parse(json);
		
		assertEquals(KeyType.OKP, okp.getKeyType());
		assertEquals(Curve.Ed25519, okp.getCurve());
		assertEquals(new Base64URL("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"), okp.getX());
		Assert.assertArrayEquals(okp.getX().decode(), okp.getDecodedX());
		assertEquals(new Base64URL("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"), okp.getD());
		Assert.assertArrayEquals(okp.getD().decode(), okp.getDecodedD());
		
		assertTrue(okp.isPrivate());
		
		JWK pubJWK = okp.toPublicJWK();
		OctetKeyPair pubOKP = (OctetKeyPair)pubJWK;
		assertEquals(KeyType.OKP, pubOKP.getKeyType());
		assertEquals(Curve.Ed25519, pubOKP.getCurve());
		assertEquals(okp.getX(), pubOKP.getX());
		Assert.assertArrayEquals(okp.getX().decode(), pubOKP.getDecodedX());
		assertNull(pubOKP.getD());
		assertNull(pubOKP.getDecodedD());
		
		assertFalse(pubOKP.isPrivate());
	}
	
	
	public void testParseRFCPublicKeyExample()
		throws Exception {
		
		String json = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\"," +
			"\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
		
		OctetKeyPair okp = OctetKeyPair.parse(json);
		
		assertEquals(KeyType.OKP, okp.getKeyType());
		assertEquals(Curve.Ed25519, okp.getCurve());
		assertEquals(new Base64URL("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"), okp.getX());
		Assert.assertArrayEquals(okp.getX().decode(), okp.getDecodedX());
		assertNull(okp.getD());
		assertNull(okp.getDecodedD());
		
		assertFalse(okp.isPrivate());
	}
	
	
	public void testThumbprintRFCExample()
		throws Exception {
		
		String json = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";
		
		OctetKeyPair okp = OctetKeyPair.parse(json);
		
		assertEquals(KeyType.OKP, okp.getKeyType());
		assertEquals(Curve.Ed25519, okp.getCurve());
		assertEquals(new Base64URL("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"), okp.getX());
		Assert.assertArrayEquals(okp.getX().decode(), okp.getDecodedX());
		assertNull(okp.getD());
		assertNull(okp.getDecodedD());
		
		assertFalse(okp.isPrivate());
		
		assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", okp.computeThumbprint().toString());
	}
	
	
	public void testKeySizes() {
		
		assertEquals(256, new OctetKeyPair.Builder(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X).build().size());
		assertEquals(448, new OctetKeyPair.Builder(EXAMPLE_OKP_X448.CRV, EXAMPLE_OKP_X448.X).build().size());
	}
	
	
	public void testSupportedCurvesConstant() {
		
		assertTrue(OctetKeyPair.SUPPORTED_CURVES.contains(Curve.Ed25519));
		assertTrue(OctetKeyPair.SUPPORTED_CURVES.contains(Curve.Ed448));
		assertTrue(OctetKeyPair.SUPPORTED_CURVES.contains(Curve.X25519));
		assertTrue(OctetKeyPair.SUPPORTED_CURVES.contains(Curve.X448));
		assertEquals(4, OctetKeyPair.SUPPORTED_CURVES.size());
	}
	
	
	public void testPrivateConstructorAndSerialization()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5t256 = new Base64URL("abc256");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		Set<KeyOperation> ops = null;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X, EXAMPLE_OKP_ED25519.D,
			KeyUse.SIGNATURE, ops, JWSAlgorithm.EdDSA, "1", x5u, x5t, x5t256, x5c,
			EXP, NBF, IAT, KEY_REVOCATION,
			keyStore);
		
		assertTrue(key instanceof AsymmetricJWK);
		assertTrue(key instanceof CurveBasedJWK);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		Map<String, Object> jsonObject = key.toJSONObject();
		assertEquals(Curve.Ed25519.getName(), jsonObject.get(JWKParameterNames.OKP_SUBTYPE));
		assertEquals(EXAMPLE_OKP_ED25519.X.toString(), jsonObject.get(JWKParameterNames.OKP_PUBLIC_KEY));
		assertEquals(EXAMPLE_OKP_ED25519.D.toString(), jsonObject.get(JWKParameterNames.OKP_PRIVATE_KEY));
		
		String jwkString = JSONObjectUtils.toJSONString(jsonObject);
		
		key = OctetKeyPair.parse(jwkString);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		
		// Test conversion to public JWK
		
		key = key.toPublicJWK();
		
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
	}
	
	
	public void testPrivateConstructorAndSerialization_deprecated()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5t256 = new Base64URL("abc256");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		Set<KeyOperation> ops = null;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X, EXAMPLE_OKP_ED25519.D,
			KeyUse.SIGNATURE, ops, JWSAlgorithm.EdDSA, "1", x5u, x5t, x5t256, x5c,
			keyStore);
		
		assertTrue(key instanceof AsymmetricJWK);
		assertTrue(key instanceof CurveBasedJWK);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertNull(key.getExpirationTime());
		assertNull(key.getNotBeforeTime());
		assertNull(key.getIssueTime());
		assertNull(key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		Map<String, Object> jsonObject = key.toJSONObject();
		assertEquals(Curve.Ed25519.getName(), jsonObject.get(JWKParameterNames.OKP_SUBTYPE));
		assertEquals(EXAMPLE_OKP_ED25519.X.toString(), jsonObject.get(JWKParameterNames.OKP_PUBLIC_KEY));
		assertEquals(EXAMPLE_OKP_ED25519.D.toString(), jsonObject.get(JWKParameterNames.OKP_PRIVATE_KEY));
		
		String jwkString = JSONObjectUtils.toJSONString(jsonObject);
		
		key = OctetKeyPair.parse(jwkString);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertNull(key.getExpirationTime());
		assertNull(key.getNotBeforeTime());
		assertNull(key.getIssueTime());
		assertNull(key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		
		// Test conversion to public JWK
		
		key = key.toPublicJWK();
		
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertNull(key.getExpirationTime());
		assertNull(key.getNotBeforeTime());
		assertNull(key.getIssueTime());
		assertNull(key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
	}
	
	
	public void testPublicConstructorAndSerialization()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5t256 = new Base64URL("abc256");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		Set<KeyOperation> ops = null;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X, 
			KeyUse.SIGNATURE, ops, JWSAlgorithm.EdDSA, "1", x5u, x5t, x5t256, x5c,
			EXP, NBF, IAT, KEY_REVOCATION,
			keyStore);
		
		assertTrue(key instanceof AsymmetricJWK);
		assertTrue(key instanceof CurveBasedJWK);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
		
		Map<String, Object> jsonObject = key.toJSONObject();
		assertEquals(Curve.Ed25519.getName(), jsonObject.get(JWKParameterNames.OKP_SUBTYPE));
		assertEquals(EXAMPLE_OKP_ED25519.X.toString(), jsonObject.get(JWKParameterNames.OKP_PUBLIC_KEY));
		assertFalse(jsonObject.containsKey(JWKParameterNames.OKP_PRIVATE_KEY));
		
		String jwkString = JSONObjectUtils.toJSONString(jsonObject);
		
		key = OctetKeyPair.parse(jwkString);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
	}
	
	
	public void testPublicConstructorAndSerialization_deprecated()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5t256 = new Base64URL("abc256");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		Set<KeyOperation> ops = null;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X,
			KeyUse.SIGNATURE, ops, JWSAlgorithm.EdDSA, "1", x5u, x5t, x5t256, x5c,
			keyStore);
		
		assertTrue(key instanceof AsymmetricJWK);
		assertTrue(key instanceof CurveBasedJWK);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u.toString(), key.getX509CertURL().toString());
		assertEquals(x5t.toString(), key.getX509CertThumbprint().toString());
		assertEquals(x5t256.toString(), key.getX509CertSHA256Thumbprint().toString());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertNull(key.getExpirationTime());
		assertNull(key.getNotBeforeTime());
		assertNull(key.getIssueTime());
		assertNull(key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
		
		Map<String, Object> jsonObject = key.toJSONObject();
		assertEquals(Curve.Ed25519.getName(), jsonObject.get(JWKParameterNames.OKP_SUBTYPE));
		assertEquals(EXAMPLE_OKP_ED25519.X.toString(), jsonObject.get(JWKParameterNames.OKP_PUBLIC_KEY));
		assertFalse(jsonObject.containsKey(JWKParameterNames.OKP_PRIVATE_KEY));
		
		String jwkString = JSONObjectUtils.toJSONString(jsonObject);
		
		key = OctetKeyPair.parse(jwkString);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertNull(key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertNull(key.getExpirationTime());
		assertNull(key.getNotBeforeTime());
		assertNull(key.getIssueTime());
		assertNull(key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
	}
	
	
	public void testBuilder()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5tS256 = new Base64URL("ghi");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X)
			.d(EXAMPLE_OKP_ED25519.D)
			.keyUse(KeyUse.SIGNATURE)
			.keyOperations(new HashSet<>(Arrays.asList(KeyOperation.SIGN, KeyOperation.VERIFY)))
			.algorithm(JWSAlgorithm.EdDSA)
			.keyID("1")
			.x509CertURL(x5u)
			.x509CertThumbprint(x5t)
			.x509CertSHA256Thumbprint(x5tS256)
			.x509CertChain(x5c)
			.expirationTime(EXP)
			.notBeforeTime(NBF)
			.issueTime(IAT)
			.keyRevocation(KEY_REVOCATION)
			.keyStore(keyStore)
			.build();
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertEquals(new HashSet<>(Arrays.asList(KeyOperation.SIGN, KeyOperation.VERIFY)), key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u, key.getX509CertURL());
		assertEquals(x5t, key.getX509CertThumbprint());
		assertEquals(x5tS256, key.getX509CertSHA256Thumbprint());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		
		String jwkString = JSONObjectUtils.toJSONString( key.toJSONObject());
		
		key = OctetKeyPair.parse(jwkString);
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertEquals(new HashSet<>(Arrays.asList(KeyOperation.SIGN, KeyOperation.VERIFY)), key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
		
		
		// Test conversion to public JWK
		
		key = key.toPublicJWK();
		
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertEquals(new HashSet<>(Arrays.asList(KeyOperation.SIGN, KeyOperation.VERIFY)), key.getKeyOperations());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u, key.getX509CertURL());
		assertEquals(x5t, key.getX509CertThumbprint());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertNull(key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertNull(key.getD());
		assertNull(key.getDecodedD());
		
		assertFalse(key.isPrivate());
	}
	
	
	public void testCopyBuilder()
		throws Exception {
		
		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5tS256 = new Base64URL("ghi");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;
		
		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
		
		OctetKeyPair key = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X)
			.d(EXAMPLE_OKP_ED25519.D)
			.keyUse(KeyUse.SIGNATURE)
			.algorithm(JWSAlgorithm.EdDSA)
			.keyID("1")
			.x509CertURL(x5u)
			.x509CertThumbprint(x5t)
			.x509CertSHA256Thumbprint(x5tS256)
			.x509CertChain(x5c)
			.expirationTime(EXP)
			.notBeforeTime(NBF)
			.issueTime(IAT)
			.keyRevocation(KEY_REVOCATION)
			.keyStore(keyStore)
			.build();
		
		// Copy
		key = new OctetKeyPair.Builder(key).build();
		
		// Test getters
		assertEquals(KeyUse.SIGNATURE, key.getKeyUse());
		assertEquals(JWSAlgorithm.EdDSA, key.getAlgorithm());
		assertEquals("1", key.getKeyID());
		assertEquals(x5u, key.getX509CertURL());
		assertEquals(x5t, key.getX509CertThumbprint());
		assertEquals(x5tS256, key.getX509CertSHA256Thumbprint());
		assertEquals(x5c.size(), key.getX509CertChain().size());
		assertEquals(EXP, key.getExpirationTime());
		assertEquals(NBF, key.getNotBeforeTime());
		assertEquals(IAT, key.getIssueTime());
		assertEquals(KEY_REVOCATION, key.getKeyRevocation());
		assertEquals(keyStore, key.getKeyStore());
		
		assertEquals(Curve.Ed25519, key.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, key.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), key.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, key.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), key.getDecodedD());
		
		assertTrue(key.isPrivate());
	}
	
	
	public void testKeyIDFromThumbprint()
		throws Exception {
		
		OctetKeyPair key = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X)
			.keyIDFromThumbprint()
			.build();
		
		assertEquals(key.computeThumbprint().toString(), key.getKeyID());
	}
	
	
	public void testRejectUnsupportedCurve() {
		
		for(Curve crv: new HashSet<>(Arrays.asList(Curve.P_256, Curve.P_384, Curve.P_521))) {
			
			// public OKP
			try {
				new OctetKeyPair(crv, EXAMPLE_OKP_ED25519.X, null, null, null, null, null, null, null, null, null);
				fail();
			} catch (IllegalArgumentException e) {
				assertEquals("Unknown / unsupported curve: " + crv , e.getMessage());
			}
			
			// public / private OKP
			try {
				new OctetKeyPair(crv, EXAMPLE_OKP_ED25519.X, EXAMPLE_OKP_ED25519.D, null, null, null, null, null, null, null, null, null);
				fail();
			} catch (IllegalArgumentException e) {
				assertEquals("Unknown / unsupported curve: " + crv , e.getMessage());
			}
			
			// builder
			try {
				new OctetKeyPair.Builder(crv, EXAMPLE_OKP_ED25519.X).build();
				fail();
			} catch (IllegalStateException e) {
				assertEquals("Unknown / unsupported curve: " + crv , e.getMessage());
				assertTrue(e.getCause() instanceof IllegalArgumentException);
			}
		}
	}

	public void testEqualsSuccess()
			throws Exception {

		//Given
		String json = "{" +
				"    \"kty\" : \"OKP\"," +
				"    \"crv\" : \"Ed25519\"," +
				"    \"x\"   : \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"," +
				"    \"d\"   : \"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"," +
				"    \"use\" : \"sig\"," +
				"    \"kid\" : \"1\"" +
				"  }";

		OctetKeyPair okpA = OctetKeyPair.parse(json);
		OctetKeyPair okpB = OctetKeyPair.parse(json);

		//When

		//Then
		assertEquals(okpA, okpB);
	}

	public void testEqualsFailure()
			throws Exception {

		//Given
		String jsonA = "{" +
				"    \"kty\" : \"OKP\"," +
				"    \"crv\" : \"Ed25519\"," +
				"    \"x\"   : \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"," +
				"    \"d\"   : \"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"," +
				"    \"use\" : \"sig\"," +
				"    \"kid\" : \"1\"" +
				"  }";

		OctetKeyPair okpA = OctetKeyPair.parse(jsonA);

		String jsonB = "{" +
				"    \"kty\" : \"OKP\"," +
				"    \"crv\" : \"Ed25519\"," +
				"    \"x\"   : \"ewrewrewr\"," +
				"    \"d\"   : \"werewrwerw\"," +
				"    \"use\" : \"sig\"," +
				"    \"kid\" : \"1\"" +
				"  }";

		OctetKeyPair okpB = OctetKeyPair.parse(jsonB);

		//When

		//Then
		assertNotEquals(okpA, okpB);
	}
	
	
	public void testParse_fromEmptyJSONObject() {
		
		try {
			OctetKeyPair.parse(JSONObjectUtils.newJSONObject());
			fail();
		} catch (ParseException e) {
			assertEquals("Missing kty", e.getMessage());
		}
	}
	
	
	public void testParse_missingKty() {

		Map<String, Object> jsonObject = JSONObjectUtils.newJSONObject();
		jsonObject.put(JWKParameterNames.ELLIPTIC_CURVE, "Ed25519");
		jsonObject.put(JWKParameterNames.OKP_PUBLIC_KEY, "ewrewrewr");
		
		try {
			OctetKeyPair.parse(jsonObject);
			fail();
		} catch (ParseException e) {
			assertEquals("Missing kty", e.getMessage());
		}
	}
	
	
	public void testParse_missingCrv() {
		
		Map<String, Object> jsonObject = JSONObjectUtils.newJSONObject();
		jsonObject.put(JWKParameterNames.KEY_TYPE, "OKP");
		jsonObject.put(JWKParameterNames.OKP_PUBLIC_KEY, "ewrewrewr");
		
		try {
			OctetKeyPair.parse(jsonObject);
			fail();
		} catch (ParseException e) {
			assertEquals("The cryptographic curve string must not be null or empty", e.getMessage());
		}
	}
	
	
	public void testParse_missingX() {
		
		Map<String, Object> jsonObject = JSONObjectUtils.newJSONObject();
		jsonObject.put(JWKParameterNames.KEY_TYPE, "OKP");
		jsonObject.put(JWKParameterNames.ELLIPTIC_CURVE, "Ed25519");
		
		try {
			OctetKeyPair.parse(jsonObject);
			fail();
		} catch (ParseException e) {
			assertEquals("The x parameter must not be null", e.getMessage());
		}
	}


	public void testToRevokedJWK()
                throws JOSEException {

		OctetKeyPair jwk = new OctetKeyPairGenerator(Curve.X25519).generate();

		KeyRevocation revocation = new KeyRevocation(DateUtils.nowWithSecondsPrecision(), KeyRevocation.Reason.SUPERSEDED);

		jwk = jwk.toRevokedJWK(revocation);

		assertEquals(revocation, jwk.getKeyRevocation());
	}


	public void testToRevokedJWK_fullySpecced()
                throws Exception {

		URI x5u = new URI("http://example.com/jwk.json");
		Base64URL x5t = new Base64URL("abc");
		Base64URL x5tS256 = new Base64URL("ghi");
		List<Base64> x5c = SampleCertificates.SAMPLE_X5C_RSA;

		KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());

		OctetKeyPair jwk = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X)
			.d(EXAMPLE_OKP_ED25519.D)
			.keyUse(KeyUse.SIGNATURE)
			.algorithm(JWSAlgorithm.EdDSA)
			.keyID("1")
			.x509CertURL(x5u)
			.x509CertThumbprint(x5t)
			.x509CertSHA256Thumbprint(x5tS256)
			.x509CertChain(x5c)
			.expirationTime(EXP)
			.notBeforeTime(NBF)
			.issueTime(IAT)
			.keyStore(keyStore)
			.build();

		jwk = jwk.toRevokedJWK(KEY_REVOCATION);

		assertEquals(KeyUse.SIGNATURE, jwk.getKeyUse());
		assertEquals(JWSAlgorithm.EdDSA, jwk.getAlgorithm());
		assertEquals("1", jwk.getKeyID());
		assertEquals(x5u, jwk.getX509CertURL());
		assertEquals(x5t, jwk.getX509CertThumbprint());
		assertEquals(x5tS256, jwk.getX509CertSHA256Thumbprint());
		assertEquals(x5c.size(), jwk.getX509CertChain().size());
		assertEquals(EXP, jwk.getExpirationTime());
		assertEquals(NBF, jwk.getNotBeforeTime());
		assertEquals(IAT, jwk.getIssueTime());
		assertEquals(KEY_REVOCATION, jwk.getKeyRevocation());
		assertEquals(keyStore, jwk.getKeyStore());

		assertEquals(Curve.Ed25519, jwk.getCurve());
		assertEquals(EXAMPLE_OKP_ED25519.X, jwk.getX());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.X.decode(), jwk.getDecodedX());
		assertEquals(EXAMPLE_OKP_ED25519.D, jwk.getD());
		Assert.assertArrayEquals(EXAMPLE_OKP_ED25519.D.decode(), jwk.getDecodedD());

		assertTrue(jwk.isPrivate());
	}


	public void testToRevokedJWK_alreadyRevoked()
                throws JOSEException {

		OctetKeyPair jwk = new OctetKeyPairGenerator(Curve.X25519).generate();

		KeyRevocation revocation = new KeyRevocation(DateUtils.nowWithSecondsPrecision(), KeyRevocation.Reason.SUPERSEDED);

		jwk = new OctetKeyPair.Builder(jwk)
			.keyRevocation(revocation)
			.build();

		assertEquals(revocation, jwk.getKeyRevocation());

		try {
			jwk.toRevokedJWK(revocation);
			fail();
		} catch (IllegalStateException e) {
			assertEquals("Already revoked", e.getMessage());
		}
	}


	public void testToRevokedJWK_nullKeyRevocation()
                throws JOSEException {

		OctetKeyPair jwk = new OctetKeyPairGenerator(Curve.X25519).generate();

		try {
			jwk.toRevokedJWK(null);
			fail();
		} catch (NullPointerException e) {
			assertNull(e.getMessage());
		}
	}


        public void testJCAKeyReference() throws Exception {

                assertJCAKeyReference(Curve.Ed25519, 32);
                assertJCAKeyReference(Curve.Ed448, 57);
                assertJCAKeyReference(Curve.X25519, 32);
                assertJCAKeyReference(Curve.X448, 56);
        }


        private static void assertJCAKeyReference(final Curve curve, final int keyLength)
                throws Exception {

                KeyPair keyPair = KeyPairGenerator.getInstance(curve.getName(),
                                                               BouncyCastleProviderSingleton.getInstance())
                                                  .generateKeyPair();
                PrivateKey privateKey = keyPair.getPrivate();
                byte[] encoded = keyPair.getPublic().getEncoded();
                Base64URL x = Base64URL.encode(Arrays.copyOfRange(encoded, encoded.length - keyLength, encoded.length));
                Base64URL d = Base64URL.encode(new byte[keyLength]);
                OctetKeyPair jwk = new OctetKeyPair.Builder(curve, x)
                        .privateKey(privateKey)
                        .build();

                assertTrue(jwk.isPrivate());
                assertSame(privateKey, jwk.toPrivateKey());
                assertNull(jwk.getD());
                assertNull(jwk.getDecodedD());
                assertFalse(jwk.toJSONObject().containsKey("d"));

                OctetKeyPair constructed = new OctetKeyPair(curve, x, null, privateKey,
                                                            null, null, null, null, null, null, null, null, null, null, null, null, null);
                assertEquals(jwk, constructed);
                try {
                        new OctetKeyPair(curve, x, d, privateKey,
                                         null, null, null, null, null, null, null, null, null, null, null, null, null);
                        fail("Expected conflicting private key representations to be rejected");
                } catch (IllegalArgumentException e) {
                        assertEquals("Specify either the private d value or a JCA private key reference", e.getMessage());
                }

                OctetKeyPair copy = new OctetKeyPair.Builder(jwk).build();
                assertEquals(jwk, copy);
                assertSame(privateKey, copy.toPrivateKey());

                OctetKeyPair publicJWK = jwk.toPublicJWK();
                assertFalse(publicJWK.isPrivate());
                assertNull(publicJWK.toPrivateKey());
                assertEquals(publicJWK, OctetKeyPair.parse(jwk.toJSONString()));
                assertNotEquals(publicJWK, jwk);

                OctetKeyPair withSeed = new OctetKeyPair.Builder(jwk).d(d).build();
                assertEquals(d, withSeed.getD());
                assertEquals(jwk, new OctetKeyPair.Builder(withSeed).privateKey(privateKey).build());
                assertEquals(publicJWK, new OctetKeyPair.Builder(jwk).privateKey(null).build());
        }


        public void testImportEdDSAPrivateParams()
                throws Exception {

                Provider provider = BouncyCastleProviderSingleton.getInstance();
                boolean providerAdded = Security.addProvider(provider) != -1;
                try {
                        OctetKeyPair ed25519 = new OctetKeyPair.Builder(EXAMPLE_OKP_ED25519.CRV, EXAMPLE_OKP_ED25519.X)
                                .d(EXAMPLE_OKP_ED25519.D)
                                .build();
                        assertImportedKeyCanSign(ed25519, ed25519.toPrivateKey(), provider);

                        Ed448PrivateKeyParameters ed448Params = new Ed448PrivateKeyParameters(new byte[57]);
                        OctetKeyPair ed448 = new OctetKeyPair.Builder(Curve.Ed448, Base64URL.encode(ed448Params.generatePublicKey().getEncoded()))
                                .d(Base64URL.encode(ed448Params.getEncoded()))
                                .build();
                        assertImportedKeyCanSign(ed448, ed448.toPrivateKey(provider), provider);
                } finally {
                        if (providerAdded) {
                                Security.removeProvider(provider.getName());
                        }
                }
        }


        private static void assertImportedKeyCanSign(final OctetKeyPair jwk, final PrivateKey key, final Provider provider)
                throws Exception {

                byte[] message = {1, 2, 3};
                Signature signature = Signature.getInstance(jwk.getCurve().getName(), provider);
                signature.initSign(key);
                signature.update(message);
                byte[] signed = signature.sign();
                signature.initVerify(jwk.toPublicKey());
                signature.update(message);
                assertTrue(signature.verify(signed));
        }


        public void testPublicKeyExportWrapsMissingKeyFactory() {

                OctetKeyPair jwk = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X).build();
                Provider[] providers = Security.getProviders();
                try {
                        for (Provider provider : providers) {
                                if (provider.getService("KeyFactory", "Ed25519") != null) {
                                        Security.removeProvider(provider.getName());
                                }
                        }

                        JOSEException error = Assert.assertThrows(JOSEException.class, jwk::toPublicKey);
                        assertEquals("Couldn't export Ed25519 public key", error.getMessage());
                        assertTrue(error.getCause() instanceof NoSuchAlgorithmException);
                } finally {
                        for (int i = 0; i < providers.length; i++) {
                                Provider provider = providers[i];
                                if (Security.getProvider(provider.getName()) == null) {
                                        Security.insertProviderAt(provider, i + 1);
                                }
                        }
                }
        }


        public void testExportRejectsInvalidKeyLengths() {
                assertInvalidKeyLengths(Curve.Ed25519, 32);
                assertInvalidKeyLengths(Curve.Ed448, 57);
                assertInvalidKeyLengths(Curve.X25519, 32);
                assertInvalidKeyLengths(Curve.X448, 56);
        }


        private static void assertInvalidKeyLengths(final Curve curve, final int keyLength) {
                Base64URL x = Base64URL.encode(new byte[keyLength]);

                for (int invalidLength : new int[]{keyLength - 1, keyLength + 1}) {
                        Base64URL invalidParam = Base64URL.encode(new byte[invalidLength]);
                        OctetKeyPair publicJWK = new OctetKeyPair.Builder(curve, invalidParam).build();
                        JOSEException invalidX = Assert.assertThrows(JOSEException.class, () -> publicJWK.toPublicKey());
                        assertEquals("Invalid public key length for curve " + curve, invalidX.getMessage());

                        OctetKeyPair privateJWK = new OctetKeyPair.Builder(curve, x).d(invalidParam).build();
                        JOSEException invalidD = Assert.assertThrows(JOSEException.class, () -> privateJWK.toPrivateKey());
                        assertEquals("Invalid private key length for curve " + curve, invalidD.getMessage());
                }
        }


        public void testImportXDHKeyParams()
                throws Exception {

                Provider provider = BouncyCastleProviderSingleton.getInstance();
                boolean providerAdded = Security.addProvider(provider) != -1;
                try {
                        X25519PrivateKeyParameters x25519 = new X25519PrivateKeyParameters(new byte[32]);
                        assertImportedKeyCanAgree(Curve.X25519, x25519.generatePublicKey().getEncoded(), x25519.getEncoded(), provider);

                        X448PrivateKeyParameters x448 = new X448PrivateKeyParameters(new byte[56]);
                        assertImportedKeyCanAgree(Curve.X448, x448.generatePublicKey().getEncoded(), x448.getEncoded(), provider);
                } finally {
                        if (providerAdded) {
                                Security.removeProvider(provider.getName());
                        }
                }
        }


        private static void assertImportedKeyCanAgree(final Curve curve, final byte[] x, final byte[] d, final Provider provider)
                throws Exception {

                OctetKeyPair jwk = new OctetKeyPair.Builder(curve, Base64URL.encode(x)).d(Base64URL.encode(d)).build();
                PrivateKey imported = jwk.toPrivateKey(provider);
                KeyPair peer = KeyPairGenerator.getInstance(curve.getName(), provider).generateKeyPair();

                KeyAgreement agreement = KeyAgreement.getInstance(curve.getName(), provider);
                agreement.init(imported);
                agreement.doPhase(peer.getPublic(), true);
                byte[] secret = agreement.generateSecret();

                agreement.init(peer.getPrivate());
                agreement.doPhase(jwk.toPublicKey(), true);
                assertTrue(Arrays.equals(secret, agreement.generateSecret()));
                assertSame(imported, new OctetKeyPair.Builder(jwk).privateKey(imported).build().toPrivateKey());
        }


        public void testRejectsIncompatibleJCAKeyReferences() {
                OctetKeyPair.Builder ed25519 = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X);
                OctetKeyPair.Builder x25519 = new OctetKeyPair.Builder(Curve.X25519, Base64URL.encode(new byte[32]));

                Assert.assertThrows(IllegalArgumentException.class, () -> ed25519.privateKey(opaqueKey("XDH")));
                Assert.assertThrows(IllegalArgumentException.class, () -> x25519.privateKey(opaqueKey("EdDSA")));
                Assert.assertThrows(IllegalArgumentException.class, () -> x25519.privateKey(opaqueKey("X448")));
        }


        public void testPrivateKeyExportWithExplicitProvider()
                throws Exception {
                Provider emptyProvider = new Provider("Empty", 1.0, "Test provider with no key factories") {
                        private static final long serialVersionUID = 1L;
                };
                OctetKeyPair.Builder builder = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X);
                OctetKeyPair rawJWK = builder.d(EXAMPLE_OKP_ED25519.D).build();
                JOSEException error = Assert.assertThrows(JOSEException.class, () -> rawJWK.toPrivateKey(emptyProvider));
                assertTrue(error.getCause() instanceof NoSuchAlgorithmException);

                PrivateKey privateKey = opaqueKey("EdDSA");
                OctetKeyPair referenceJWK = builder.privateKey(privateKey).build();
                assertSame(privateKey, referenceJWK.toPrivateKey(emptyProvider));
        }


        public void testOpaquePrivateKeyLifecycle()
                throws Exception {
                PrivateKey privateKey = opaqueKey("EdDSA");
                OctetKeyPair jwk = new OctetKeyPair.Builder(Curve.Ed25519, EXAMPLE_OKP_ED25519.X)
                        .privateKey(privateKey)
                        .build();

                assertSame(privateKey, jwk.toPrivateKey());
                assertFalse(jwk.toJSONObject().containsKey("d"));
                assertNull(jwk.toPublicJWK().toPrivateKey());

                OctetKeyPair copy = new OctetKeyPair.Builder(jwk).build();
                assertEquals(jwk, copy);
                assertEquals(jwk.hashCode(), copy.hashCode());

                OctetKeyPair revoked = jwk.toRevokedJWK(KEY_REVOCATION);
                assertEquals(KEY_REVOCATION, revoked.getKeyRevocation());
                assertSame(privateKey, revoked.toPrivateKey());
        }


        private static PrivateKey opaqueKey(final String algorithm) {
                return new PrivateKey() {
                        private static final long serialVersionUID = 1L;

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
                                throw new AssertionError("Private key encoding must not be accessed");
                        }
                };
        }


        public void testExportedKeyAlgorithmIdentifiers() throws Exception {

                Provider provider = BouncyCastleProviderSingleton.getInstance();
                boolean providerAdded = Security.addProvider(provider) != -1;
                try {
                        assertKeyAlgorithmIdentifiers(Curve.Ed25519, EdECObjectIdentifiers.id_Ed25519, provider);
                        assertKeyAlgorithmIdentifiers(Curve.Ed448, EdECObjectIdentifiers.id_Ed448, provider);
                        assertKeyAlgorithmIdentifiers(Curve.X25519, EdECObjectIdentifiers.id_X25519, provider);
                        assertKeyAlgorithmIdentifiers(Curve.X448, EdECObjectIdentifiers.id_X448, provider);
                } finally {
                        if (providerAdded) {
                                Security.removeProvider(provider.getName());
                        }
                }
        }


        private static void assertKeyAlgorithmIdentifiers(final Curve curve, final ASN1ObjectIdentifier expectedOID,
                                                         final Provider provider)
                throws Exception {

                KeyPair keyPair = KeyPairGenerator.getInstance(curve.getName(), provider).generateKeyPair();
                SubjectPublicKeyInfo publicInfo = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded());
                PrivateKeyInfo privateInfo = PrivateKeyInfo.getInstance(keyPair.getPrivate().getEncoded());
                Base64URL x = Base64URL.encode(publicInfo.getPublicKeyData().getOctets());
                Base64URL d = Base64URL.encode(ASN1OctetString.getInstance(privateInfo.parsePrivateKey()).getOctets());
                OctetKeyPair jwk = new OctetKeyPair.Builder(curve, x).d(d).build();

                AlgorithmIdentifier publicAlgorithm = SubjectPublicKeyInfo.getInstance(jwk.toPublicKey().getEncoded()).getAlgorithm();
                AlgorithmIdentifier privateAlgorithm = PrivateKeyInfo.getInstance(jwk.toPrivateKey(provider).getEncoded())
                        .getPrivateKeyAlgorithm();

                assertEquals(curve + " public key OID", expectedOID, publicAlgorithm.getAlgorithm());
                assertEquals(curve + " private key OID", expectedOID, privateAlgorithm.getAlgorithm());
                assertNull(curve + " public key parameters", publicAlgorithm.getParameters());
                assertNull(curve + " private key parameters", privateAlgorithm.getParameters());

                KeyPair exported = jwk.toKeyPair();
                assertEquals(jwk.toPublicKey(), exported.getPublic());
                assertEquals(jwk.toPrivateKey(), exported.getPrivate());

                OctetKeyPair publicJWK = jwk.toPublicJWK();
                KeyPair publicPair = publicJWK.toKeyPair();
                assertEquals(exported.getPublic(), publicPair.getPublic());
                assertNull(publicPair.getPrivate());

                OctetKeyPair referenceJWK = new OctetKeyPair.Builder(jwk).privateKey(keyPair.getPrivate()).build();
                KeyPair referencePair = referenceJWK.toKeyPair();
                assertEquals(exported.getPublic(), referencePair.getPublic());
                assertSame(keyPair.getPrivate(), referencePair.getPrivate());

                assertEquals(Collections.singletonList(exported.getPublic()),
                             KeyConverter.toJavaKeys(Collections.singletonList(publicJWK)));
                assertEquals(Arrays.asList(exported.getPublic(), exported.getPrivate()),
                             KeyConverter.toJavaKeys(Collections.singletonList(jwk)));
        }
}
