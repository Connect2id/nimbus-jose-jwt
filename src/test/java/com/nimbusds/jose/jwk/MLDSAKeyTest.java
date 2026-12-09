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
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.MLDSATestSupport;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.crypto.MLDSAVerifier;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import junit.framework.TestCase;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAPrivateKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.net.URI;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Instant;
import java.util.*;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.Mockito.*;


/**
 * Tests the ML-DSA JWK class.
 *
 * @author Vladimir Dzhuvinov
 * @version 2026-12-07
 */
public class MLDSAKeyTest extends TestCase {


	public void testBuilderFromPublicKeyParameter() throws Exception {

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			MLDSAKey original = MLDSATestSupport.publicJWK(MLDSATestSupport.generateKeyPair(algorithm).getPublic());
			MLDSAKey jwk = new MLDSAKey.Builder(algorithm, original.getPub())
				.algorithm(null)
				.build();

			assertEquals(algorithm, jwk.getAlgorithm());
			assertFalse(jwk.isPrivate());
			assertEquals(original.toPublicKey(), jwk.toPublicKey());
			assertEquals(original.computeThumbprint(), jwk.computeThumbprint());
		}
	}


	public void testBuilderRejectsDifferentPrivateKeyAlgorithm() throws Exception {

		PublicKey publicKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic();
		PrivateKey privateKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_44).getPrivate();

		try {
			new MLDSAKey.Builder(publicKey).privateKey(privateKey);
			fail();
		} catch (IllegalArgumentException e) {
			assertTrue(e.getMessage().contains("algorithm mismatch"));
		}
	}


	public void testBuilderAcceptsOpaquePrivateKeyWithFamilyName() throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		PrivateKey privateKey = MLDSATestSupport.wrappedPrivateKey(pair.getPrivate(), "ML-DSA", null);

		MLDSAKey jwk = new MLDSAKey.Builder(pair.getPublic()).privateKey(privateKey).build();

		assertEquals(JWSAlgorithm.ML_DSA_65, jwk.getAlgorithm());
		assertSame(privateKey, jwk.toPrivateKey());
		IllegalStateException exception = assertException(IllegalStateException.class, jwk::toJSONObject);
		assertTrue(exception.getMessage().contains("seed is unavailable"));
		assertFalse(jwk.toPublicJWK().toJSONObject().containsKey("priv"));
	}


	public void testZeroSeedJWKs()
		throws Exception {

		// The ML-DSA-44 value is from RFC 9964 Appendix A.1.
		// OpenSSL 3.5 independently generated the keys used for all three thumbprints.
		String[] thumbprints = {
			"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
			"Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM",
			"tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"
		};
		String encodedSeed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
		byte[] seed = new byte[32];
		KeyFactory factory = KeyFactory.getInstance("ML-DSA", MLDSATestSupport.provider());

		for (int i = 0; i < thumbprints.length; i++) {
			JWSAlgorithm alg = MLDSATestSupport.ALGORITHMS.get(i);
			MLDSAPrivateKey key = (MLDSAPrivateKey)factory.generatePrivate(
				new MLDSAPrivateKeySpec(MLDSAParameterSpec.fromName(alg.getName()), seed));
			Map<String, Object> json = new HashMap<>();
			json.put("kty", "AKP");
			json.put("alg", alg.getName());
			json.put("pub", Base64URL.encode(key.getPublicKey().getPublicData()).toString());
			json.put("priv", encodedSeed);

			MLDSAKey parsed = MLDSAKey.parse(json);
			assertEquals(thumbprints[i], parsed.computeThumbprint().toString());
			assertEquals(json, parsed.toJSONObject());
			assertEquals(encodedSeed, new MLDSAKey.Builder(key.getPublicKey()).privateKey(key).build().getPriv().toString());
			assertFalse(new MLDSAKey.Builder(parsed).privateKey(null).build().isPrivate());
			assertFalse(parsed.toPublicJWK().toJSONObject().containsKey("priv"));
		}
	}


	public void testRejectsInvalidAKPKeyMaterial()
		throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey jwk = MLDSATestSupport.privateJWK(pair);
		Map<String, Object> json = jwk.toJSONObject();
		json.put("priv", Base64URL.encode(((MLDSAPrivateKey)pair.getPrivate()).getPrivateData()).toString());
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("32-byte seed"));

		json.put("priv", Base64URL.encode(new byte[32]).toString());
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("doesn't match"));

		json.put("priv", jwk.getPriv().toString() + "=");
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("base64url"));

		json.put("priv", null);
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("32-byte seed"));

		json.remove("priv");
		String publicKey = jwk.getPub().toString();
		json.put("pub", "!" + publicKey.substring(1));
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("base64url"));

		Base64URL shortPublicKey = Base64URL.encode(new byte[1951]);
		json.put("pub", shortPublicKey.toString());
		assertTrue(assertException(ParseException.class, () -> MLDSAKey.parse(json)).getMessage().contains("1952 bytes"));
		assertException(IllegalArgumentException.class, () -> new MLDSAKey.Builder(JWSAlgorithm.ML_DSA_65, shortPublicKey));
	}


	public void testParseWithNullJSONObject() {

		assertException(NullPointerException.class, () -> MLDSAKey.parse("null"));
	}


	public void testExpandedJCAKeyCanSignButCannotExportPrivateAKPJWK()
		throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAPrivateKey generated = (MLDSAPrivateKey)pair.getPrivate();
		PrivateKey expanded = KeyFactory.getInstance("ML-DSA", MLDSATestSupport.provider()).generatePrivate(
			new MLDSAPrivateKeySpec(MLDSAParameterSpec.ml_dsa_65, generated.getPrivateData(),
				generated.getPublicKey().getPublicData()));
		MLDSAKey jwk = new MLDSAKey.Builder(pair.getPublic()).privateKey(expanded).build();

		byte[] message = "expanded ML-DSA key".getBytes(UTF_8);
		Signature signature = Signature.getInstance("ML-DSA-65", MLDSATestSupport.provider());
		signature.initSign(jwk.toPrivateKey(signature.getProvider()));
		signature.update(message);
		byte[] signed = signature.sign();
		signature.initVerify(jwk.toPublicKey(signature.getProvider()));
		signature.update(message);
		assertTrue(signature.verify(signed));

		IllegalStateException exception = assertException(IllegalStateException.class, jwk::toJSONObject);
		assertTrue(exception.getMessage().contains("seed is unavailable"));
		Map<String, Object> publicJSON = jwk.toPublicJWK().toJSONObject();
		assertEquals("AKP", publicJSON.get("kty"));
		assertFalse(publicJSON.containsKey("priv"));
	}


	public void testBuilderRejectsDifferentAlgorithmOverride() throws Exception {

		PublicKey publicKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic();

		try {
			new MLDSAKey.Builder(publicKey).algorithm(JWSAlgorithm.ML_DSA_44);
			fail();
		} catch (IllegalArgumentException e) {
			assertEquals("The JWS algorithm must match the ML-DSA key algorithm", e.getMessage());
		}
	}


	public void testParseCertificateEncodesOnce() throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate realCert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, pair);
		X509Certificate cert = mock(X509Certificate.class);
		when(cert.getPublicKey()).thenReturn(pair.getPublic());
		when(cert.getSerialNumber()).thenReturn(realCert.getSerialNumber());
		when(cert.getEncoded()).thenReturn(realCert.getEncoded());
		MLDSAKey.parse(cert);
		verify(cert, times(1)).getEncoded();
	}


	public void testGenericJWKParseInfersMLDSAAlgorithmOnce() throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate realCert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, pair);
		PublicKey publicKey = mock(PublicKey.class);
		when(publicKey.getAlgorithm()).thenReturn("ML-DSA");
		when(publicKey.getEncoded()).thenReturn(pair.getPublic().getEncoded());
		X509Certificate cert = mock(X509Certificate.class);
		when(cert.getPublicKey()).thenReturn(publicKey);
		when(cert.getSerialNumber()).thenReturn(realCert.getSerialNumber());
		when(cert.getEncoded()).thenReturn(realCert.getEncoded());

		JWK jwk = JWK.parse(cert);

		assertTrue(jwk instanceof MLDSAKey);
		assertEquals(JWSAlgorithm.ML_DSA_65, jwk.getAlgorithm());
		verify(cert, times(1)).getPublicKey();
		verify(publicKey, times(1)).getAlgorithm();
	}


	public void testParseCertificateWrapsRuntimeException() throws Exception {

		X509Certificate cert = mock(X509Certificate.class);
		when(cert.getPublicKey()).thenReturn(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic());
		when(cert.getSerialNumber()).thenReturn(java.math.BigInteger.ONE);
		when(cert.getEncoded()).thenThrow(new IllegalStateException("failure"));
		JOSEException exception = assertException(JOSEException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(cert);
			}
		});
		assertEquals("Couldn't parse X.509 certificate: failure", exception.getMessage());
		assertTrue(exception.getCause() instanceof IllegalStateException);
	}


	public void testParseCertificateEncodingFailure() throws Exception {

		X509Certificate cert = mock(X509Certificate.class);
		when(cert.getPublicKey()).thenReturn(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic());
		when(cert.getEncoded()).thenThrow(new CertificateEncodingException("failure"));
		JOSEException exception = assertException(JOSEException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(cert);
			}
		});
		assertEquals("Couldn't encode x5c parameter: failure", exception.getMessage());
		assertTrue(exception.getCause() instanceof CertificateEncodingException);
	}


	public void testNonPrivateMethodsDoNotExposeBouncyCastleTypes() {

		for (java.lang.reflect.Method method : MLDSAKey.class.getDeclaredMethods()) {
			if (java.lang.reflect.Modifier.isPrivate(method.getModifiers())) {
				continue;
			}
			assertFalse(method.toString(), method.getReturnType().getName().startsWith("org.bouncycastle."));
			for (Class<?> type : method.getParameterTypes()) {
				assertFalse(method.toString(), type.getName().startsWith("org.bouncycastle."));
			}
			for (Class<?> type : method.getExceptionTypes()) {
				assertFalse(method.toString(), type.getName().startsWith("org.bouncycastle."));
			}
		}
	}


	public void testRoundTripsJWKRepresentations()
		throws Exception {

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			KeyPair keyPair = MLDSATestSupport.generateKeyPair(algorithm);
			MLDSAKey privateJWK = MLDSATestSupport.privateJWK(keyPair);
			MLDSAKey publicJWK = (MLDSAKey) privateJWK.toPublicJWK();

			assertEquals(algorithm, privateJWK.getAlgorithm());
			assertTrue(privateJWK.isPrivate());
			assertFalse(publicJWK.isPrivate());

			Map<String, Object> privateJSON = privateJWK.toJSONObject();
			assertEquals("AKP", privateJSON.get("kty"));
			assertEquals(algorithm.getName(), privateJSON.get("alg"));
			assertTrue(privateJSON.containsKey("pub"));
			assertEquals(Base64URL.encode(((MLDSAPrivateKey)keyPair.getPrivate()).getSeed()).toString(),
				privateJSON.get("priv"));

			Map<String, Object> publicJSON = publicJWK.toJSONObject();
			assertEquals("AKP", publicJSON.get("kty"));
			assertEquals(algorithm.getName(), publicJSON.get("alg"));
			assertTrue(publicJSON.containsKey("pub"));
			assertFalse(publicJSON.containsKey("priv"));

			assertEquals(privateJWK.computeThumbprint(), publicJWK.computeThumbprint());
			assertTrue(privateJWK.size() > 0);

			assertEquals(privateJWK, MLDSAKey.parse(privateJSON));
			assertEquals(publicJWK, MLDSAKey.parse(publicJSON));
			assertEquals(privateJWK.hashCode(), MLDSAKey.parse(privateJSON).hashCode());
			assertEquals(publicJWK.hashCode(), MLDSAKey.parse(publicJSON).hashCode());
			assertEquals(privateJWK, MLDSAKey.parse(privateJWK.toJSONString()));
		}
	}


	public void testRoundTripsJDKProviderKeys()
		throws Exception {

		Provider provider = Security.getProvider("SUN");
		assertNotNull("The SUN JCA provider is required", provider);
		byte[] message = "ML-DSA JCA interoperability".getBytes(UTF_8);

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			KeyPair keyPair = KeyPairGenerator.getInstance(algorithm.getName(), provider).generateKeyPair();
			MLDSAKey original = new MLDSAKey.Builder(keyPair.getPublic())
				.privateKey(keyPair.getPrivate())
				.build();
			KeyPair converted = original.toKeyPair(provider);
			assertEquals(keyPair.getPublic(), converted.getPublic());
			assertEquals(keyPair.getPrivate(), converted.getPrivate());
			MLDSAKey parsedPrivate = MLDSAKey.parse(original.toJSONString());
			MLDSAKey parsedPublic = MLDSAKey.parse(original.toPublicJWK().toJSONString());

			assertEquals(keyPair.getPublic(), parsedPrivate.toKeyPair(provider).getPublic());
			assertEquals(keyPair.getPublic(), parsedPublic.toPublicKey(provider));
			assertNull(parsedPublic.toPrivateKey(provider));
			assertEquals(algorithm, parsedPrivate.getAlgorithm());
			assertEquals(original, parsedPrivate);
			assertEquals(original.computeThumbprint(), parsedPublic.computeThumbprint());
			assertTrue(Arrays.equals(keyPair.getPublic().getEncoded(), parsedPublic.toPublicKey().getEncoded()));
			assertNull(parsedPublic.toPrivateKey());

			Signature signer = Signature.getInstance(algorithm.getName(), provider);
			signer.initSign(keyPair.getPrivate());
			signer.update(message);
			Signature verifier = Signature.getInstance(algorithm.getName(), MLDSATestSupport.provider());
			verifier.initVerify(parsedPublic.toPublicKey(verifier.getProvider()));
			verifier.update(message);
			assertTrue(algorithm.getName(), verifier.verify(signer.sign()));

			signer = Signature.getInstance(algorithm.getName(), MLDSATestSupport.provider());
			signer.initSign(parsedPrivate.toPrivateKey(signer.getProvider()));
			signer.update(message);
			verifier = Signature.getInstance(algorithm.getName(), provider);
			verifier.initVerify(keyPair.getPublic());
			verifier.update(message);
			assertTrue(algorithm.getName(), verifier.verify(signer.sign()));
		}
	}


	public void testEqualityWithNonExportablePrivateKeys()
		throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		PrivateKey handle = MLDSATestSupport.wrappedPrivateKey(pair.getPrivate(), JWSAlgorithm.ML_DSA_65.getName(), null);
		PrivateKey otherHandle = MLDSATestSupport.wrappedPrivateKey(pair.getPrivate(), JWSAlgorithm.ML_DSA_65.getName(), null);
		MLDSAKey opaque = MLDSATestSupport.privateJWK(handle, pair.getPublic());
		MLDSAKey copy = new MLDSAKey.Builder(opaque).build();
		MLDSAKey other = MLDSATestSupport.privateJWK(otherHandle, pair.getPublic());
		MLDSAKey exportable = MLDSATestSupport.privateJWK(pair);
		MLDSAKey publicOnly = new MLDSAKey.Builder(opaque.toPublicJWK()).build();

		assertEquals(opaque, opaque);
		assertEquals(opaque, copy);
		assertEquals(copy, opaque);
		assertEquals(opaque.hashCode(), copy.hashCode());
		assertFalse(opaque.equals(other));
		assertFalse(other.equals(opaque));
		assertFalse(opaque.equals(exportable));
		assertFalse(exportable.equals(opaque));
		assertFalse(opaque.equals(publicOnly));
		assertFalse(publicOnly.equals(opaque));
		Set<MLDSAKey> keys = new HashSet<>();
		keys.add(opaque);
		assertTrue(keys.contains(copy));
		assertFalse(keys.contains(other));
	}


	public void testPreservesParsedDataOnlyKeyPaths()
		throws Exception {

		Provider provider = MLDSATestSupport.provider();

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			MLDSAKey original = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(algorithm));
			MLDSAKey parsedPrivate = MLDSAKey.parse(original.toJSONObject());
			MLDSAKey parsedPublic = MLDSAKey.parse(original.toPublicJWK().toJSONObject());
			KeyRevocation revocation = new KeyRevocation(
				Date.from(Instant.parse("2026-04-01T00:00:00Z")),
				KeyRevocation.Reason.UNSPECIFIED);

			assertTrue(parsedPrivate.size() > 0);
			assertTrue(parsedPublic.size() > 0);
			assertEquals(algorithm.getName(), parsedPrivate.toPrivateKey(provider).getAlgorithm());
			assertEquals(algorithm.getName(), parsedPrivate.toPublicKey(provider).getAlgorithm());
			assertEquals(algorithm.getName(), parsedPublic.toPublicKey(provider).getAlgorithm());

			MLDSAKey revoked = (MLDSAKey) parsedPrivate.toRevokedJWK(revocation);
			assertEquals(revocation, revoked.getKeyRevocation());
			Map<String, Object> revokedJSON = revoked.toJSONObject();
			assertTrue(revokedJSON.containsKey(MLDSAKey.PUBLIC_KEY_PARAMETER));
			assertTrue(revokedJSON.containsKey(MLDSAKey.PRIVATE_KEY_PARAMETER));
		}
	}


	public void testSupportsAsymmetricJWKConversions()
		throws Exception {

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			KeyPair keyPair = MLDSATestSupport.generateKeyPair(algorithm);
			MLDSAKey key = MLDSATestSupport.privateJWK(keyPair);
			MLDSAKey publicKey = MLDSATestSupport.publicJWK(keyPair.getPublic());
			MLDSAKey parsed = MLDSAKey.parse(key.toJSONObject());

			assertEquals(key.toPublicKey(), key.toKeyPair().getPublic());
			assertEquals(key.toPrivateKey(), key.toKeyPair().getPrivate());

			assertNull(publicKey.toPrivateKey());
			assertNull(publicKey.toKeyPair().getPrivate());
			assertEquals(key.toPublicKey(), parsed.toPublicKey());
			assertEquals(key.toPrivateKey(), parsed.toPrivateKey());
		}
	}


	public void testSupportsWrappedNonBouncyCastleKeys()
		throws Exception {

		Provider provider = MLDSATestSupport.provider();

		for (JWSAlgorithm algorithm : MLDSATestSupport.ALGORITHMS) {
			KeyPair keyPair = MLDSATestSupport.generateKeyPair(algorithm);
			PrivateKey wrappedPrivate =
				MLDSATestSupport.wrappedPrivateKey(keyPair.getPrivate(), "ML-DSA");
			PublicKey wrappedPublic =
				MLDSATestSupport.wrappedPublicKey(keyPair.getPublic(), "ML-DSA");
			MLDSAKey privateJWK = MLDSATestSupport.privateJWK(wrappedPrivate, wrappedPublic);
			MLDSAKey publicJWK = MLDSATestSupport.publicJWK(wrappedPublic);

			assertEquals(algorithm, privateJWK.getAlgorithm());
			assertEquals(algorithm, publicJWK.getAlgorithm());
			assertTrue(privateJWK.size() > 0);
			assertTrue(publicJWK.size() > 0);

			Map<String, Object> privateJSON = privateJWK.toJSONObject();
			assertEquals(algorithm.getName(), privateJSON.get("alg"));
			assertTrue(privateJSON.containsKey("pub"));
			assertEquals(Base64URL.encode(((MLDSAPrivateKey)keyPair.getPrivate()).getSeed()).toString(),
				privateJSON.get("priv"));

			Map<String, Object> publicJSON = publicJWK.toJSONObject();
			assertEquals(algorithm.getName(), publicJSON.get("alg"));
			assertTrue(publicJSON.containsKey("pub"));
			assertFalse(publicJSON.containsKey("priv"));

			assertEquals(algorithm.getName(), privateJWK.toPrivateKey(provider).getAlgorithm());
			assertEquals(algorithm.getName(), publicJWK.toPublicKey(provider).getAlgorithm());
		}
	}


	public void testParsesX509Certificate()
		throws Exception {

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair);

		MLDSAKey mldsaKey = MLDSAKey.parse(cert);

		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
		assertEquals(1, mldsaKey.getX509CertChain().size());
		assertNotNull(mldsaKey.getX509CertSHA256Thumbprint());
		assertTrue(mldsaKey.matches(cert));
	}


	public void testLoadsFromKeyStore()
		throws Exception {

		KeyStore keyStore = KeyStore.getInstance("BKS", MLDSATestSupport.provider());
		keyStore.load(null, "secret".toCharArray());

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, keyPair);

		keyStore.setKeyEntry("1", keyPair.getPrivate(), "1234".toCharArray(), new Certificate[] {cert});

		MLDSAKey mldsaKey = MLDSAKey.load(keyStore, "1", "1234".toCharArray());
		assertNotNull(mldsaKey);
		assertEquals("1", mldsaKey.getKeyID());
		assertTrue(mldsaKey.isPrivate());
		assertEquals(JWSAlgorithm.ML_DSA_65, mldsaKey.getAlgorithm());
	}


	public void testLoadsFromJDKPKCS12KeyStore() throws Exception {

		KeyStore keyStore = KeyStore.getInstance("PKCS12", "SUN");
		char[] pin = "test-password".toCharArray();
		keyStore.load(null, pin);

		JWSAlgorithm algorithm = JWSAlgorithm.ML_DSA_65;
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(algorithm);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(algorithm, keyPair);
		MLDSAKey original = MLDSATestSupport.privateJWK(keyPair);
		PrivateKey privateKey = original.toPrivateKey(keyStore.getProvider());
		keyStore.setKeyEntry("ml-dsa", privateKey, pin, new Certificate[]{cert});

		MLDSAKey loaded = MLDSAKey.load(keyStore, "ml-dsa", pin);
		assertTrue(loaded.isPrivate());
		assertEquals("ml-dsa", loaded.getKeyID());
		assertTrue(loaded.matches(cert));
		assertEquals(original.getPriv(), loaded.getPriv());
	}


	public void testLoadsAndSignsWithSunJSSEPKCS12KeyStore() throws Exception {

		KeyStore keyStore = KeyStore.getInstance("PKCS12", "SunJSSE");
		char[] pin = "test-password".toCharArray();
		keyStore.load(null, pin);

		JWSAlgorithm algorithm = JWSAlgorithm.ML_DSA_65;
		KeyPair keyPair = MLDSATestSupport.generateKeyPair(algorithm);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(algorithm, keyPair);
		keyStore.setKeyEntry("ml-dsa", keyPair.getPrivate(), pin, new Certificate[]{cert});

		MLDSAKey loaded = MLDSAKey.load(keyStore, "ml-dsa", pin);
		assertTrue(loaded.isPrivate());
		MLDSASigner signer = new MLDSASigner(loaded);
		MLDSAVerifier verifier = new MLDSAVerifier(MLDSAKey.parse(cert));
		JWSHeader header = new JWSHeader.Builder(algorithm).build();
		byte[] input = "SunJSSE PKCS12".getBytes(UTF_8);
		assertTrue(verifier.verify(header, input, signer.sign(header, input)));

		signer.getJCAContext().setProvider(keyStore.getProvider());
		JOSEException exception = assertException(JOSEException.class, () -> signer.sign(header, input));
		assertTrue(exception.getCause() instanceof NoSuchAlgorithmException);
	}


	public void testLoadsOpaquePrivateKeyWithoutSigningService() throws Exception {

		JWSAlgorithm algorithm = JWSAlgorithm.ML_DSA_65;
		KeyPair pair = MLDSATestSupport.generateKeyPair(algorithm);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(algorithm, pair);
		PrivateKey handle = MLDSATestSupport.wrappedPrivateKey(pair.getPrivate(), algorithm.getName(), null);
		KeyStoreSpi spi = mock(KeyStoreSpi.class);
		when(spi.engineGetCertificate("key")).thenReturn(cert);
		when(spi.engineGetKey("key", null)).thenReturn(handle);
		KeyStore keyStore = new KeyStore(spi, Security.getProvider("SunJSSE"), "test") {};
		keyStore.load(null, null);

		MLDSAKey jwk = MLDSAKey.load(keyStore, "key", null);
		assertSame(handle, jwk.toPrivateKey());
		assertTrue(jwk.matches(cert));
	}


	public void testLoadsPublicKeyWhenKeyStorePrivateKeyHasNoParameterSet()
		throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		X509Certificate cert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, pair);
		PrivateKey handle = MLDSATestSupport.wrappedPrivateKey(pair.getPrivate(), "ML-DSA", null);
		KeyStoreSpi spi = mock(KeyStoreSpi.class);
		when(spi.engineGetCertificate("key")).thenReturn(cert);
		when(spi.engineGetKey("key", null)).thenReturn(handle);
		KeyStore keyStore = new KeyStore(spi, MLDSATestSupport.provider(), "test") {};
		keyStore.load(null, null);

		MLDSAKey jwk = MLDSAKey.load(keyStore, "key", null);
		assertFalse(jwk.isPrivate());
		assertTrue(jwk.matches(cert));
	}


	public void testParsesOptionalMetadata()
		throws Exception {

		MLDSAKey key = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65));
		Map<String, Object> json = new HashMap<String, Object>(key.toJSONObject());
		KeyRevocation revocation = new KeyRevocation(
			Date.from(Instant.parse("2026-04-02T00:00:00Z")),
			KeyRevocation.Reason.UNSPECIFIED);

		json.put("kid", "kid-1");
		json.put("use", "sig");
		json.put("key_ops", Arrays.asList("sign", "verify"));
		json.put("x5u", "https://example.invalid/cert.pem");
		json.put("x5t", Base64URL.encode("thumbprint".getBytes(UTF_8)).toString());
		json.put("x5t#S256", Base64URL.encode("thumbprint256".getBytes(UTF_8)).toString());
		json.put("exp", Instant.parse("2026-04-03T00:00:00Z").getEpochSecond());
		json.put("nbf", Instant.parse("2026-04-04T00:00:00Z").getEpochSecond());
		json.put("iat", Instant.parse("2026-04-05T00:00:00Z").getEpochSecond());
		json.put("revoked", revocation.toJSONObject());

		MLDSAKey parsed = MLDSAKey.parse(json);

		assertEquals("kid-1", parsed.getKeyID());
		assertEquals(KeyUse.SIGNATURE, parsed.getKeyUse());
		Set<KeyOperation> expectedKeyOps = new HashSet<KeyOperation>(Arrays.asList(KeyOperation.SIGN, KeyOperation.VERIFY));
		assertEquals(expectedKeyOps, parsed.getKeyOperations());
		assertEquals(URI.create("https://example.invalid/cert.pem"), parsed.getX509CertURL());
		assertEquals(Base64URL.encode("thumbprint".getBytes(UTF_8)).toString(), parsed.toJSONObject().get("x5t"));
		assertEquals(Base64URL.encode("thumbprint256".getBytes(UTF_8)), parsed.getX509CertSHA256Thumbprint());
		assertEquals(Date.from(Instant.parse("2026-04-03T00:00:00Z")), parsed.getExpirationTime());
		assertEquals(Date.from(Instant.parse("2026-04-04T00:00:00Z")), parsed.getNotBeforeTime());
		assertEquals(Date.from(Instant.parse("2026-04-05T00:00:00Z")), parsed.getIssueTime());
		assertEquals(revocation, parsed.getKeyRevocation());
	}


	public void testRejectsUnsupportedKeyTypeOnParse() {

		Map<String, Object> json = new HashMap<String, Object>();
		json.put("kty", "ML-DSA");
		json.put("alg", JWSAlgorithm.ML_DSA_65.getName());
		json.put("pub", "AQI");

		ParseException exception = assertException(ParseException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(json);
			}
		});
		assertTrue(exception.getMessage().contains("kty"));
	}


	public void testRejectsUnsupportedAlgorithmOnParse() {

		Map<String, Object> json = new HashMap<String, Object>();
		json.put("kty", "AKP");
		json.put("alg", "ML-DSA-999");
		json.put("pub", Base64URL.encode("abc".getBytes(UTF_8)).toString());

		ParseException exception = assertException(ParseException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(json);
			}
		});
		assertTrue(exception.getMessage().contains("Unsupported ML-DSA JWS algorithm"));
	}


	public void testRejectsMissingPublicKeyOnParse() {

		Map<String, Object> json = new HashMap<String, Object>();
		json.put("kty", "AKP");
		json.put("alg", JWSAlgorithm.ML_DSA_65.getName());

		ParseException exception = assertException(ParseException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(json);
			}
		});
		assertEquals("Missing public key \"pub\" parameter", exception.getMessage());
	}


	public void testTreatsEmptyCertificateChainAsAbsentOnParse()
		throws Exception {

		MLDSAKey key = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65));
		Map<String, Object> json = new HashMap<String, Object>(key.toJSONObject());
		json.put("x5c", Collections.emptyList());

		MLDSAKey parsed = MLDSAKey.parse(json);

		assertNull(parsed.getX509CertChain());
		assertNull(parsed.getParsedX509CertChain());
	}


	public void testRejectsMalformedRevocationOnParse() {

		Map<String, Object> json = new HashMap<String, Object>();
		json.put("kty", "AKP");
		json.put("alg", JWSAlgorithm.ML_DSA_65.getName());
		json.put("pub", Base64URL.encode(new byte[1952]).toString());
		json.put("revoked", "not-an-object");

		ParseException exception = assertException(ParseException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(json);
			}
		});
		assertTrue(exception.getMessage().contains("revoked"));
	}


	public void testRejectsInvalidCertificateChainOnParse() {

		MLDSAKey key = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPairUnchecked(JWSAlgorithm.ML_DSA_65));
		Map<String, Object> json = new HashMap<String, Object>(key.toJSONObject());
		json.put("x5c", Collections.singletonList(Base64.encode("not-a-certificate".getBytes(UTF_8)).toString()));

		ParseException exception = assertException(ParseException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				MLDSAKey.parse(json);
			}
		});
		assertTrue(exception.getMessage().contains("x5c"));
	}


	public void testRejectsMismatchedX509CertificateChain()
		throws Exception {

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		KeyPair otherKeyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		final X509Certificate otherCert = MLDSATestSupport.generateSelfSignedCertificate(JWSAlgorithm.ML_DSA_65, otherKeyPair);
		MLDSAKey key = MLDSATestSupport.privateJWK(keyPair);

		assertFalse(key.matches(otherCert));

		IllegalArgumentException exception = assertException(IllegalArgumentException.class, new TestAction() {
			@Override
			public void run() throws Exception {
				new MLDSAKey.Builder(key)
					.x509CertChain(Collections.singletonList(Base64.encode(otherCert.getEncoded())))
					.build();
			}
		});
		assertTrue(exception.getMessage().contains("must match the JWK type and public parameters"));
	}


	public void testRejectsInvalidMlDsaKeyObjects()
		throws Exception {

		PublicKey publicKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic();
		IllegalArgumentException privateException = assertException(IllegalArgumentException.class, new TestAction() {
			@Override
			public void run() {
				new MLDSAKey.Builder(publicKey)
					.privateKey(MLDSATestSupport.invalidPrivateKey());
			}
		});
		assertTrue(privateException.getMessage().contains("Invalid ML-DSA private key"));

		IllegalArgumentException publicException = assertException(IllegalArgumentException.class, new TestAction() {
			@Override
			public void run() {
				new MLDSAKey.Builder(MLDSATestSupport.invalidPublicKey());
			}
		});
		assertTrue(publicException.getMessage().contains("Invalid ML-DSA public key"));
	}


	public void testRejectsMismatchedMlDsaKeyPairAlgorithms()
		throws Exception {

		PrivateKey privateKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_44).getPrivate();
		PublicKey publicKey = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65).getPublic();

		IllegalArgumentException exception = assertException(IllegalArgumentException.class, new TestAction() {
			@Override
			public void run() {
				new MLDSAKey.Builder(publicKey).privateKey(privateKey);
			}
		});
		assertTrue(exception.getMessage().contains("algorithm mismatch"));
		assertTrue(exception.getMessage().contains(JWSAlgorithm.ML_DSA_44.getName()));
		assertTrue(exception.getMessage().contains(JWSAlgorithm.ML_DSA_65.getName()));
	}


	public void testRejectsMismatchedMlDsaKeyPairWithSameAlgorithm()
		throws Exception {

		JWSAlgorithm algorithm = JWSAlgorithm.ML_DSA_65;
		KeyPair pair = MLDSATestSupport.generateKeyPair(algorithm);
		PublicKey unrelatedPublicKey = MLDSATestSupport.generateKeyPair(algorithm).getPublic();
		Base64URL unrelatedPublicData = MLDSATestSupport.publicJWK(unrelatedPublicKey).getPub();

		PrivateKey privateKey = pair.getPrivate();
		PrivateKey wrappedPrivateKey = MLDSATestSupport.wrappedPrivateKey(privateKey, "ML-DSA");
		MLDSAPrivateKey opaqueKey = mock(MLDSAPrivateKey.class);
		when(opaqueKey.getAlgorithm()).thenReturn("ML-DSA");
		when(opaqueKey.getPublicKey()).thenReturn(((MLDSAPrivateKey)privateKey).getPublicKey());

		for (PrivateKey candidate : Arrays.asList(privateKey, wrappedPrivateKey, opaqueKey)) {
			IllegalArgumentException error = assertException(IllegalArgumentException.class,
				() -> new MLDSAKey.Builder(unrelatedPublicKey).privateKey(candidate));
			assertEquals("ML-DSA public and private keys do not match", error.getMessage());
			assertException(IllegalArgumentException.class,
				() -> new MLDSAKey.Builder(algorithm, unrelatedPublicData).privateKey(candidate));
		}
	}


	public void testRejectsWrappedPublicKeyWithMalformedEncodingWhenExtractingPublicData()
		throws Exception {

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		PublicKey wrappedPublic = MLDSATestSupport.wrappedPublicKey(
			keyPair.getPublic(),
			JWSAlgorithm.ML_DSA_65.getName(),
			new byte[] {1, 2, 3});
		MLDSAKey key = MLDSATestSupport.publicJWK(wrappedPublic);

		IllegalStateException exception = assertException(IllegalStateException.class, new TestAction() {
			@Override
			public void run() {
				key.size();
			}
		});
		assertTrue(exception.getMessage().contains("Unable to extract ML-DSA public key bytes"));
	}


	public void testRejectsWrappedPrivateKeyWithMalformedEncodingWhenBuilding()
		throws Exception {

		KeyPair keyPair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		PrivateKey wrappedPrivate = MLDSATestSupport.wrappedPrivateKey(
			keyPair.getPrivate(),
			JWSAlgorithm.ML_DSA_65.getName(),
			new byte[] {1, 2, 3});
		IllegalArgumentException exception = assertException(IllegalArgumentException.class,
			() -> MLDSATestSupport.privateJWK(wrappedPrivate, keyPair.getPublic()));
		assertEquals("Invalid ML-DSA private key", exception.getMessage());
	}


	public void testWrapsUncheckedKeyEncodingErrorsWhenConvertingToJCAKeys()
		throws Exception {

		KeyPair pair = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		PublicKey publicKey = mock(PublicKey.class);
		when(publicKey.getAlgorithm()).thenReturn("ML-DSA-65");
		IllegalArgumentException publicError = new IllegalArgumentException("Invalid public key encoding");
		when(publicKey.getEncoded()).thenReturn(pair.getPublic().getEncoded()).thenThrow(publicError);

		PrivateKey privateKey = mock(PrivateKey.class);
		when(privateKey.getAlgorithm()).thenReturn("ML-DSA-65");
		IllegalStateException privateError = new IllegalStateException("Private key encoding unavailable");
		when(privateKey.getEncoded()).thenReturn(pair.getPrivate().getEncoded()).thenThrow(privateError);

		MLDSAKey jwk = new MLDSAKey.Builder(publicKey).privateKey(privateKey).build();
		assertSame(publicError, assertException(JOSEException.class, jwk::toPublicKey).getCause());
		assertSame(privateError, assertException(JOSEException.class, jwk::toPrivateKey).getCause());
	}


	public void testUsesStandardJCAProviderLookupWhenExportingKeys()
		throws Exception {

		KeyPair original = MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65);
		MLDSAKey parsed = MLDSAKey.parse(MLDSATestSupport.privateJWK(original).toJSONObject());
		final KeyFactory factory;
		try {
			factory = KeyFactory.getInstance("ML-DSA");
		} catch (NoSuchAlgorithmException e) {
			assertTrue(assertException(JOSEException.class, parsed::toPublicKey).getCause() instanceof NoSuchAlgorithmException);
			assertTrue(assertException(JOSEException.class, parsed::toPrivateKey).getCause() instanceof NoSuchAlgorithmException);
			assertNotNull(parsed.toKeyPair(MLDSATestSupport.provider()).getPrivate());
			return;
		}
		PublicKey expectedPublic = factory.generatePublic(new X509EncodedKeySpec(original.getPublic().getEncoded()));
		PrivateKey expectedPrivate = factory.generatePrivate(new PKCS8EncodedKeySpec(original.getPrivate().getEncoded()));

		assertEquals(expectedPublic, parsed.toPublicKey());
		assertEquals(expectedPrivate, parsed.toPrivateKey());
		assertEquals(expectedPublic.getClass(), parsed.toPublicKey(null).getClass());
		assertEquals(expectedPrivate.getClass(), parsed.toPrivateKey(null).getClass());
	}


	public void testExplicitProviderUsesItsOwnKeyFactory()
		throws Exception {

		MLDSAKey parsed = MLDSAKey.parse(
			MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65)).toJSONObject());

		PrivateKey defaultPrivateKey = parsed.toPrivateKey();
		PublicKey defaultPublicKey = parsed.toPublicKey();

		Provider provider1 = new BouncyCastleProvider();
		Provider provider2 = new BouncyCastleProvider();

		PrivateKey providerPrivateKey1 = parsed.toPrivateKey(provider1);
		PublicKey providerPublicKey1 = parsed.toPublicKey(provider1);
		PrivateKey providerPrivateKey2 = parsed.toPrivateKey(provider2);
		PublicKey providerPublicKey2 = parsed.toPublicKey(provider2);

		assertNotSame(defaultPrivateKey, providerPrivateKey1);
		assertNotSame(defaultPublicKey, providerPublicKey1);
		assertNotSame(providerPrivateKey1, providerPrivateKey2);
		assertNotSame(providerPublicKey1, providerPublicKey2);
	}


	public void testMarksKeysAsRevokedOnlyOnce()
		throws Exception {

		MLDSAKey key = MLDSATestSupport.privateJWK(MLDSATestSupport.generateKeyPair(JWSAlgorithm.ML_DSA_65));
		KeyRevocation revocation = new KeyRevocation(new Date(), KeyRevocation.Reason.UNSPECIFIED);
		final MLDSAKey revoked = (MLDSAKey) key.toRevokedJWK(revocation);

		assertNotNull(revoked.getKeyRevocation());

		IllegalStateException exception = assertException(IllegalStateException.class, new TestAction() {
			@Override
			public void run() {
				revoked.toRevokedJWK(revocation);
			}
		});
		assertTrue(exception.getMessage().contains("Already revoked"));
	}


	private interface TestAction {

		void run() throws Exception;
	}


	private static <T extends Throwable> T assertException(final Class<T> exceptionClass, final TestAction action) {

		try {
			action.run();
		} catch (Throwable e) {
			if (exceptionClass.isInstance(e)) {
				return exceptionClass.cast(e);
			}
			AssertionError assertionError = new AssertionError(
				"Unexpected exception type, expected " + exceptionClass.getName() + " but got " + e.getClass().getName());
			assertionError.initCause(e);
			throw assertionError;
		}

		fail("Expected exception " + exceptionClass.getName());
		return null;
	}
}
