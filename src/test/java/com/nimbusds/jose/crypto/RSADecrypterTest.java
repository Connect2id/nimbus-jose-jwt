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

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.opts.MaxDecompressedPlainTextLength;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.junit.Test;

import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.*;

public class RSADecrypterTest {

	@Test
	public void testConstructorsWithOptions() throws Exception {

		RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();
		RSAPrivateKey rsaPrivateKey = rsaJWK.toRSAPrivateKey();
		PrivateKey privateKey = rsaPrivateKey;

		Set<JWEDecrypterOption> opts = Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(5000));
		Set<String> defCrit = Collections.singleton("exp");

		assertNotNull(new RSADecrypter(rsaJWK, opts));
		assertNotNull(new RSADecrypter(rsaJWK, defCrit, opts));
		assertNotNull(new RSADecrypter(privateKey, defCrit, opts));
	}


	@Test
	public void testMaxDecompressedPlainTextLengthOption() throws Exception {

		RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();

		JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A128GCM)
			.compressionAlgorithm(CompressionAlgorithm.DEF)
			.build();
		Payload payload = new Payload("Hello world, this is a compressed RSA JWE payload!");
		JWEObject jweObject = new JWEObject(header, payload);

		RSAEncrypter encrypter = new RSAEncrypter(rsaJWK.toRSAPublicKey());
		jweObject.encrypt(encrypter);

		String jweString = jweObject.serialize();

		// Decrypt with limit exceeding payload length
		JWEObject parsedJWE = JWEObject.parse(jweString);
		RSADecrypter decrypterSuccess = new RSADecrypter(rsaJWK, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10_000)));
		parsedJWE.decrypt(decrypterSuccess);
		assertEquals(JWEObject.State.DECRYPTED, parsedJWE.getState());
		assertEquals(payload.toString(), parsedJWE.getPayload().toString());

		// Decrypt with limit lower than payload length
		parsedJWE = JWEObject.parse(jweString);
		RSADecrypter decrypterFail = new RSADecrypter(rsaJWK, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10)));
		try {
			parsedJWE.decrypt(decrypterFail);
			fail();
		} catch (JOSEException e) {
			assertEquals("Couldn't decompress plain text: Decompressed plain text exceeds the maximum allowed length of 10 bytes", e.getMessage());
		}
	}
}
