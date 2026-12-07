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
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.Test;

import java.security.interfaces.ECPrivateKey;
import java.util.Collections;
import java.util.Set;

import static org.junit.Assert.*;

public class ECDHDecrypterTest {

	@Test
	public void testConstructorsWithOptions() throws Exception {

		ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();
		ECPrivateKey privateKey = ecJWK.toECPrivateKey();

		Set<JWEDecrypterOption> opts = Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(5000));
		Set<String> defCrit = Collections.singleton("exp");

		assertNotNull(new ECDHDecrypter(ecJWK, opts));
		assertNotNull(new ECDHDecrypter(ecJWK, defCrit, opts));
		assertNotNull(new ECDHDecrypter(privateKey, defCrit, opts));
		assertNotNull(new ECDHDecrypter(privateKey, defCrit, Curve.P_256, opts));
	}


	@Test
	public void testMaxDecompressedPlainTextLengthOption() throws Exception {

		ECKey ecJWK = new ECKeyGenerator(Curve.P_256).generate();

		JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.ECDH_ES_A128KW, EncryptionMethod.A128GCM)
			.compressionAlgorithm(CompressionAlgorithm.DEF)
			.build();
		Payload payload = new Payload("Hello world, this is a compressed ECDH JWE payload!");
		JWEObject jweObject = new JWEObject(header, payload);

		ECDHEncrypter encrypter = new ECDHEncrypter(ecJWK.toECPublicKey());
		jweObject.encrypt(encrypter);

		String jweString = jweObject.serialize();

		// Decrypt with limit exceeding payload length
		JWEObject parsedJWE = JWEObject.parse(jweString);
		ECDHDecrypter decrypterSuccess = new ECDHDecrypter(ecJWK, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10_000)));
		parsedJWE.decrypt(decrypterSuccess);
		assertEquals(JWEObject.State.DECRYPTED, parsedJWE.getState());
		assertEquals(payload.toString(), parsedJWE.getPayload().toString());

		// Decrypt with limit lower than payload length
		parsedJWE = JWEObject.parse(jweString);
		ECDHDecrypter decrypterFail = new ECDHDecrypter(ecJWK, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10)));
		try {
			parsedJWE.decrypt(decrypterFail);
			fail();
		} catch (JOSEException e) {
			assertEquals("Couldn't decompress plain text: Decompressed plain text exceeds the maximum allowed length of 10 bytes", e.getMessage());
		}
	}
}
