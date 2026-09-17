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

package com.nimbusds.jose.crypto;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.opts.MaxDecompressedPlainTextLength;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.util.Base64URL;
import org.junit.Test;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.*;

public class AESDecrypterTest {


        @Test
        public void testDeferredParams() throws Exception {

                Set<String> deferred = new HashSet<>(Arrays.asList("exp", "iat"));

                byte[] key = new byte[16]; // 128-bit AES key
                new SecureRandom().nextBytes(key);
                AESDecrypter decrypter = new AESDecrypter(new SecretKeySpec(key, "AES"), deferred);

                assertEquals(deferred, decrypter.getDeferredCriticalHeaderParams());
                assertEquals(Collections.singleton("b64"), decrypter.getProcessedCriticalHeaderParams());
                assertNotEquals(decrypter.getProcessedCriticalHeaderParams(), decrypter.getDeferredCriticalHeaderParams());
        }


        @Test
        public void testConstructorsWithOptions() throws Exception {

                byte[] key = new byte[16];
                new SecureRandom().nextBytes(key);
                SecretKey secretKey = new SecretKeySpec(key, "AES");
                OctetSequenceKey jwk = new OctetSequenceKey.Builder(Base64URL.encode(key)).build();
                Set<JWEDecrypterOption> opts = Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(5000));
                Set<String> defCrit = Collections.singleton("exp");

                assertNotNull(new AESDecrypter(secretKey, defCrit, opts));
                assertNotNull(new AESDecrypter(key, opts));
                assertNotNull(new AESDecrypter(jwk, opts));
                assertNotNull(new AESDecrypter(jwk, defCrit, opts));
        }


        @Test
        public void testMaxDecompressedPlainTextLengthOption() throws Exception {

                byte[] key = new byte[16];
                new SecureRandom().nextBytes(key);

                JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.A128KW, EncryptionMethod.A128GCM)
                        .compressionAlgorithm(CompressionAlgorithm.DEF)
                        .build();
                Payload payload = new Payload("Hello world, this is a compressed payload for AESDecrypter test!");
                JWEObject jweObject = new JWEObject(header, payload);

                AESEncrypter encrypter = new AESEncrypter(key);
                jweObject.encrypt(encrypter);

                String jweString = jweObject.serialize();

                // Decrypt with limit exceeding payload length
                JWEObject parsedJWE = JWEObject.parse(jweString);
                AESDecrypter decrypterSuccess = new AESDecrypter(key, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10_000)));
                parsedJWE.decrypt(decrypterSuccess);
                assertEquals(JWEObject.State.DECRYPTED, parsedJWE.getState());
                assertEquals(payload.toString(), parsedJWE.getPayload().toString());

                // Decrypt with limit lower than payload length
                parsedJWE = JWEObject.parse(jweString);
                AESDecrypter decrypterFail = new AESDecrypter(key, Collections.singleton((JWEDecrypterOption) new MaxDecompressedPlainTextLength(10)));
                try {
                        parsedJWE.decrypt(decrypterFail);
                        fail();
                } catch (JOSEException e) {
                        assertEquals("Couldn't decompress plain text: Decompressed plain text exceeds the maximum allowed length of 10 bytes", e.getMessage());
                }
        }
}
