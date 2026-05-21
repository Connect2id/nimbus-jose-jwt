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

package com.nimbusds.jose;

import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.junit.Test;

import javax.crypto.Mac;

import java.security.Signature;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;


public class ComposedJWSInputTest {


        @Test
        public void testOutput_base64URLEncodePayloadTrue() {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                // byte array output
                byte[] result = composedInput.toByteArray();
                String expected = jwsHeader.toBase64URL().toString() + '.' + payload.toBase64URL().toString();
                assertArrayEquals(expected.getBytes(), result);

                // string output
                assertEquals(expected, composedInput.toString());
        }


        @Test
        public void testOutput_base64URLEncodePayloadFalse() {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .base64URLEncodePayload(false)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                // byte array output
                byte[] result = composedInput.toByteArray();
                String expected = jwsHeader.toBase64URL().toString() + '.' + payload;
                assertArrayEquals(expected.getBytes(), result);

                // string output
                assertEquals(expected, composedInput.toString());
        }


        @Test
        public void testOutput_emptyPayload() {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .base64URLEncodePayload(false)
                        .build();
                Payload payload = new Payload("");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                // byte array output
                byte[] result = composedInput.toByteArray();
                String expected = jwsHeader.toBase64URL().toString() + '.';
                assertArrayEquals(expected.getBytes(), result);

                // string output
                assertEquals(expected, composedInput.toString());
        }


        @Test(expected = NullPointerException.class)
        public void testOutput_NullPayload() {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .base64URLEncodePayload(false)
                        .build();

                new ComposedJWSInput(jwsHeader, null).toByteArray();
        }


        @Test
        public void testApplyMac_base64EncodedPayloadTrue()
                throws Exception {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                OctetSequenceKey secretKey = new OctetSequenceKeyGenerator(256)
                        .generate();

                Mac mac = Mac.getInstance("HMACSHA256");
                mac.init(secretKey.toSecretKey());
                composedInput.apply(mac);
                byte[] hmacDigest = mac.doFinal();

                byte[] hmacInput = composedInput.toByteArray();
                mac = Mac.getInstance("HMACSHA256");
                mac.init(secretKey.toSecretKey());
                byte[] expectedHMACDigest = mac.doFinal(hmacInput);

                assertArrayEquals(expectedHMACDigest, hmacDigest);
        }


        @Test
        public void testApplyMac_base64EncodedPayloadFalse()
                throws Exception {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.HS256)
                        .base64URLEncodePayload(false)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                OctetSequenceKey secretKey = new OctetSequenceKeyGenerator(256)
                        .generate();

                Mac mac = Mac.getInstance("HMACSHA256");
                mac.init(secretKey.toSecretKey());
                composedInput.apply(mac);
                byte[] hmacDigest = mac.doFinal();

                byte[] hmacInput = composedInput.toByteArray();
                mac = Mac.getInstance("HMACSHA256");
                mac.init(secretKey.toSecretKey());
                byte[] expectedHMACDigest = mac.doFinal(hmacInput);

                assertArrayEquals(expectedHMACDigest, hmacDigest);
        }


        @Test
        public void testApplySignature_base64EncodedPayloadTrue()
                throws Exception {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();

                Signature signature = Signature.getInstance("SHA256withRSA");
                signature.initSign(rsaJWK.toRSAPrivateKey());
                composedInput.apply(signature);
                byte[] signatureOutput = signature.sign();

                signature = Signature.getInstance("SHA256withRSA");
                signature.initSign(rsaJWK.toRSAPrivateKey());
                signature.update(composedInput.toByteArray());
                byte[] expectedSignature = signature.sign();

                assertArrayEquals(expectedSignature, signatureOutput);
        }


        @Test
        public void testApplySignature_base64EncodedPayloadFalse()
                throws Exception {

                JWSHeader jwsHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .base64URLEncodePayload(false)
                        .build();
                Payload payload = new Payload("test payload");
                ComposedJWSInput composedInput = new ComposedJWSInput(jwsHeader, payload);

                RSAKey rsaJWK = new RSAKeyGenerator(2048).generate();

                Signature signature = Signature.getInstance("SHA256withRSA");
                signature.initSign(rsaJWK.toRSAPrivateKey());
                composedInput.apply(signature);
                byte[] signatureOutput = signature.sign();

                signature = Signature.getInstance("SHA256withRSA");
                signature.initSign(rsaJWK.toRSAPrivateKey());
                signature.update(composedInput.toByteArray());
                byte[] expectedSignature = signature.sign();

                assertArrayEquals(expectedSignature, signatureOutput);
        }
}