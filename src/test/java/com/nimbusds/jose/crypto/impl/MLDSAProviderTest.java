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

package com.nimbusds.jose.crypto.impl;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import junit.framework.TestCase;

import java.security.NoSuchAlgorithmException;
import java.security.Provider;


public class MLDSAProviderTest extends TestCase {


	public void testSupportedAlgorithms() {

		assertTrue(MLDSAProvider.SUPPORTED_ALGORITHMS.contains(JWSAlgorithm.ML_DSA_44));
		assertTrue(MLDSAProvider.SUPPORTED_ALGORITHMS.contains(JWSAlgorithm.ML_DSA_65));
		assertTrue(MLDSAProvider.SUPPORTED_ALGORITHMS.contains(JWSAlgorithm.ML_DSA_87));
		assertEquals(3, MLDSAProvider.SUPPORTED_ALGORITHMS.size());
	}


	public void testProviderWithoutMLDSASignature() {

		Provider provider = new Provider("NoMLDSASignature", 1.0, "Test provider with no signature algorithms") {};
		try {
			MLDSA.getSignerAndVerifier(JWSAlgorithm.ML_DSA_65, provider);
			fail("Expected the provider to reject ML-DSA");
		} catch (JOSEException e) {
			assertTrue(e.getMessage().startsWith("Unsupported ML-DSA algorithm: "));
			assertTrue(e.getCause() instanceof NoSuchAlgorithmException);
		}
	}
}
