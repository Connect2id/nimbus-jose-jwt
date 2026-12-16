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

package com.nimbusds.jwt.util;


import java.math.BigInteger;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import junit.framework.TestCase;

import static org.junit.Assert.assertThrows;


/**
 * Tests the instant utilities.
 */
public class InstantUtilsTest extends TestCase {


	public void testFromEpochSeconds() {

		assertEquals(Instant.EPOCH, InstantUtils.fromEpochSeconds(0));
		assertEquals(Instant.ofEpochSecond(2), InstantUtils.fromEpochSeconds(2.9));
		assertEquals(Instant.ofEpochSecond(-2), InstantUtils.fromEpochSeconds(-2.9));
		assertEquals(Instant.MIN, InstantUtils.fromEpochSeconds(Instant.MIN.getEpochSecond()));
		assertEquals(Instant.MAX.truncatedTo(ChronoUnit.SECONDS),
			InstantUtils.fromEpochSeconds(Instant.MAX.getEpochSecond()));
	}


	public void testFromEpochSeconds_outOfRange() {

		for (long seconds : new long[]{
			Instant.MIN.getEpochSecond() - 1,
			Instant.MAX.getEpochSecond() + 1
		}) {
			DateTimeException expected = assertThrows(DateTimeException.class, () -> Instant.ofEpochSecond(seconds));
			DateTimeException error = assertThrows(DateTimeException.class, () -> InstantUtils.fromEpochSeconds(seconds));
			assertEquals(expected.getMessage(), error.getMessage());
		}

		for (Number seconds : new Number[]{
			Double.NaN,
			Double.NEGATIVE_INFINITY,
			Double.POSITIVE_INFINITY,
			BigInteger.ONE.shiftLeft(64)
		}) {
			DateTimeException error = assertThrows(DateTimeException.class, () -> InstantUtils.fromEpochSeconds(seconds));
			assertEquals("Epoch seconds out of range", error.getMessage());
		}
	}
}
