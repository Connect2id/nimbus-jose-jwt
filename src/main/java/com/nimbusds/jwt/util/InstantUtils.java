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


import java.time.DateTimeException;
import java.time.Instant;


/**
 * Instant utilities.
 */
public final class InstantUtils {


	/**
	 * Converts seconds since the Unix epoch to an {@link Instant}.
	 * Fractional seconds are truncated toward zero.
	 *
	 * @param seconds The seconds since the Unix epoch. Must not be
	 *                {@code null}.
	 *
	 * @return The instant.
	 *
	 * @throws DateTimeException If the number is not finite or is outside
	 *                           the range of an Instant.
	 */
	public static Instant fromEpochSeconds(final Number seconds) {

		double value = seconds.doubleValue();
		// Check before longValue(), which can saturate or wrap.
		if (!Double.isFinite(value) || value < Long.MIN_VALUE || value >= Long.MAX_VALUE) {
			throw new DateTimeException("Epoch seconds out of range");
		}

		return Instant.ofEpochSecond(seconds.longValue());
	}


	private InstantUtils() { }
}
