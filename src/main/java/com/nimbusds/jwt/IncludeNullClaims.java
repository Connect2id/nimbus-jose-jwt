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

package com.nimbusds.jwt;


import net.jcip.annotations.Immutable;


/**
 * JSON Web Token (JWT) option to include claims with {@code null} values.
 */
@Immutable
public class IncludeNullClaims implements JWTOption {


        private static final IncludeNullClaims SINGLETON = new IncludeNullClaims();


        /**
         * Returns an instance of this class.
         *
         * @return The instance.
         */
        public static IncludeNullClaims getInstance() {
                return SINGLETON;
        }


        private IncludeNullClaims() {}


        @Override
        public String toString() {
                return "IncludeNullClaims";
        }
}
