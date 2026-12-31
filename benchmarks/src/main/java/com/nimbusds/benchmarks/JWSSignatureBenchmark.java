package com.nimbusds.benchmarks;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.crypto.MLDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.MLDSAKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Threads;
import org.openjdk.jmh.annotations.Warmup;

import java.security.Security;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Threads(1)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m"})
@Warmup(iterations = 3, time = 750, timeUnit = TimeUnit.MILLISECONDS)
@Measurement(iterations = 5, time = 750, timeUnit = TimeUnit.MILLISECONDS)
public class JWSSignatureBenchmark {

    @Param({"RS256-2048", "RS256-3072", "ES256", "ES384", "ES512",
        "Ed25519", "ML-DSA-44-BC", "ML-DSA-44-SUN", "ML-DSA-65-BC", "ML-DSA-65-SUN",
        "ML-DSA-87-BC", "ML-DSA-87-SUN"})
    public String algorithm;

    private JWSHeader header;
    private byte[] signingInput;
    private JWSSigner signer;
    private JWSVerifier verifier;
    private Base64URL signature;

    @Setup
    public void setUp() throws JOSEException {
        var jwsAlgorithm = switch (algorithm) {
            case "RS256-2048", "RS256-3072" -> JWSAlgorithm.RS256;
            default -> JWSAlgorithm.parse(algorithm.replaceFirst("-(BC|SUN)$", ""));
        };
        switch (algorithm) {
            case "RS256-2048", "RS256-3072" -> {
                var key = new RSAKeyGenerator(Integer.parseInt(algorithm.substring("RS256-".length())))
                    .generate();
                signer = new RSASSASigner(key);
                verifier = new RSASSAVerifier(key.toPublicJWK());
            }
            case "ES256", "ES384", "ES512" -> {
                var curve = switch (algorithm) {
                    case "ES256" -> Curve.P_256;
                    case "ES384" -> Curve.P_384;
                    default -> Curve.P_521;
                };
                var key = new ECKeyGenerator(curve).generate();
                signer = new ECDSASigner(key);
                verifier = new ECDSAVerifier(key.toPublicJWK());
            }
            case "Ed25519" -> {
                var key = new OctetKeyPairGenerator(Curve.Ed25519).generate();
                signer = new Ed25519Signer(key);
                verifier = new Ed25519Verifier(key.toPublicJWK());
            }
            case "ML-DSA-44-BC", "ML-DSA-44-SUN", "ML-DSA-65-BC", "ML-DSA-65-SUN",
                 "ML-DSA-87-BC", "ML-DSA-87-SUN" -> {
                var provider = algorithm.endsWith("-BC")
                    ? BouncyCastleProviderSingleton.getInstance()
                    : Objects.requireNonNull(Security.getProvider("SUN"), "SUN provider is required");
                var key = new MLDSAKeyGenerator(jwsAlgorithm).provider(provider).generate();
                signer = new MLDSASigner(key);
                signer.getJCAContext().setProvider(provider);
                verifier = new MLDSAVerifier(key.toPublicJWK());
                verifier.getJCAContext().setProvider(provider);
            }
            default -> throw new IllegalArgumentException("Unknown algorithm " + algorithm);
        }

        header = new JWSHeader.Builder(jwsAlgorithm).build();
        signingInput = new JWSObject(header, new Payload(new byte[256])).getSigningInput();
        signature = sign();
        verify();
    }

    @Benchmark
    public Base64URL sign() throws JOSEException {
        return signer.sign(header, signingInput);
    }

    @Benchmark
    public void verify() throws JOSEException {
        if (!verifier.verify(header, signingInput, signature)) {
            throw new IllegalStateException("Signature verification failed for " + algorithm);
        }
    }
}
