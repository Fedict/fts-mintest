package com.bosa.testfps;

import com.nimbusds.jose.JWSAlgorithm;
import io.minio.MinioClient;
import io.minio.PutObjectArgs;
import io.minio.credentials.ClientGrantsProvider;
import io.minio.credentials.Jwt;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.util.ASN1Dump;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.*;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.*;

import static com.bosa.testfps.Main.config;
import static com.bosa.testfps.Main.secConfig;
import static com.bosa.testfps.Sealing.getAccessToken;
import static com.bosa.testfps.Tools.*;

@SuppressWarnings("null")
public class ScratchPad {
    public static void calcPolicyHashes() {
        calcHash("https://epolicies.just.fgov.be/bosa/eseal-policy/eDepot_Bosa_ANNA_SipENv1.1.pdf", "SHA512");
        calcHash(
                "https://justact-acc.just.fgov.be/en/legal-documents/edepot/eseal-policy/eDepot_Bosa_ANNA_Test_SipENv1.1.pdf",
                "SHA512");

        calcHash("https://epolicies.just.fgov.be/bosa/eseal-policy/eDepot_Bosa_Naban_SipENv1.1.pdf", "SHA512");
        calcHash(
                "https://justact-acc.just.fgov.be/en/legal-documents/edepot/eseal-policy/eDepot_Bosa_Naban_Test_SipENv1.1.pdf",
                "SHA512");

        calcHash("https://epolicies.just.fgov.be/justact/esign-policy/eSignature_policy_justact_fr_v1.1.pdf", "SHA512");
        calcHash("https://epolicies.just.fgov.be/justact/esign-policy/eSignature_policy_justact_nl_v1.1.pdf", "SHA512");

        calcHash("https://epolicies.just.fgov.be/justact/esign-policy/esignature_policy_justact_de_v1.1.pdf", "SHA512");

        calcHash("https://epolicies.just.fgov.be/justact/eseal-policy/JustAct_Anna_SipENv1.1.pdf", "SHA512");
        calcHash(
                "https://justact-acc.just.fgov.be/en/legal-documents/justact/eseal-policy/JustAct_Anna_Test_SipENv1.1.pdf",
                "SHA512");
    }

    public static void testSignature() throws Exception {

        // 1. The certificate (base64 DER, no PEM headers needed)
        String certB64 = "MIIFCTCCBI+gAwIBAgIUQGSjAtK1JSImhNnAcuxufUGktYMwCgYIKoZIzj0EAwMwgfoxCzAJBgNVBAYTAkJFMREwDwYDVQQHDAhCcnVzc2VsczEwMC4GA1UECgwnS2luZ2RvbSBvZiBCZWxnaXVtIC0gRmVkZXJhbCBHb3Zlcm5tZW50MT0wOwYDVQQLDDRDQS9SQTogRlBTIEhvbWUgQWZmYWlycyAtIEJJSy1HQ0kgKE5UUkJFLTAzNjI0NzU1MzgpMT8wPQYDVQQLDDZRVFNQOiBGUFMgUG9saWN5IGFuZCBTdXBwb3J0IC0gQk9TQSAoTlRSQkUtMDY3MTUxNjY0NykxDzANBgNVBAUTBjIwMjUwMTEVMBMGA1UEAwwMZVNpZ24gQ0EgZUlEMB4XDTI2MDgxMjEyMzkxMFoXDTI2MDgxMzEyMzkwOVoweTELMAkGA1UEBhMCQkUxEDAOBgNVBAQMB1BlZXJlbnMxGzAZBgNVBCoMEkNocmlzdG9waGUgUGF0cmljazEUMBIGA1UEBRMLNzEwMzMxNDE1NzAxJTAjBgNVBAMMHFRFU1QgVVNFUiBDaHJpc3RvcGhlIFBlZXJlbnMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQUHCaB5XAdSUsLPfW/6JjeVSv3ipxLeq3KsRwqYnw4bhdV68ArLY0StxJ0QZx5RGIELQMvtK0IpdYXafHnMXtho4ICcTCCAm0wHwYDVR0jBBgwFoAUM16/vgdjCLyVwrWVVE4Ngbm5sYowUgYIKwYBBQUHAQEERjBEMEIGCCsGAQUFBzAChjZodHRwOi8vY3J0LnBraWFjYy50c3AuemV0ZXMuY29tL2VpZC9lc2lnbmVpZDIwMjUwMS5jcnQwggEzBgNVHSAEggEqMIIBJjAJBgcEAIvsQAECMIIBFwYIYDgNBgUBh2gwggEJMDcGCCsGAQUFBwIBFitodHRwczovL3JlcG9zaXRvcnkucGtpYWNjLnRzcC56ZXRlcy5jb20vZWlkMIHNBggrBgEFBQcCAjCBwAyBvURlIEdla3dhbGlmaWNlZXJkZSB2ZXJsZW5lciB2YW4gdmVydHJvdXdlbnNkaWVuc3RlbiBpcyBGT0QgQk9TQSAvIExlIHByZXN0YXRhaXJlIGRlIHNlcnZpY2VzIGRlIGNvbmZpYW5jZSBxdWFsaWZpw6kgZXN0IFNQRiBCT1NBIC8gRGVuIHF1YWxpZml6aWVydGVuIFZlcnRyYXVlbnNkaWVuc3RlYW5iaWV0ZXIgaXN0IEbDlkQgQk9TQTB2BggrBgEFBQcBAwRqMGgwCAYGBACORgEBMAgGBgQAjkYBBDATBgYEAI5GAQYwCQYHBACORgEGATA9BgYEAI5GAQUwMzAxFitodHRwczovL3JlcG9zaXRvcnkucGtpYWNjLnRzcC56ZXRlcy5jb20vZWlkEwJlbjAdBgNVHQ4EFgQUvFZu/23h2FhcNz9qx2cIIFnsPFIwDgYDVR0PAQH/BAQDAgZAMAkGA1UdOAQCBQAwDQYHBACL7EkCAQQCBQAwCgYIKoZIzj0EAwMDaAAwZQIxAPSMOdDW/fppLQX9z7cIFaaElVoWyRrFKz11Hpo88UQKXAGTJG27nKW9XcDI51YonAIwNEiDNMHyeOS1a6BiAAI9bd6PkLBk6Hx7LjHym1RzOF1zXW64pvN4FI2v0Qi4QGfD";

        // 2. The digest that was signed (base64, raw hash bytes — SHA-256, per
        // hashAlgorithmOID 2.16.840.1.101.3.4.2.1)
        String digestB64 = "ujBSAlSDwtlkE8RyILmAyLA2aN4kolvG6/se41xnWMw=";

        // 3. The signature to verify (base64, DER-encoded ECDSA signature, per signAlgo
        // 1.2.840.10045.4.3.2 = ecdsa-with-SHA256)
        String signatureB64 = "MEQCIHUbKOKwrmXnmqQ4Hi80+oEpkONiTZ32UHSNLEAU+KUOAiBC6L3gerhz59TiYgq+rWG8BNYpKvECP2UeADDTANcA/g==";

        // --- Load the certificate and extract the public key ---
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(Base64.getDecoder().decode(certB64)));
        PublicKey publicKey = cert.getPublicKey();

        System.out.println("Certificate Subject : " + cert.getSubjectX500Principal());
        System.out.println("Public Key Algorithm: " + publicKey.getAlgorithm());

        // --- Decode inputs ---
        byte[] digestBytes = Base64.getDecoder().decode(digestB64);
        byte[] signatureBytes = Base64.getDecoder().decode(signatureB64);

        // --- Verify: NONEwithECDSA because we already have the SHA-256 digest, ---
        // --- not the original message (the JCE won't hash it again for us). ---
        Signature verifier = Signature.getInstance("NONEwithECDSA");
        verifier.initVerify(publicKey);
        verifier.update(digestBytes);

        boolean valid = verifier.verify(signatureBytes);

        System.out.println("Signature valid: " + valid);

        // Optional sanity check: is the certificate itself currently valid (not
        // expired)?
        try {
            cert.checkValidity();
            System.out.println("Certificate is within its validity period.");
        } catch (CertificateExpiredException | CertificateNotYetValidException e) {
            System.out.println("Certificate validity check failed: " + e.getMessage());
        }
    }

    public static void generateEcKeyPairPem() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();

        // JDK/BC default encoding omits the curve OID and public key, so build the full
        // SEC1 structure
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded());
        BigInteger d = ((java.security.interfaces.ECPrivateKey) keyPair.getPrivate()).getS();
        ECPrivateKey sec1 = new ECPrivateKey(256, d, spki.getPublicKeyData(), X9ObjectIdentifiers.prime256v1);

        System.out.println("PEM key pair:");
        System.out.println(toPem(new PemObject("EC PRIVATE KEY", sec1.getEncoded())));
        System.out.println("PEM public key:");
        System.out.println(toPem(keyPair.getPublic()));
    }

    private static String toPem(Object obj) throws IOException {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(obj);
        }
        return sw.toString();
    }

    public static void decodeEcPrivateKeyPem(String pem) throws Exception {
        Object parsed = new PEMParser(new StringReader(pem)).readObject();
        if (!(parsed instanceof PEMKeyPair)) {
            throw new IllegalArgumentException("Not an EC key pair PEM: "
                    + (parsed == null ? "null" : parsed.getClass().getName()));
        }
        PrivateKeyInfo pkInfo = ((PEMKeyPair) parsed).getPrivateKeyInfo();
        ECPrivateKey sec1 = ECPrivateKey.getInstance(pkInfo.parsePrivateKey());

        System.out.println("Structure (SEC1 ECPrivateKey):");
        System.out.println(ASN1Dump.dumpAsString(sec1.toASN1Primitive(), true));

        ASN1ObjectIdentifier curveOid = ASN1ObjectIdentifier.getInstance(sec1.getParametersObject());
        X9ECParameters params = ECNamedCurveTable.getByOID(curveOid);
        System.out.println("Version        : " + ((ASN1Sequence) sec1.toASN1Primitive()).getObjectAt(0));
        System.out.println("Curve OID      : " + curveOid);
        System.out.println("Curve name     : " + ECNamedCurveTable.getName(curveOid));
        System.out.println("Key size (bits): " + params.getN().bitLength());

        BigInteger d = sec1.getKey();
        System.out.println("Private scalar d (hex): " + d.toString(16));

        ECPoint q = params.getCurve().decodePoint(sec1.getPublicKey().getOctets()).normalize();
        System.out.println("Public key X (hex): " + q.getAffineXCoord().toBigInteger().toString(16));
        System.out.println("Public key Y (hex): " + q.getAffineYCoord().toBigInteger().toString(16));
        System.out.println("Public point encoding: "
                + (sec1.getPublicKey().getOctets()[0] == 4 ? "uncompressed" : "compressed"));

        ECPoint computed = params.getG().multiply(d).normalize();
        System.out.println("Public key matches private key: " + computed.equals(q));
    }

    public static void oauthTest() throws Exception {
        // final String bucket = "keycloak-ta";
        final String bucket = config.getProperty("s3UserName");

        final String minioEndpoint = config.getProperty("dps3Url");

        JWTSigner signer = new ECJWTSignerFromPem(secConfig.getProperty("oauthKeyPair"));
        OAuthInfo fspAuth = new OAuthInfo(null, bucket, config.getProperty("oauthAudience"), JWSAlgorithm.ES256,
                signer);

        String body = getAccessToken(fspAuth, null, null, config.getProperty("oauthHost"));
        String accessToken = body.replaceAll(".*\"access_token\":\"([^\"]+)\".*", "$1");
        String expiresIn = body.replaceAll(".*\"expires_in\":(\\d+).*", "$1");

        Jwt jwt = new Jwt(accessToken, Integer.parseInt(expiresIn));

        ClientGrantsProvider provider = new ClientGrantsProvider(() -> jwt, minioEndpoint, null, null, null);

        MinioClient client = MinioClient.builder()
                .endpoint(minioEndpoint)
                .credentialsProvider(provider)
                .build();
        client.traceOn(System.out);

        try {
            byte[] content = "Hello from client test".getBytes();
            client.putObject(
                    PutObjectArgs.builder()
                            .bucket(bucket)
                            .object("hello.txt")
                            .stream(new ByteArrayInputStream(content), content.length, -1)
                            .build());
            System.out.println("Fichier créé avec succès.");
        } catch (io.minio.errors.ErrorResponseException e) {
            System.out.println(e.errorResponse().code());
            System.out.println(e.errorResponse().message());
        }
    }

}
