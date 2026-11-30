package com.bosa.testfps;

import com.nimbusds.jose.JWSAlgorithm;

import static com.bosa.testfps.Main.*;
import static com.bosa.testfps.Sealing.createOAuthJWT;
import static com.bosa.testfps.Tools.*;

public class SepiaSealer extends Sealer {

    static OAuthInfo FTSSepia = new OAuthInfo("671516647", "fts:bosa:sepia:client:confidential",
            "https://oauth-v5.acc.socialsecurity.be", JWSAlgorithm.RS256, "ftsSealSigner", true);
    static OAuthInfo JusticeSepia = new OAuthInfo("308357753", "spf-justice:justact:client:confidential",
            "https://oauth-v5.acc.socialsecurity.be", JWSAlgorithm.RS256, "justiceSigner", false);
    static OAuthInfo oai = FTSSepia;

    @Override
    String[] getCertificates() throws Exception {
        return getSepiaCerts(oai);
    }

    @Override
    String signHash(String hashToSign, DigestAlgorithm digestAlgo) throws Exception {
        String payLoad = "{ \"signatureLevel\":\"RAW\", \"digest\":\"" + hashToSign + "\", \"digestAlgorithm\":\""
                + digestAlgo + "\", \"signer\":{\"enterpriseNumber\": " + oai.enterpriseNumber
                + ",\"certificateAlias\":\"" + oai.getSignerId() + "\"}}";
        String reply = postJson(config.getProperty("sepiaSealerURL") + "/REST/electronicSignature/v1/sign", payLoad,
                "Bearer " + oai.getAccessToken());
        return getDelimitedValue(reply, "\"signature\":\"", "\"}");
    }

    static String[] getSepiaCerts(OAuthInfo oai) throws Exception {
        // Get OAuth access token with a signed JWT
        String payLoad = "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion="
                + createOAuthJWT(oai);
        String reply = postURLEncoded(config.getProperty("sepiaSealerURL") + "/REST/oauth/v5/token", payLoad);
        oai.setAccessToken(getDelimitedValue(reply, "\"access_token\":\"", "\",\"scope"));
        System.out.println("Access token : " + oai.getAccessToken());

        reply = getJson(config.getProperty("sepiaSealerURL")
                + "/REST/electronicSignature/v1/certificates?enterpriseNumber=" + oai.enterpriseNumber,
                "Bearer " + oai.getAccessToken());
        String[] certs = reply.split("\\\\n-----END CERTIFICATE-----\\\\n-----BEGIN CERTIFICATE-----\\\\n");
        certs[0] = certs[0].replaceAll("\\{\"certificateChain\":\"-----BEGIN CERTIFICATE-----\\\\n", "");
        oai.setSignerId(getDelimitedValue(reply, "\"alias\":\"", "\""));
        certs[certs.length - 1] = certs[certs.length - 1].replaceAll("\\\\n-----END CERTIFICATE-----.*", "");
        int i = certs.length;
        while (i-- != 0)
            certs[i] = "\"" + certs[i] + "\"";
        return certs;
    }
}
