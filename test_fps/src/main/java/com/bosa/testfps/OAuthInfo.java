package com.bosa.testfps;

import com.nimbusds.jose.JWSAlgorithm;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class OAuthInfo {
    private String accessToken;
    private String signerName;
    private JWTSigner signer;
    private String signerId;
    private boolean isPkcs1;

    final String enterpriseNumber;
    final String clientId;
    final String audience;
    final JWSAlgorithm algo;

    public OAuthInfo(String enterpriseNumber, String clientId, String audience, JWSAlgorithm algo, JWTSigner signer) {
        this.enterpriseNumber = enterpriseNumber;
        this.audience = audience;
        this.clientId = clientId;
        this.signer = signer;
        this.algo = algo;
    }

    public OAuthInfo(String enterpriseNumber, String clientId, String audience, JWSAlgorithm algo, String signerName,
            boolean isPkcs1) {
        this.enterpriseNumber = enterpriseNumber;
        this.signerName = signerName;
        this.audience = audience;
        this.clientId = clientId;
        this.isPkcs1 = isPkcs1;
        this.algo = algo;
    }

    public JWTSigner getSigner() {
        if (signer == null)
            signer = new RSAJWTSigner(Main.secConfig.getProperty(signerName), isPkcs1);
        return signer;
    }
}
