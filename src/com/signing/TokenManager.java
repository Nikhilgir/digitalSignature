package com.signing;

import java.io.File;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;

import javax.swing.JOptionPane;

import sun.security.pkcs11.SunPKCS11;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class TokenManager {

    private final String configPath;

    private Provider provider;
    private KeyStore keyStore;
    private String selectedAlias;

    private PrivateKey dummyPrivateKey;
    private X509Certificate dummyCertificate;

    public TokenManager(String configPath) {
        this.configPath = configPath;
    }

    // ==========================================
    // REAL EPASS2003 TOKEN CONNECTION
    // ==========================================

    public void connect(char[] pin) throws Exception {

        File config = new File(configPath);

        if (!config.isFile()) {
            throw new IllegalArgumentException(
                "PKCS#11 config not found: "
                + config.getAbsolutePath()
            );
        }

        provider = loadPkcs11Provider(config);

        keyStore = KeyStore.getInstance("PKCS11", provider);

        keyStore.load(null, pin);

        List<String> candidates = new ArrayList<String>();

        Enumeration<String> aliases = keyStore.aliases();

        while (aliases.hasMoreElements()) {

            String alias = aliases.nextElement();

            if (keyStore.isKeyEntry(alias)
                    && keyStore.getCertificate(alias) instanceof X509Certificate) {

                candidates.add(alias);
            }
        }

        if (candidates.isEmpty()) {
            throw new IllegalStateException(
                "No private-key certificate found on ePass2003 token."
            );
        }

        if (candidates.size() == 1) {

            selectedAlias = candidates.get(0);

        } else {

            Object selected = JOptionPane.showInputDialog(
                null,
                "Select signing certificate:",
                "Certificate Selection",
                JOptionPane.PLAIN_MESSAGE,
                null,
                candidates.toArray(),
                candidates.get(0)
            );

            if (selected == null) {
                throw new IllegalStateException(
                    "Certificate selection cancelled."
                );
            }

            selectedAlias = selected.toString();
        }
    }

    // ==========================================
    // DUMMY CONNECTION FOR TESTING
    // ==========================================

    public void connectDummy() throws Exception {

        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        KeyPairGenerator generator =
            KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048);

        KeyPair pair = generator.generateKeyPair();

        dummyPrivateKey = pair.getPrivate();

        Date notBefore = new Date(
            System.currentTimeMillis() - 60L * 60L * 1000L
        );

        Date notAfter = new Date(
            System.currentTimeMillis() + 7L * 24L * 60L * 60L * 1000L
        );

        BigInteger serial =
            BigInteger.valueOf(System.currentTimeMillis());

        X500Name subject = new X500Name(
            "CN=LOCAL TEST ONLY, OU=Dummy Signing, O=Development"
        );

        X509v3CertificateBuilder certBuilder =
            new JcaX509v3CertificateBuilder(
                subject,
                serial,
                notBefore,
                notAfter,
                subject,
                pair.getPublic()
            );

        ContentSigner certSigner =
            new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC")
                .build(dummyPrivateKey);

        dummyCertificate =
            new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certBuilder.build(certSigner));

        dummyCertificate.verify(pair.getPublic());
    }

    // ==========================================
    // GET PRIVATE KEY
    // ==========================================

    public PrivateKey getPrivateKey() throws Exception {

        if (dummyPrivateKey != null) {
            return dummyPrivateKey;
        }

        if (keyStore == null || selectedAlias == null) {
            throw new IllegalStateException(
                "Token is not connected."
            );
        }

        return (PrivateKey) keyStore.getKey(selectedAlias, null);
    }

    // ==========================================
    // GET CERTIFICATE
    // ==========================================

    public X509Certificate getCertificate() throws Exception {

        if (dummyCertificate != null) {
            return dummyCertificate;
        }

        if (keyStore == null || selectedAlias == null) {
            throw new IllegalStateException(
                "Token is not connected."
            );
        }

        return (X509Certificate)
            keyStore.getCertificate(selectedAlias);
    }

    // ==========================================
    // GET SECURITY PROVIDER
    // ==========================================

    public Provider getProvider() {

        if (dummyPrivateKey != null) {
            return Security.getProvider("BC");
        }

        return provider;
    }

    // ==========================================
    // CLOSE TOKEN SESSION
    // ==========================================

    public void close() {

        if (provider != null) {
            Security.removeProvider(provider.getName());
        }

        keyStore = null;
        provider = null;
        selectedAlias = null;

        dummyPrivateKey = null;
        dummyCertificate = null;
    }

    // ==========================================
    // LOAD JAVA 8 PKCS11 PROVIDER
    // ==========================================

    private Provider loadPkcs11Provider(File config)
            throws Exception {

        Provider pkcs11Provider =
            new SunPKCS11(config.getAbsolutePath());

        Security.addProvider(pkcs11Provider);

        return pkcs11Provider;
    }
}