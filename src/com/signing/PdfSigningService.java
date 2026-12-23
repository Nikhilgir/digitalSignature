package com.signing;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface;

import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.Collections;

import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.awt.Color;
import java.io.ByteArrayOutputStream;

/** Creates a detached CMS signature and embeds it in a PDF. */
public final class PdfSigningService {
    private PdfSigningService() { }

    public static byte[] createSamplePdf() throws Exception {
        PDDocument doc = new PDDocument();
        try {
            PDPage page = new PDPage(PDRectangle.LETTER);
            doc.addPage(page);
            PDPageContentStream stream = new PDPageContentStream(doc, page);
            try {
                stream.beginText();
                stream.setFont(PDType1Font.HELVETICA_BOLD, 18);
                stream.newLineAtOffset(72, 700);
                stream.showText("Local Signing Service - Test PDF");
                stream.setFont(PDType1Font.HELVETICA, 11);
                stream.newLineAtOffset(0, -30);
                stream.showText("This document is generated locally for dummy signing tests.");
                stream.newLineAtOffset(0, -20);
                stream.showText("A successful signature proves the PDF signing pipeline works.");
                stream.endText();
            } finally {
                stream.close();
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.save(out);
            return out.toByteArray();
        } finally {
            doc.close();
        }
    }

    public static byte[] signPdf(final byte[] pdfBytes,
                                 final TokenManager token) throws Exception {
        if (pdfBytes == null || pdfBytes.length == 0) {
            throw new IllegalArgumentException("PDF is empty.");
        }

        final X509Certificate certificate = token.getCertificate();
        PDDocument document = PDDocument.load(new ByteArrayInputStream(createVisualSignatureTemplate(pdfBytes, certificate)));
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        SignatureOptions options = new SignatureOptions();
        options.setPreferredSignatureSize(32768);

        try {
            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED);
            signature.setName(certificate.getSubjectX500Principal().getName());
            signature.setReason("Local Signing Service test signature");
            signature.setSignDate(java.util.Calendar.getInstance());

            SignatureInterface signer = content -> {
                try {
                    return createCms(content, token, certificate);
                } catch (Exception e) {
                    throw new IOException("PDF digital signing failed", e);
                }
            };
            document.addSignature(signature, signer, options);
            document.saveIncremental(output);
            return output.toByteArray();
        } finally {
            options.close();
            document.close();
        }
    }

    private static byte[] createCms(InputStream content,
                                    TokenManager token,
                                    X509Certificate certificate) throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        ByteArrayOutputStream contentBuffer = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = content.read(buffer)) != -1) {
            contentBuffer.write(buffer, 0, read);
        }

        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(token.getProvider())
                .build(token.getPrivateKey());

        generator.addSignerInfoGenerator(
                new JcaSignerInfoGeneratorBuilder(
                        new JcaDigestCalculatorProviderBuilder()
                                .setProvider("BC").build())
                        .build(contentSigner, certificate));

        generator.addCertificates(new JcaCertStore(Collections.singletonList(certificate)));
        CMSSignedData signedData = generator.generate(
                new CMSProcessableByteArray(contentBuffer.toByteArray()), false);
        return signedData.getEncoded();
    }


    public static byte[] createVisualSignatureTemplate(byte[] pdfBytes, X509Certificate cert) throws IOException {
		byte[] stampedPdf;

		try (PDDocument stampDoc = PDDocument.load(pdfBytes)) {

		    for (int i = 0; i < stampDoc.getNumberOfPages(); i++) {

		        PDPage page = stampDoc.getPage(i);
		        PDRectangle box = page.getMediaBox();

		        float x = box.getWidth() - 200;
		        float y = 20;

		        try (PDPageContentStream cs = new PDPageContentStream(
		                stampDoc,
		                page,
		                PDPageContentStream.AppendMode.APPEND,
		                true,
		                true)) {

		            cs.setStrokingColor(Color.BLUE);
		            cs.setLineWidth(1f);
		            cs.addRect(x, y, 180, 45);
		            cs.stroke();

		            cs.beginText();
		            cs.setFont(PDType1Font.HELVETICA_BOLD, 8);
		            cs.newLineAtOffset(x + 6, y + 32);
		            cs.showText("Digitally Signed");
		            cs.endText();

		            cs.beginText();
		            cs.setFont(PDType1Font.HELVETICA, 7);
		            cs.newLineAtOffset(x + 6, y + 21);
		            cs.showText("Signer: " +
		                    cert.getSubjectX500Principal().getName()
		                    .replaceAll("[^\\x20-\\x7E]", ""));
		            cs.newLineAtOffset(0, -10);
		            cs.showText("Date: " +
		                    new SimpleDateFormat("yyyy-MM-dd HH:mm:ss")
		                    .format(new Date()));
		            cs.endText();
		        }

		        System.out.println("Stamp added to page " + (i + 1));
		    }

		    ByteArrayOutputStream stampOutput = new ByteArrayOutputStream();
		    stampDoc.save(stampOutput);

		    stampedPdf = stampOutput.toByteArray();
		    return stampedPdf;
		}
	}
}